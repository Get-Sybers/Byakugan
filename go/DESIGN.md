# Byakugan Go parse engine — design contract (v1)

> **Status: a record, written before October 2026.** This is the contract the
> parse stage of the Go engine was built against. The Python engine it speaks
> of (`byakugan/`: normalize, pipeline, readers, enrich, store and the rest) has
> since been ported and deleted (2026-12-25), so every stage is Go, and "Python"
> below is that engine. What is kept here is what the engine still holds to and
> no other document says: the format of `ir.json`, the byte-level contracts of
> the packages, the order of an event's keys, and the numbered deltas from
> Python that the code and [README.md](README.md) cite. Its plan of a parity
> harness, its recipe for porting a family and its benchmark plan are taken
> out: the harness is retired, and how a map or a predicate is written is in
> [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-map). The live layout, build and
> tests are in [README.md](README.md). The IR has 23 marker kinds, 98
> predicates, 28 identities and 17 external forms today.

Go module: `github.com/Get-Sybers/Byakugan/go` (Go 1.27), at `go/` in the repo.
Binaries: `go/cmd/byakugan-parse` and `go/cmd/byakugan`, built to `go/bin/` by `go/Makefile` (`make -C go build`).

## Single source of truth: the IR

The Go authoring layer (`go/internal/authoring`) is the source of truth for the map
tables and serializes them to `go/internal/ir/ir.json` (Python
`SSOT/utils/generator/mappings/_from_ir.py` decodes the same file). The IR document:

- mappings: per artefact key {object, action, ts, guid, host, owning_pid, owning_guid, parent_pid,
  props: [[col, marker]...] (ordered pairs), keep: [...], native_extract: [[name, marker]...],
  variants: [[predicate_name, submap]...], default: submap|null}. Markers serialize as nested
  ["kind", arg...] arrays; field-name strings stay strings; guid specs as {"field":..}|{"fields":[..]}|
  {"marker":[..]}|{"spindle":name}|null.
- routes: ordered [substring_pattern, [keys]] pairs + evtx_maps list (content-routed set).
- spindle: full registry parsed from spindle.yml re-serialized as JSON (entries: identity field
  paths, version ints, scope, external forms, positional fallback [SourceImage, RecordId] v1).
- canon_user: the `_canon_user` well-known tables.
- predicate_names: sorted list (Go completeness check: every name must be registered in Go).
CLI: `byakugan-parse gen-ir [--out go/internal/ir/ir.json | --check PATH]` (or `make -C go gen-ir`).
`--check` byte-compares (CI gate). ir.json is committed; Go embeds it via go:embed.
The exporter must serialize markers by structure (tuples), never by repr.
MARKER ENCODING must be unambiguous (JSON loses Python's tuple-vs-list distinction):
a marker tuple ("kind", args...) serializes as {"!": ["kind", <arg>...]} where each arg is
recursively encoded (nested marker → {"!": [...]}, str/int/bool → literal, list → array,
dict (e.g. map_value tables) → object). A source arg that is a plain string means "field name";
{"!": ...} means nested marker.

## Go packages (go/internal/...)

- `ir`: load/validate embedded IR; typed structs; ordered pairs preserved.
- `pyjson`: THE value model + Python-faithful JSON codec.
  - Decode: preserve int-vs-float distinction (json.Number-style: int if token has no ./e/E),
    strings exact, dict order = document order (ordered map type), null/bool. Accept and emit
    NaN/Infinity/-Infinity tokens exactly as Python json does (it allows them by default).
  - Encode `PyDumps(v)`: byte-identical emulation of Python `json.dumps(v)` DEFAULTS
    (ensure_ascii=True, separators=(', ', ': ')) AND canonical mode
    `PyCanonical(v)` = json.dumps(sort_keys=True, separators=(',',':'), ensure_ascii=False):
    key sort by UTF-8 bytes (== code points), Python escape table (\", \\, \n, \r, \t, \b, \f,
    other C0 as \u00xx lowercase hex; ensure_ascii mode: non-ASCII → \uXXXX with surrogate
    pairs for astral), float rendering = Python repr (shortest round-trip: strconv 'g' -1 with
    Python exponent fixups: e.g. 1e+16, 1e-05 — write targeted tests), int rendering unbounded
    (big ints: keep raw digits from decode; never float64-round large ints).
  - `PyStr(v)`: Python str() rendering (True→"True", False→"False", None→"None", int digits,
    float repr, str identity) used for guid field joins and RENDER_STR.
- `pyre`: regex adapter. Compiles Python-dialect patterns; the negative-lookahead idioms used by
  the maps (^(?!X$)(REST)$, \A(?!(?:X)\Z)(REST)\Z, ^(?!PFX)(REST)$) are translated to
  {deny regex, accept regex} pairs; everything else compiles as RE2 with `(?i)` etc. respected.
  regex1 marker returns group(1) or nil; match semantics = re.search unless pattern anchors.
- `record`: input record type (ordered pyjson object) + payload access: EvtxECmd `Payload` is a
  JSON-encoded STRING containing {EventData:{Data:[{"@Name":k,"#text":v}...]}} or
  {UserData:{<single child>:{...}}}; values str.strip()ed at index time, blank→nil; parse once
  per record (cache fine, identity semantics not needed). Separate UNSTRIPPED view for
  predicate gating (evtx_payload_field semantics: str(d.get('#text') or '')).
  Wrapped-plaso access R(key) = Record[key]. Blank rule: nil, "", "-" are all blank.
- `readers`: line streaming: utf-8-sig (strip one BOM), invalid UTF-8 → U+FFFD per Python
  'replace' semantics (validate against Python on crafted bytes), strip line whitespace,
  rstrip one trailing comma, skip blank/"["/"]" lines, skip json-invalid lines silently.
- `markers`: the resolver of every marker kind: first, const, basename (ntpath
  if '\\' in s else posixpath; trailing sep → ""→nil), ext (ntpath.splitext semantics), lower,
  regex1, domain_of, epoch_ts (numeric epoch → datetime.fromtimestamp(v, utc).isoformat():
  '+00:00' suffix, microseconds omitted when 0 else 6 digits, round-half-even to µs;
  already-ISO strings (s[:4].isdigit() gate) pass through UNCHANGED), map_value (optional
  upper=True pre-uppercase; miss → nil), concat (nil if ANY part blank), exe_path (quoted arg
  else cut at first case-insensitive '.exe' else first space token), payload, userdata,
  host_label, hex_int, unescape_backslashes, replace, at, ts_before (parse_ts: ' ' or 'T' sep,
  fraction ljust(6,'0') TRUNCATE at 6, Z/offset/naive=UTC), win_program_path, win_program_name,
  user_canon (tables from IR). `_clean_ts` drops `^(1601-01-01|1970-01-01|0001-01-01|1600-12-)`.
- `predicates`: hand-ported gate functions registered by name in per-family files
  (predicates_sysmon.go, predicates_evtx_windows.go, ... one file per map family).
  Registration: func init() { Register("name", fn) } — no shared file edits across families.
  SPECIAL: zeek_conn_has_state MUTATES the record (stamps _zc_end_time = ts+duration as ISO-Z
  microsecond-rounded string, `_zc_packet_count = int(orig_pkts+resp_pkts)` only when a counter
  exists, type-gated: string values don't count) — reproduce, incl. evaluation order
  (predicate runs before resolve).
- `spindle`: identity resolution over the NORMALIZED event (field paths, version, scope),
  positional fallback when any intrinsic component blank; emits native spindle_key/scope/ref.
- `ids`: SPINDLE_NS = uuid5(uuid5(NAMESPACE_URL, `"https://github.com/Get-Sybers/Byakugan/stix"`),
  "spindle"); mint = uuid5(SPINDLE_NS, PyCanonical({"_obj":obj,"_v":version, name:PyStr(value)...}));
  fields-guid = "<obj>-" + "-".join(PyStr(v)) with any-nil voiding. MUST pass every `golden`
  sample of `SSOT/model/spindle/spindle.yml`, which the IR carries as JSON (no YAML dep).
- `adapt`: winevt RULES table (positional strings → EvtxECmd shape E/U), jlecmd flatten
  (/Date(ms)/ → ISO), ported from the Python adapters.
- `split`: l2t container splitter: RecordId = 1-based PHYSICAL line number (blank/bad counted,
  skipped), table name 'L2t'+CamelCase(parser top segment), Timestamp = plaso µs epoch →
  fromtimestamp(µs/1e6).strftime('%Y-%m-%dT%H:%M:%S.%fZ') only when ts>0 (%f = always 6
  digits), output rows serialized with PyDumps default style byte-identical to Python's writer,
  files written under --out-dir.
- `normalize`: orchestrates: select map entry → variants first-match via predicates → resolve
  action (nil → drop row) → build event in EXACT key order: car_object, car_action, timestamp
  (cleaned), guid, owning_pid, owning_guid_native, parent_pid, owning_guid=nil, parent_guid=nil,
  link_confidence=nil, source_artefact, source_host, `_native` {keep fields in list order +
  native_extract results (nil skipped) in declaration order + spindle_key/scope/ref}, then
  props merged in declaration order. guid minted LAST (spindle reads the normalized event),
  and after it each column's value is given its kind and form (`kinds.Apply`, added since).
  source_host: map-derived else --host fallback (filled AFTER normalize).

## CLI contract

`byakugan-parse parse --in FILE --artefacts k1,k2 [--host H] [--adapter none|winevt|jlecmd]`
→ stdout: one event per line, encoded with PyDumps default-style (byte-identical to Python
json.dumps(event)); order = input order. Exit 0 even with 0 events; nonzero + stderr on I/O error.
`byakugan-parse split-l2t --in RAW.jsonl --out-dir DIR` → writes .L2t<Table> files, prints
JSON {"tables": {"L2tX": "path"...}, "lines": N} on stdout.
`byakugan-parse ir-check` → validates the embedded IR, byte-compares it with --in ir.json, and
fails on a predicate that has no Go port.
The other commands came with the later stages: [README.md](README.md).

## Non-negotiables

- Frozen wire constants stay byte-identical (CAR_NS_URL string lives in Go ids too — copy verbatim).
- Go deps: stdlib only (no YAML — IR is JSON; uuid5 is sha1 — hand-rolled, no external uuid dep).
- Event order = input order everywhere; no parallelism that reorders output (v1: sequential;
  concurrency inside a file only if order-preserving and proven equal).
- routes-to-[] and docs/to-be-validated/ quarantined maps: Go must NOT emit them.

## The deltas

Numbered, because the code and the README cite them by number. 1 to 3 say how
the IR was built. 4 to 11 say where the Go engine differs from the Python one
it was ported from.

1. **`l2t_winevt` / `jlecmd_dest` are adapter route keys, not plain mappings**:
   `l2t_winevt` reshapes each Plaso winevt/winevtx
   record through the winevt adapter and fans it through the WHOLE evtx map
   family; `jlecmd_dest` flattens each JLECmd record before its own map runs.
   The IR carries this as a top-level `adapters` section
   (`{key: {adapter, maps}}`); the routes stay verbatim.
2. **Marker encoding is per-kind positional**: `{"!": ["kind", <arg>...]}`
   spreads each kind's own constructor signature —
   variadic (`first`, `concat`) spread their sources; unary kinds carry one
   source; `regex1` = [src, pattern], `payload`/`userdata` = [field, key]
   (the STORED tuple order, field first), `map_value` = [src, table(sorted
   object), upper(bool)], `replace` = [src, old, new], `at` = [src, index],
   `ts_before` = [src, other], `const` = [literal]. A string arg in a source
   position is a field name; `{"!": ...}` is a nested marker.
3. **IR top-level schema (as built)**: `ir_version` (1), `marker_kinds`,
   `mappings` (sorted keys; an entry is `{variants: [[pred, leaf|null]...],
   default: leaf|null}` — or the leaf itself for a variant-less entry),
   `routes` (ordered pairs), `evtx_maps`, `adapters`, `spindle`
   ({namespace incl. the frozen CAR_NS_URL, object_key, version_key,
   renderings, positional, identities (identity as ordered
   [name, source, normalize|null] triples), external forms}), `canon_user`
   (the three well-known tables), `predicate_names` (sorted), `golden`
   (the `golden` samples of `SSOT/model/spindle/spindle.yml` as JSON — the Go
   unit tests' vector table, no YAML dep). A leaf is `{object, action, ts, guid, host,
   owning_pid, owning_guid, parent_pid, props: [[col, spec]...], keep,
   native_extract: [[name, spec]...]}` with null for absent.
4. **pyre `$` semantics**: Python's `$` (end or before ONE final newline) is
   translated by rewriting a pattern-final `$` to `(?:\n)?\z` (nothing
   captures past it, so consuming the newline is group-equivalent) and `\Z`
   to Go's `\z`; the deny half of a translated lookahead applies the same
   rule to the lookahead body's own trailing anchor. Any other lookaround is
   a compile-time error, never a silent mis-match. Go's `\d`/`\w` are
   ASCII-only where Python 3's are Unicode-aware — no live pattern relies on
   the difference (the recorded vectors would catch one).
5. **pyjson lone surrogates** are stored as WTF-8 so an escaped surrogate
   pair and a lone surrogate both re-encode byte-identically; the parity
   vectors are lone-surrogate-free by design.

<!-- markdownlint-disable MD029 -- the deltas are numbered across two lists -->

6. **The live runtime is Python 3.11, not 3.10** (the doc's parse_ts note
   named 3.10): zeek_conn's `_parse_ts` fromisoformat path therefore has
   3.11's LENIENT grammar, and the Go port matches the runtime — any-width
   fraction ('.'/',', first 6 digits used, the rest dropped), compact
   `YYYYMMDD`/`HHMMSS` forms, ANY single separator character, date-only,
   `Z` and `±HH[[:]MM[[:]SS]]` offsets. Not ported (→ unparseable, exactly
   like a junk string — never a mis-parse): ISO week/ordinal dates and
   fractional-second offsets. The predicate vectors pin the shapes the zeek
   lane can actually carry.
7. **epoch_ts on astronomically large epochs**: `datetime.fromtimestamp`
   raises OSError (NOT in normalize's except list) for |epoch| ≳ 1e18 — the
   Python engine CRASHES there. The Go engine treats it like the caught
   ValueError range (year outside 1..9999) and falls back to the
   ISO-passthrough gate. Both engines agree everywhere Python survives.
8. **iter_jsonl strips ALL trailing commas** (`rstrip(",")`), not one — the
   doc said "one trailing comma". A line that is JSON and not an object
   crashed Python's normalize (AttributeError); the Go engine skips it, and
   counts it.
9. **str()/case-mapping corners**: Python `str()` of a CONTAINER (never
   produced by the live maps) is emulated with a Python-repr approximation;
   `.lower()`/`.upper()`/`isdigit()` are Unicode-simple/ASCII in Go where
   CPython applies full special casing (e.g. 'İ') and Unicode digits. No
   live field exercises the difference; the marker vectors include a
   container-repr case to pin the common shape.
10. **Predicate completeness is a HARD gate**: every IR
    predicate name is registered, so `predicates.Check` now fails the
    build rather than informing it — `byakugan-parse ir-check` exits 1 and
    names the gap, `TestRegistryAgainstIR` fails on a name in either
    direction (IR-but-not-Go, Go-but-not-IR, count mismatch), and
    `TestEveryRegisteredPredicateHasAVector` fails on a port with no
    vector. An actually-referenced unregistered predicate
    still fails `parse` loudly at evaluation, as before.
11. **Payload parse cache** lives on the Go Record struct (not as a
    `__car_parsed_payload__` key inside the record dict); observable
    behavior is identical because the engine never serializes the raw
    record and keep-lists never name the cache key. `Record.Set`
    invalidates the field's parse, mirroring the Python `is raw` check.

<!-- markdownlint-enable MD029 -->
