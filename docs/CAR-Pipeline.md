# The CAR pipeline — how it works

*Companion docs: [CAR-Relations.md](CAR-Relations.md) (per-object
identity/join/inheritance/limit rules), [CAR-Extraction-Rules.md](CAR-Extraction-Rules.md)
(the extraction principles), [CAR-CrossSource.md](CAR-CrossSource.md) (the
cross-source aggregate stage) and [DataModel.md](DataModel.md) (the model: 13
objects, their relationships and the row header, written once as a schema).*

## 1. What it is

`byakugan` turns each ingested evidence **source** into finished
**MITRE CAR** — every extractable record becomes a CAR **object** performing an
**action** at a **timestamp**, carrying that object's canonical **properties** —
and emits it as per-object **JSONL** (`car_<object>.jsonl`) for downstream
ingestion (DX_DFIR ships it to Elastic).

The design is deliberately small and **repeatable**, and the engine is
**elastic**: it holds a source's events in memory for the duration of a build
and writes only the materialised JSONL tree — no SQLite store of its own. One recipe,
run per source:

```text
input source ──▶ artefact map(s) ──▶ normalize ──▶ enrich (self- ──▶ in-memory
   (a file        (object/action/      (raw row →     contained,        store.Store +
    or a dir)      property rules)      CAR event)     within-source)   superset.Store
                                                                          │
                                                        JSON out ◀────────┘
                                 car_<object>.jsonl + sources.yaml + car_relationships.jsonl
                                 (with --derive: car_inferred.jsonl, car_content.jsonl)
                                 → downstream ingest
```

It is the pipeline-wide application of what shipped in **Anamnesis v1.0.0** for
memory: the mapping/inference logic lives in the processor we own, the store is
finished CAR, and the query layer just reads the model instead of re-deriving it.

## 2. The isolation rule — one source, one store

**Each evidence source gets its OWN in-memory working store, enriched only
within itself, and its own materialised JSONL tree.** A source is a coherent
evidence set:

| source | what counts as "the source" |
| --- | --- |
| Windows event logs | one goevtx item (`windowlicker/[<collection>/]goevtx/<host>/<log>/goevtx.jsonl` — one log; the older `windows_logs/<item>/` too), OR a directory of `*_EvtxECmd_Output.json` (a host's channels), OR the host's Plaso `winevtx` output |
| Zeek | one capture's per-protocol logs (`conn.json`, `http.json`, …) together (`zeek/[<collection>/]<capture>/`) |
| log2timeline | one image's rendered timeline (`log2timeline/[<collection>/]<host>/timeline.jsonl` beside its storage file, the older `jsonl/<source>/` folder, or a raw `<image>.jsonl` — a container of many parsers, split internally) |
| GoDFIR-toolz | one Go-tool item (`windowlicker/` or `daemonhunter/` `[<collection>/]<tool>/<host>/<item>/<tool>.jsonl` — a hive, a `.pf`, a SRUM database, a journal; the older `godfir-toolz/<tool>/<item>/` too), OR an older `godfir-toolz/<host>/` tree |
| memory | Anamnesis's finished `car.db` (passed through 1:1) |

`--batch` discovers these under a processed tree (`pipeline.DiscoverSources`);
a lane's `_`-prefixed staging directory (the image exports the tools parse) is
never a source.

No source ever depends on another being present, and nothing is mixed.
Cross-source ("final") enrichment is a **separate, optional end-stage** over the
aggregate — never part of the per-source product (`go/internal/crosssource`, §9).

Run it:

```sh
byakugan build --in <file-or-dir> --out <dir> [--host NAME] [--artefacts k1,k2]
# → <dir>/car_<object>.jsonl (one JSONL per populated object) + sources.yaml + car_relationships.jsonl
```

## 3. Components

The engine is Go (`go/`); the generators that write the model's layers are
Python (`SSOT/utils/generator/`).

| where | role |
| --- | --- |
| `go/internal/carmodel` | the model as the engine has it, embedded as `car_model.json`, which `python -m SSOT.utils.generator.build` writes from the schema (`make drift` holds the two together) |
| `SSOT/utils/generator/build_data_model.py` | reads MITRE's two pinned models: CAR's 13 objects, and what CAR and ATT&CK have together (38), with ATT&CK's relationships. The schema began as a copy of the first, and `tests/test_schema.py` fails when they differ |
| `SSOT/utils/generator/mappings/` | decodes the per-artefact map tables from `go/internal/ir/ir.json` (authored in `go/internal/authoring/`) for the generators that walk them. It runs no map |
| `go/internal/authoring`, `go/internal/markers`, `go/internal/normalize`, `go/internal/kinds` | the builders a map is written with, the resolver that runs a marker over a record, the making of one event from one record, and the kind and the form each column's value is given |
| `../go/` (`byakugan-parse parse`) | the **parse stage**: raw file → pre-enrichment CAR events. Holds the line reader, the winevt adapter (Plaso winevt(x) record → EvtxECmd shape, so the evtx maps run unchanged), the jlecmd flatten, the l2t container splitter (→ per-parser wrapped tables: `SourceImage`, `RecordId`, `Timestamp`, `Parser`, `Record`), the marker resolver and the spindle identity — reading the mapping tables through the embedded `internal/ir/ir.json` (authored in `internal/authoring`, serialised by `make -C go gen-ir`) |
| `go/internal/ids`, `SSOT/utils/generator/ids.py` | the one id recipe — canonical JSON + the namespaces (`STIX_NS`, `CAR_NS`, `SPINDLE_NS`) — shared by the STIX projection and the spindle row guid |
| `go/internal/enrich` | the relationship + inheritance cascade (identity, joins, inheritance, dedupe, canonical accounts) |
| `go/internal/nativeids` | the one miner of the native join keys no CAR field carries — a `Volume{GUID}`, a hardware MAC, a USB serial — shared by `enrich` (which lifts them to header columns) and `crosssource` (which joins on them) |
| `go/internal/crosssource` | the optional end-stage over a whole case: converges rows of different sources that describe one entity, by tier (§9) |
| `go/internal/store` | the in-memory per-object store, its JSONL export (the downstream ingest contract) and the read-back (`byakugan-parse store-export`, `store-read`) |
| `go/internal/superset`, `go/internal/derive` | the relationship-instance timeline linking the object rows, exported as `car_relationships.jsonl`, and the derived pass that adds `car_inferred.jsonl` and `car_content.jsonl` |
| `go/anamnesis` (`byakugan-anamnesis`), `go/internal/anamnesis` | the memory passthrough (the only source that is not parsed): the first reads the rows of a `car.db`, Anamnesis's own output format, and is the one place this repo does; the second makes events of them |
| `go/internal/pipeline` | orchestration: route source → normalize → enrich (self-contained) → in-memory store → JSONL (`byakugan build`) |

## 4. The CAR data model (13 objects)

The objects and their fields are MITRE CAR's, exactly (13 of 13:
`tests/test_schema.py` holds the schema to the pinned model). The actions are
CAR's and ATT&CK's together. The model is the schema under `SSOT/model/`, and
the engine embeds what is generated from it, so the image
([GoDFIR-toolz/byakugan](https://github.com/Get-Sybers/GoDFIR-toolz/tree/main/byakugan))
needs no model checkout: its clone of this repository is not recursive. The
13 objects:
authentication, driver, email, file, flow, http, module, process, registry,
service, socket, thread, user_session.

The engine keeps **one in-memory collection per object** (`store.Store`).
Each row = one CAR event: a minimal header (`timestamp, car_action, guid,
owning_guid, volume_guid, mac_address, device_serial, link_confidence,
source_artefact, source_host, native`) + that
object's MITRE fields. Header columns beyond MITRE are the deliberate,
labelled additions a materialized multi-source store needs; `parent_guid` is a
process-only column (MITRE defines it only there); `owning_guid`, the
definitive spoke→process link, and the three join keys (`volume_guid`,
`mac_address`, `device_serial`) are the non-MITRE columns we add
([DataModel.md](DataModel.md#the-stored-header)). `native` (JSON)
holds evidence with no CAR home — never faked into a canonical column.

## 5. Artefact coverage (source → CAR objects)

Every map, with the object, the actions and the columns it fills, is on the
generated page [ingest-sources/Model-Mapping.md](ingest-sources/Model-Mapping.md)
(49 maps). The families, in short:

| artefact | map(s) | CAR objects filled |
| --- | --- | --- |
| **Windows event logs** (goevtx, EvtxECmd *and* Plaso winevtx — same maps) | `evtx_security`, `evtx_kerberos_ntlm`, `evtx_security_sessions`, `evtx_process`, `evtx_services`, `evtx_bits`, `evtx_rdp`, `evtx_sysmon`, `evtx_more` | authentication, user_session, process, service, http (BITS), module, driver, thread, registry, file, flow |
| **Zeek** | `zeek_conn`, `zeek_dns`, `zeek_ssl`, `zeek_http`, `zeek_smtp`, `zeek_files`, `zeek_x509` | flow (conn, plus the DNS query and the TLS handshake as flows), http, email, file (transferred files and certificates) |
| **Plaso execution** | `plaso_exec_prefetch/winreg/cron` | process (`plaso_exec_winreg` also a file row, the Amcache link time) |
| **Plaso filesystem + Linux** | `l2t_filestat/mft/usnjrnl/utmp/utmpx/text` | file, user_session |
| **Plaso registry: the Services key** | `plaso_services`, `plaso_service_drivers` | service, driver (state rows: `metadata`, no timestamp) |
| **Plaso registry, shell items, PE, OLE, FSEvents** | `plaso_registry`, `plaso_shellitem`, `plaso_pecoff`, `plaso_olecf`, `plaso_fseventsd` | registry, file |
| **Plaso browser, shortcuts, recycle bin, SRUM** | `l2t_msiecf`, `l2t_firefox_places`, `l2t_firefox_cache`, `l2t_javaidx`, `l2t_lnk`, `l2t_recyclebin`, `l2t_srum` | http, file, flow, process |
| **Jump lists** (JLECmd output) | `jlecmd_dest` | file |
| **Registry batch + SRUM + Prefetch** (gore / goese / goprefetch output) | `recmd_batch`, `esedump_srum`, `prefetch_dump` | registry, flow, process |
| **Recycle Bin, ShimCache, Amcache, shortcuts** (gorb / goappcompat / goamcache / gole output) | `gorb`, `goappcompat`, `goamcache`, `gole_create` / `gole_modify` / `gole_read` | file, process |
| **Memory** (Anamnesis) | passthrough | all 10 memory objects (finished CAR) |

Windows event-log EventIds covered: Security 4624/4625/4634/4647/4672/4688,
4768/4769/4771/4776 (Kerberos and NTLM credential checks), 4778/4779,
4800/4801 (lock and unlock), 4907; System 7045/7034/7040/7001/7002/20003 and
Security 4697 (service and session); BITS 59/60; TerminalServices 21/24/25;
WMI-Activity 5857; SmbClient 30803; Sysmon 1/3/5/6/7/8/10/11/12/13/14/23/26.
**The same maps serve goevtx, EvtxECmd and log2timeline** —
a Plaso record is adapted to the EvtxECmd shape and run through the identical
maps (verified: Plaso-parsed LoneWolf → byte-identical CAR to the EvtxECmd run,
including definitive Sysmon ProcessGuid links).

Honest non-coverage: `email` has no live source yet (the only smtp capture is
STARTTLS-encrypted); Zeek dhcp/ntp/snmp/ocsp/weird/pe/packet_filter have no
dedicated CAR object and are routed to `[]` explicitly, as are the Go tools
with no map yet (gomft, gosbe, gowxt). Zeek ssh/kerberos/ntlm logs are not
routed at all.

## 6. The mapping engine

A map declares, per artefact (and per *variant* where one artefact splits across
objects): the CAR `object`, `action`, `ts`, the identity that becomes `guid`,
`props` (CAR field → source), `keep`/`native_extract` (native evidence + join
keys), and a `host` (the enrich scope). **Markers** do the small transforms and
nest freely: `first`, `const`, `basename`, `ext`, `lower`, `regex1`,
`replace`, `unescape_backslashes`, `user_canon`, `win_program_name`,
`win_program_path`,
`domain_of`, `epoch_ts`, `map_value`, `concat`, `exe_path`, `hex_int`,
`hex_str` (one rendering for a hex-typed field: EvtxECmd writes a logon id as
`0x3E7`, Plaso as `0x00000000000003e7`, goevtx as `999` — all become `0x3e7`),
`at` (positional), `payload`/`userdata` (EvtxECmd shapes), `host_label`,
`ts_before` (two timestamps compared as instants — a verdict the evidence
proves).

**Extract maximally; never fake.** Map any record that carries a valid CAR
object/action/property; a canonical field with no honest source is left null
(not a near-miss); a record with no valid CAR action stays raw (e.g. 4648 — an
explicit-credential logon records the attempt, never its outcome). Companion events are mapped as their own
entries (e.g. 4672 → authentication with `user_role=administrator`); the cascade
sorts out how they relate.

## 7. The enrichment cascade (`go/internal/enrich`)

Runs once over the whole (per-source) store — data enriching itself, Anamnesis
style. All joins are **scoped per evidence host**, never across hosts.

- **Identity.** `guid` is the reuse-proof identity (memory: the `_EPROCESS`
  offset; Sysmon: `ProcessGuid`; event-record events: `<host>-<channel>-<recordid>`;
  disk-image rows: the minted **spindle id** — see §7.1).
- **Owner links, two tiers.** A spoke resolves its owning process: **definitive**
  when it natively carries the owner's guid (Sysmon `ProcessGuid`); else
  **heuristic** by the `(pid, create-time window)` join — the latest process
  created at-or-before the event (a later process can't own an earlier event).
  Marked in `link_confidence`.
- **Parent links.** `ParentProcessGuid` (definitive) → `ppid`-window (heuristic).
- **The LUID cascade.** Authentication ↔ user_session join on `(host, LUID)`;
  definitive except the per-boot well-known LUIDs; a *failed* auth never opens a
  session.
- **Inheritance fills only nulls** — a spoke inherits owner context for fields
  its object has; a natively-extracted value is never overwritten.
- **Fold (dedupe)** on `(host, object, guid, action, target_guid, access_level)`
  — rows that are the same event fold into **one**, additively by default
  (`relationships.yml dedupe.fold`): every property any row supplied, a
  disagreeing value kept in `native.coalesced_conflicts`, the contributors
  counted in `native.contributions` / `native.contributed_by`
  (`{source_artefact, spindle_ref}`); `most_populated` keeps one row instead.
  Identity-less rows never fold.
- **Canonical accounts** — well-known SIDs render the same everywhere, without
  overwriting real evidence (e.g. a machine account).

The full per-object identity/join/inheritance/**limit** rules — and the MITRE
wording that grounds each — are in `CAR-Relations.md`.

### 7.1 Row identity on disk-image sources — the spindle id

A Plaso/l2t record carries no sensor-minted id, so its rows used to have
`guid = None` — and a guid-less row can neither dedupe, relate (a `superset`
edge needs a guid on both ends; `derive` links skip it) nor export to STIX as
anything but a positional observation. Every such row now gets a **spindle
id**, minted exactly the way `stix.py` mints a STIX 2.1 §2.9 id — `ids.py` is
the one shared recipe:

```text
guid       = uuid5(SPINDLE_NS, canonical_json({"_obj": <object>, "_v": <version>, <name>: <value>, …}))
SPINDLE_NS = uuid5(CAR_NS, "spindle")
```

The identity **key** is the CAR object, the registry entry's identity-key
**version** (`_v` — bumped whenever what identifies an artefact's row
changes, which re-mints every guid of that entry) and the record's own
stable-identity fields **keyed by name**: the names give domain separation (a
`file_reference` and a `usn` with the same value never collide, nor do two
objects), and values contribute as strings (a parser that emits `843` and one
that emits `"843"` agree; a field may declare `normalize: json` for a
type-faithful rendering — none does in v1). `ids.mint(object, identity,
version)` is the one seam that builds the key and the guid; `ids.guid_of(key)`
re-mints a row's own key. The source, parser and artefact **name are never
hashed** — that is what must stay invariant so two tools parsing the same
image mint the same guid for the same record. The readable key rides in
`native.spindle_key`; `native.spindle_scope` says what the identity *is*
(`intrinsic`: the artefact's own — the same across runs and sources of one
image, and across tools once a second tool's map is shown to render the same
key; `positional`: the per-record fallback, see below); `native.spindle_ref`
says where the record came from, outside the key.

**Which** fields identify each artefact's row is a rule, not code — declared as
data in the registry, `SSOT/model/spindle/spindle.yml`, which the engine has as the IR's `spindle` section. Per entry: the CAR object;
the **kind** (`record` — a record-numbered / journal key that asserts the
*same record*: `l2t_mft`, `l2t_usnjrnl`, `plaso_fseventsd`; `entity` — a
content-like key that asserts records that *coincide*: every other entry,
including the time-free PE / amcache Link Time ones); the identity-key
**version** (hashed as `_v`); what it is
**`validated_against`** (`[plaso]` for every entry today — cross-run *within
the tool*; a tool joins the list only when its map renders a byte-identical
key on at least one real record — the label makes no cross-tool claim the
corpus has not confirmed); what it is **`stable_across`**, in words; the
ordered identity as `name ← source path on the normalized event` (a CAR
field's canonical value, `timestamp`, `owning_pid`, or `native.<key>` — the
path convention `relationships.yml` already uses); and a **golden** sample
(real M57-JO / dualserver values where a real row exists, a labelled
synthetic sample otherwise). A map only names its entry
(`{"spindle": "l2t_mft"}` as its guid) and never spells fields, so registry
and maps cannot drift: the build holds the registry to the schema and to the
recipe, and `python -m SSOT.utils.generator.spindle` holds it and the maps
together, both in CI. Each source manifest (built by
`SSOT.utils.generator.sources_model`; `<out>/sources.yaml` on every build,
`python -m SSOT.utils.generator.gen_sources --out DIR` for the whole set) states
the identity its guid carries — the registry entries with their kind, scope
and version, or the external form.

What identifies the rows of each map is in the registry itself,
[`SSOT/model/spindle/spindle.yml`](../SSOT/model/spindle/spindle.yml), with what
each key holds across.

`event_time` (and its per-artefact names `last_write` / `visit_time` /
`run_time` / `recorded_time`) is the row's own CAR timestamp (the `timestamp`
source); `recorded_time` marks a stamp whose meaning is inferred (a shimcache
mtime, an amcache key write — labelled natively by `time_meaning` /
`execution_inferred`), never an asserted run time. A row that asserts no
event at all (a PE's compile stamp, an amcache Link Time) is an **entity**
record: its identity is the artefact's entity key with no time, so rows that
differ only in native stamps share it. Where an entity has several same-action events (a
prefetch's eight last-run times, a key's successive snapshots, an $MFT entry's
$SI and $FN times) the time is part of what identifies the event — so distinct
events never collapse, and true duplicates (the same record parsed twice) do.

**Positional fallback.** The container splitter stamps every wrapped row with
`RecordId` — its physical line in the container, minted from the input like
the EVTX record id (stable across re-splits of the same json_line file, not
across a re-run of the parser). A row whose intrinsic identity is incomplete
(a blank component) falls back to `{"_obj", "_v", "SourceImage", "RecordId"}` and is
flagged `native.spindle_scope = "positional"`: deterministic, but valid only
inside this source, so a cross-source pass must skip it. Every minted row —
intrinsic or positional — also carries `native.spindle_ref`
(`{SourceImage, RecordId}`): where the record came from, **outside** the key.

**External forms.** Sysmon (`ProcessGuid`) and event-record
(`<object>-<host>-<channel>-<recordid>`) guids — including the Plaso `winevtx`
route through the evtx maps — the Zeek `uid` / `uid+trans_depth` / `fuid`, the
JLECmd and RECmd field forms and Anamnesis's `proc-<hex>` are left exactly as
they were: a sensor's or tool's own id, never wrapped in uuid5. They are
declared as data too — the registry's `external:` section, each with a kind
and a golden sample — and every map leaf's raw guid spec has exactly one
declared form (a leaf with none is refused), so no raw form is undeclared and
**no mapped row is guid-less by design**.

**Equality across sources (#41).** Two rows of two sources are the same
row-identity **only** on exact equality of
`(case, source_host, car_object, guid)`, both rows `intrinsic`, both entries of
kind `record` | `entity`, both keys at the same `_v` (a store pair at mixed
versions is refused, never bridged); a `positional` identity is never equated;
an external form equates by exact value. The boundary is the **case** — the
directory the cross-source stage is pointed at; no header field is added.
`EquatableAcrossSources` in `go/internal/spindle` is the predicate.

**Change protocol.** What identifies an entry's rows changes only with a raised
`version`, and every guid of that entry with it: rebuild the stores (`--batch
--force`; a remint/audit tool is a follow-up). The steps are in
[Spindle-Identity.md](Spindle-Identity.md#changing-an-entry-the-change-protocol).
The build refuses a guid that moved without its version, and any move of the
recipe vector (that would move every guid: a new spindle, not a bump). **The P7 rule:** every
timestamp-less leaf (`Ts: nil` — a PE stamp, an amcache Link Time) MUST name
a time-free `kind: entity` entry; a timed identity on an untimed leaf is
refused, and a Plaso leaf without an entry is refused. The shapes not yet
confirmed against a multi-tool corpus (cross-tool renderings of
`file_reference`, timestamps, `db_path`, `prefetch_hash`; the registry
value-level component) are recorded in `docs/to-be-validated/spindle_identity.yml`;
until that corpus is processed the component is complete *within Plaso*.

## 8. Output contract (per-object JSONL)

`(*store.Store).ExportJSONL` writes one `car_<object>.jsonl` per populated object (plus
`(*superset.Store).ExportJSONL`'s `car_relationships.jsonl` for the
relationship edges); each line is a flat CAR event (`native` kept as a JSON
object). This JSONL is the downstream
ingest contract: a downstream consumer — e.g. DX_DFIR, which ships it to Elastic —
reads the files additive next to the existing raw evidence, so nothing already
built changes.

**Correctness gate.** `byakugan verify <car-dir>` is the run-through
over a materialised CAR tree: each exercised object populated, values sane
(IPs/ports/SIDs, `car_action` in the model's own vocabulary), every row traceable
to one artefact, relationship edges naming real endpoints. It exits non-zero on a
failed check (2 when no CAR is present). The vocabulary is the engine's own model,
so the object model never leaves the engine — a consumer runs the gate inside the
image rather than reimplementing it: `byakugan verify` (the `verify` sub-tool,
`go/internal/contract`) runs the same run-through over `BYAKUGAN_VERIFY_INPUT_DIR`, prints one
JSON summary line (`failed` = the failed checks, named in `failures`), writes
the report to stderr and to `<BYAKUGAN_VERIFY_OUT_DIR>/verify.txt`, and exits 0
when the gate passed, 1 when it failed or no CAR is present, 2 on a config error.

## 9. The cross-source stage, and what is not done yet

**Cross-source convergence** — the optional aggregate stage over the
per-source trees — is `byakugan-parse crosssource <case-dir>`
([CAR-CrossSource.md](CAR-CrossSource.md)). It joins rows of different
sources at four tiers (the same record, the same content hash, a shared
native id, the same binary on one host) and never mutates a per-source tree.
Still open there: the user-context join by SID, and a narrow process join by
pid and create time.
