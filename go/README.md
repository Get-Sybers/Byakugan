# Byakugan Go engine

The engine: raw processor files in, a tree of CAR rows out, and the stages
that read a tree. The map tables are authored in Go (`internal/authoring`) and
serialized to the embedded `internal/ir/ir.json` by `byakugan-parse gen-ir`.
What is Python is around the engine: the generators, which decode those same
tables from ir.json, the STIX export and the Elastic loader.

Every stage was ported from a Python engine (`byakugan/`), which is deleted.
Where this file or a comment in the code names `byakugan/<module>.py`, it names
the Python module a package was ported from, and "the Python" is that engine:
the last commit that has it is the parent of the one that deleted the folder
(`eb1ac48`, 2026-12-25). What is said of it here is the record of the port.
The contract the parse stage was built against is [DESIGN.md](DESIGN.md).

## Build

```sh
make -C go build     # -> go/bin/byakugan-parse and go/bin/byakugan
make -C go test      # go vet + go test ./...
make -C go fmt
make -C go conform   # the gate: gofmt, vet, tidy, test, the two IR checks, the arm64 build
```

From the repository root, `make check` runs this gate together with the
Python drift gates and the test suite.

## Layout

| package | what |
| --- | --- |
| `internal/pyjson` | Python-faithful value model + JSON codec (`Dumps`, `Canonical`, `Str`, `Clone`) — byte-identical to CPython `json` / `str()`; vectors under `testdata/` |
| `internal/ids` | the identity recipe of `SSOT/utils/generator/ids.py`: uuid5 chain, `Mint`, `GuidOf`, `Render`, `FieldsGuid` — held to the samples in `SSOT/model/spindle/spindle.yml` via the IR |
| `internal/pyre` | Python-regex adapter: RE2 compile + the start-anchored negative-lookahead idiom as {deny, accept} pairs, `re.search` and `re.match`; vectors under `testdata/` |
| `internal/ir` | embedded IR load + validation |
| `internal/authoring` | the maps, one `maps_<family>.go` a family, and the builders a map is written with; `gen-ir` serialises them, with the model's sections (`identity.json`, `parsers.json`), to `internal/ir/ir.json` |
| `internal/notes` | the names of what the engine adds to a row's `native`, generated from `SSOT/model/car/native.yaml` |
| `internal/registry` | the file and the columns of a case's evidence registry, generated from `SSOT/model/spindle/l1_physical.yaml` |
| `internal/record` | the input-record type: ordered object, blank rule, Python str()/truthiness/strip/int()/float(), EvtxECmd Payload lazy parse (stripped view) + `EvtxPayloadField` (unstripped gating view) |
| `internal/readers` | `iter_jsonl` semantics: utf-8-sig, errors='replace' maximal subparts, universal newlines, line cleaning; a line that is no record is skipped, and counts; byte-level vectors under `testdata/` |
| `internal/markers` | the 23-kind resolver (the Python marker DSL's `_resolve`), `parse_ts`, `_clean_ts`, epoch/isoformat rendering; vectors globbed from `testdata/marker_vectors/*.json` (`core.json` = the engine-wide set) |
| `internal/predicates` | `Register(name, fn)` registry, one `predicates_<family>.go` per map family — all 98 IR predicates; `Check` is a HARD completeness gate (`ir-check` exits 1, `TestRegistryAgainstIR` fails). Vectors globbed from `testdata/predicate_vectors/*.json`, one file per family |
| `internal/spindle` | identity resolution over the normalized event + positional fallback + spindle natives, and the rule for when rows of two sources are the same record (`EquatableAcrossSources`); vectors under `testdata/` |
| `internal/normalize` | the orchestrator: variant select → action gate → exact event key order → natives → props → guid → each column's kind |
| `internal/kinds` | gives each value the one kind its column has in the schema (a number, a truth value, a text or a list of texts), and a text the one form it has there (`carmodel.Form`, from `SSOT/model/car/types.yaml`). Used where an event is made, by `internal/normalize` and by the `car.db` reader |
| `internal/adapt` | the winevt RULES table (wrapped Plaso winevt/winevtx row → EvtxECmd shape) and the jlecmd DestList flatten, ported from `byakugan/adapters/` |
| `internal/split` | the raw-l2t container splitter (`byakugan/adapters/l2t_split.py`): physical-line `RecordId`, `L2t<Camel>` table names, plaso-µs `Timestamp` |
| `internal/carmodel` | the CAR object model the store lays rows out by (objects in model order, their fields and actions), embedded from the generated `car_model.json` |
| `internal/rules` | the relationship rules (`relationships.yml` and `cascade_relationships.yml` under `SSOT/model/relationships/`), embedded from the generated `.json` copies |
| `internal/event` | what the stages after parsing share when they read an event as Python does: a dict lookup, the blank test, the native record, a tuple as a dict key, an ordering |
| `internal/enrich` | the enrichment stage, ported from `byakugan/enrich.py`: the fold of same-event rows, then the links between rows and what a row inherits; vectors under `testdata/` |
| `internal/nativeids` | the volume GUID, MAC address and USB device serial a row carries only as text in its native record, ported from `byakugan/native_ids.py`; vectors under `testdata/` |
| `internal/superset` | one source's relationship timeline, ported from `byakugan/superset.py`: the declared edges between its events, and the store that writes `car_relationships.jsonl`, `car_inferred.jsonl` and `car_content.jsonl`; vectors under `testdata/` |
| `internal/derive` | the derived pass, ported from `byakugan/derive.py`: links on a shared identity, actor edges, inferred nodes and content nodes; vectors under `testdata/` |
| `internal/parse` | one file through the maps it is routed to: what `parse` prints and what a build feeds to enrichment |
| `internal/pipeline` | the build, ported from `byakugan/pipeline.py`: which sources a processed tree holds, which files make one and which maps each is routed to, then one source through every stage into its tree, and a batch of them; vectors under `testdata/` |
| `internal/pypath` | the part of `os.path`, `os.walk` and `glob` the Python engine was written against: joins, real paths through links, the walk and the two globs a written tree is found by |
| `internal/verify` | the run-through over a written tree, ported from `byakugan/verify.py`: every object's key fields, the sanity of its values, the edges; the report and the exit code; vectors under `testdata/` |
| `internal/timeline` | one time-ordered timeline from a written tree, ported from `byakugan/timeline.py`: objects and edges, the filters, the order, the extent; vectors under `testdata/` |
| `internal/treetest` | writes the trees the vectors describe, for the tests that replay them |
| `internal/oddvalue` | puts another value in the place of one in a valid document, for the [fuzz tests](#fuzz-tests) |
| `internal/crosssource` | the stage over a whole case, ported from `byakugan/crosssource.py` and the read side of `byakugan/l1physical.py`: the machine a row belongs to, the four tiers a row is joined on, the merged view; vectors under `testdata/` |
| `internal/analytics` | the behaviour layer, ported from `byakugan/analytics.py`: the pinned MITRE CAR analytics (embedded `car_analytics.json`), the compiler from their pseudocode to a test of a row, the hits and the coverage report; vectors under `testdata/` |
| `internal/sigma` | Sigma rules over CAR rows, ported from `byakugan/sigma.py`: selections, modifiers and the condition grammar, compiled to the analytics' shape; the field map (embedded `sigma_fields.json`); vectors under `testdata/` |
| `internal/commands` | the engine's own commands, with their output injectable: the build (and its STIX step), the timeline (and its Elasticsearch source), the run-through. Both binaries run them. It is also the one place a Python tool is started from |
| `internal/contract` | the container contract, ported from `byakugan/cli.py`: a sub-tool's variables, its one summary line and its exit code, for the Go sub-tools and for the ones that drive a Python tool |
| `carmodel` | the data model for a program outside this repository: what `internal/carmodel` has, as a package that can be imported, and the generated Go types of the rows |
| `internal/anamnesis` | makes the events of a memory image's `car.db`, from the rows `byakugan-anamnesis` reads; vectors under `testdata/` |
| `internal/helper` | finds and runs the binaries of the sibling modules that read SQLite for the engine: `byakugan-anamnesis` and `byakugan-l1physical` |
| `internal/store` | the row store, ported from `byakugan/store.py`: events in, the `car_<object>.jsonl` tree out, and the readers of a written tree; vectors under `testdata/` |
| `cmd/byakugan` | the command the container runs: see [The command](#the-command-byakugan) |
| `cmd/byakugan-parse` | CLI: `parse` (adapters `none`/`winevt`/`jlecmd`, adapter-route-key fan-out) emits PyDumps event lines in input order; `split-l2t` writes the per-parser table files + a JSON summary; `ir-check` validates the embedded IR, byte-compares `--in`, and FAILS on any unported IR predicate; `store-export` and `store-read` write and read the row tree; `enrich` runs the whole enrichment stage over one source's events; `fold` folds the rows of one event into one; `native-ids` prints the identifiers each row's native record carries; `relationships` writes a source's relationship timeline, and `derive` works it out again over a written tree; `discover` lists the sources of a processed tree and `route` says how one source's files are read; `anamnesis` prints the events of a memory image's `car.db`; `build` is every stage in one process, a source in and its tree out; `verify` and `timeline` read a written tree, and `crosssource` every tree of a case; `analytics` and `sigma` flag behaviour in one; `gen-ir` writes or checks `ir.json`, and `resolve` runs one marker over records |

## The command: `byakugan`

`cmd/byakugan` is the engine's command in its container, the port of
`byakugan/cli.py` (`internal/contract`). The first argument names a
sub-tool, and the environment says the rest:

```sh
byakugan build       # every source under BYAKUGAN_BUILD_INPUT_DIR into BYAKUGAN_BUILD_OUT_DIR
byakugan timeline    # the timeline of the tree under BYAKUGAN_TIMELINE_INPUT_DIR
byakugan verify      # the run-through over BYAKUGAN_VERIFY_INPUT_DIR
byakugan car-vocab   # the actions the model gives each object, one JSON line
byakugan --version | --print-contract
```

Each sub-tool reads its own variables (`BYAKUGAN_<SUBTOOL>_INPUT_DIR`,
`_OUT_DIR`, `_FORCE`, `_LOG_LEVEL`, `_ARGS` and its own) and prints exactly
one JSON summary line on stdout; progress and errors go to stderr. It exits
0 when it did its work, 1 when there was nothing to do or a check failed, 2
on a bad variable or mount, and 3 when a build or a load did part of its work. A
sub-tool followed by arguments is the engine's own command, with its own
output: `byakugan timeline <car_dir> [flags]`, `byakugan verify [car_dir]`,
`byakugan [build] --batch DIR ...`.

Those four sub-tools are Go from end to end, over the packages below.

The other five drive tools that stay Python: `load` (the Elastic loader)
and `stix-export`, `stix-behaviour`, `cti-pull`, `cti-sightings` (the STIX
exchange). The contract is the Go command's for them too. It reads their
variables, starts the tool's own command line with the arguments they come
to, and makes the summary line from what the tool prints:

| What | Python tool it starts |
| --- | --- |
| `byakugan load` | `python -m elastic.loader.load` |
| the four exchange sub-tools | `python -m SSOT.utils.stix_export.exchange <verb>` |
| `byakugan timeline --elastic URL` | `python -m elastic.loader.entries`, which prints the entries; Go filters, orders and writes them |
| `byakugan build --stix` | `python -m SSOT.utils.stix_export.stix export`, on each finished tree |

The interpreter is the one `$BYAKUGAN_PYTHON` names, else `python3` or
`python` on `PATH`. A Python sub-tool followed by arguments is the tool's
own command line, with the command's streams and the tool's exit code.

The loader's two secrets (`BYAKUGAN_LOAD_ES_API_KEY`,
`BYAKUGAN_LOAD_ES_PASSWORD`) reach it by its environment and are never put
on its command line, where any process on the machine could read them.

`make -C go build` builds it beside `byakugan-parse`, stamped with the
package's version, which `--version` prints where `BYAKUGAN_VERSION` does
not say.

It is held to the Python command it replaced by `tests/test_go_cli.py` and
the record in `tests/golden/cli.json`: for the same variables and the same
input it prints the summary that command printed (but for when it started
and how long it took), writes the same files, logs the same lines and exits
the same way, in every outcome of `build`, `timeline` and `verify`
(done, skipped, forced, nothing to do, partly done, a check failed, a bad
variable or mount), in each outcome of `load` and of the exchange verbs, for
a timeline from a stand-in Elasticsearch, for the small commands, and for a
sub-tool with arguments. `internal/contract`'s own tests hold the same
without Python, against a stand-in interpreter.

Two deliberate differences from the Python command:

- A switch a sub-tool reads after it has started
  (`BYAKUGAN_BUILD_DERIVE=perhaps`) is a config error with a summary and
  exit 2, as the contract says. The Python command stopped on a traceback.
- At the debug log level the Python command logged the loader's arguments
  with the API key and the password in them. The Go command never has them
  in the arguments, so they are not logged.

The image (GoDFIR-toolz) runs this command: it builds the binaries of
`go/bin/`, has `byakugan` as its entry point, and keeps Python, with this
repository on `PYTHONPATH`, for the tools in the table above. Its import check
names those tools' modules (`elastic.loader.load`,
`SSOT.utils.stix_export.exchange` and the rest).

## How a build uses the stages

`byakugan build` (and `byakugan-parse build`, the same code) does a whole
build in one process: see [The build](#the-build-one-source-in-its-tree-out)
below. The stage commands are the same packages one at a time, for a test or
for looking at what one stage makes of an input:

```sh
byakugan-parse parse --in FILE --artefacts k1,k2 [--host H] [--adapter winevt|jlecmd]
byakugan-parse split-l2t --in RAW.jsonl --out-dir TMP
```

`parse` runs one file through the maps named (adapter route keys `l2t_winevt`
/ `jlecmd_dest` are passed verbatim and fanned out via `ir.adapters`), and
`split-l2t` splits a raw log2timeline container by parser. The build calls
both as functions, once per source file, with the maps the file is routed to
(the IR's `routes`), and hands the events to enrich → store → superset →
derive.

What is Python around the engine: the generators read the maps back from
`ir.json` (`SSOT.utils.generator.mappings`) to write the model's layers, the
Sigma rule reader turns YAML into JSON lines for `sigma`, and the STIX export
and the Elastic loader read a finished tree.

## The row store

`internal/store` holds a source's events and writes and reads the
`car_<object>.jsonl` tree, byte for byte as `byakugan/store.py` did.

```sh
byakugan-parse store-export --in EVENTS.jsonl --out-dir CAR_DIR
byakugan-parse store-read --car-dir CAR_DIR [--objects process,file]
```

`store-export` takes one event per line (what `parse` writes, or `-` for
stdin) and prints `{"exported": {object: rows}}`. `store-read` prints the
events of a written tree, one per line.

The store lays rows out by the model in `internal/carmodel/car_model.json`:
the row header, and each object's fields and actions. That file is generated
from the schema (`SSOT/model/byakugan.yaml`):

```sh
python -m SSOT.utils.generator.build
```

`make regen` runs it and `make drift` checks it. Nothing in this module writes
a header column, an object or a field name of its own.
`internal/store/testdata/store_vectors.json` was recorded from the Python
store before it was retired, and `tests/test_go_store.py` reads whole builds
back as the record holds them.

## Enrichment, step by step

`internal/enrich` is the port of `byakugan/enrich.py`, the largest stage. It
went in as three steps, and each keeps a command of its own.

```sh
byakugan-parse enrich --in EVENTS.jsonl
byakugan-parse fold --in EVENTS.jsonl [--mode additive|most_populated]
byakugan-parse native-ids --in EVENTS.jsonl
```

`enrich` is the whole stage: it reads one source's events, one per line, and
prints them enriched. The build runs the same code. It does three things, in
this order.

It folds. The fold makes one row of the rows that are the same event (same
host, object, guid, action, target and access level), filling what the first
row lacks and keeping what disagrees in `native`.

It lifts. `internal/nativeids` finds the identifiers that get columns of
their own: the volume GUID inside a `Volume{...}` token, a hardware MAC
(written out, or embedded in a host-minted version-1 GUID) and the serial in
a USBSTOR device path. Each fills only an empty column.

It links, and fills what a row inherits. Every join stays inside one
evidence host:

| link | how it is found | where it is written |
| --- | --- | --- |
| a row to the process that owns it | the owner's guid if the artefact carries it (`definitive`), else the owning pid among the processes created before the row and still alive (`heuristic`) | `owning_guid`, `link_confidence`, and the owner's context in the fields the row has and lacks |
| a process to its parent | the parent's guid, else the parent pid in the same way | `parent_guid`, `link_confidence`, and the parent's image and command line |
| an authentication to its sessions | the target LUID if it succeeded, and the subject LUID | `native` |
| a logout to its login | the LUID, else the session id | `native`, on both rows |
| a Zeek http or file row to its connection | the connection uid | `native`, and the requester's address and host name |
| a flow to its names | the domain DNS resolved to its address, else the TLS server name; the subject of its certificate | `dest_fqdn`, `src_fqdn`; `native` |
| a BITS stop to its start | the transfer id | `native`, on both rows |
| a file to the process that ran it | the same path, case ignored (`heuristic`) | `native` |
| a remote thread to its target | the target's guid | `native` |

A well-known account (`S-1-5-18` and its like) also gets one name everywhere.
The vectors were recorded from the Python enrichment before it was retired,
and `tests/test_go_enrich.py` holds whole builds to the record, two of which
are written to make every link in the table.

`native-ids` prints, for each event, what its native record carries. The
nodes that well-known GUIDs bear, which are never a host's MAC, come from
`SSOT/model/sources/wellknown_guid_nodes.json`; `go_inputs.py` copies that file beside
the Go code. The vectors were recorded from the Python module before it was
retired, and `tests/test_go_nativeids.py` holds whole builds to the record.

The rules it folds by are data, in
`SSOT/model/relationships/relationships.yml`. This module has no YAML
reader, so `python -m SSOT.utils.generator.build` writes that file as
`internal/rules/relationships.json`, which is embedded, once it has held it to
the schema. `make regen` runs it and `make drift` checks it. The vectors were
recorded from the Python fold
before it was retired, and `tests/test_go_fold.py` holds whole builds to the
record.

Python's own rules decide what folds and what counts as a disagreement:
`1`, `1.0` and `True` are one key, and two values disagree only if they
print differently. `internal/record` has those rules as `PyEq`, `PyIn`,
`PyKeyPart`, `PyOrder` and `PyStr`.

The links differ from the Python in three ways, none of which a real row
reaches. A time that is a NaN or a list is refused, where Python leaves a NaN
unordered and orders lists. A row whose `source_host` is a NaN joins nothing,
where in Python it can still match itself. And text is lower-cased by Go's
rules (delta 9 in [DESIGN.md](DESIGN.md)), so two paths that differ only by
`İ` against `i`, or by a capital sigma against a final one, join differently.

## Relationships

The object rows say what happened to each thing. The relationship timeline
says what one thing did to another: each edge is timed, has a verb, and
points at both rows by guid. `internal/superset` and `internal/derive` port
the two Python modules that built it, `byakugan/superset.py` and
`byakugan/derive.py`. The build runs both.

```sh
byakugan-parse relationships --in EVENTS.jsonl --out-dir DIR [--derive]
byakugan-parse derive --car-dir DIR
byakugan-parse derive --content (--car-dir DIR | --in EVENTS.jsonl)
```

`relationships` reads one source's enriched events (what `enrich` prints) and
writes `car_relationships.jsonl`, oldest edge first. The file is written even
when it is empty: it marks the source as built. Stdout gets one line of JSON
counts. `derive` does the same work over a tree that is already written,
reading its rows back.

`derive --content` writes nothing. It prints the content entities of a
tree's events, or of events given one a line, as one JSON object,
`{"nodes": [...], "refs": [...]}`: what the derived pass writes to
`car_content.jsonl`. The STIX export reads it, so that a tree built without
the derived pass exports its content too.

Edges come in two classes.

**Declared** edges are read off the links enrichment resolved: a process to a
row it owns, by the verb `cascade_relationships.yml` gives that row's object
and action; a parent to its child; a process to one it opened or injected a
thread into; a connection to the http and file rows it carried; a process to
the file it ran; an authentication to its sessions. An edge also carries the
facts that belong to the relationship and to neither end, such as the access
mask a process was opened with.

**Derived** edges, added by `--derive`, are inferred from the data
(`relationships.yml`, `derived`). Each names the identity it stands on, how
it was found and the rows that corroborate it:

| what | how | where it is written |
| --- | --- | --- |
| a link between two observed rows | they carry the same strong identity on one host: a content hash, or a guid the artefact wrote. Several candidates are narrowed by a preferred pair of fields; still several is no link | an edge |
| an actor edge | a row's account field holds a real SID (a well-known one names nobody) | an edge from the account's content node |
| an inferred node | a row refers to a process or session that no row is: an owner by guid or by place in memory, a parent, an injection target | `car_inferred.jsonl`, and an edge that says which end is inferred |
| a content node | a hash or a real SID any row carries, with the context those rows give it | `car_content.jsonl`, and one reference for each row and node |

An inferred node is never written as a row of an object: it is a
reconstruction, not evidence.

The vectors were recorded from the Python modules before they were retired.
`tests/test_go_superset.py` and `tests/test_go_derive.py` hold whole builds
to the record, and chain the stages: the events a source parses to
(`build --parsed`), through `enrich`, then `store-export` and
`relationships --derive`, write the tree the build writes.
`tests/port_sources.py` holds the sources those builds use, which between
them make every edge and node a real map can lead to.

Both stages differ from the Python in two ways, neither of which a real row
reaches. A gate's `\d` is an ASCII digit (the `pyre` delta below), so a SID
written with other digits is not a real one here. And a time that is a NaN
or a list is refused, as in enrichment.

## The build: one source in, its tree out

`internal/pipeline` is the port of `byakugan/pipeline.py`: it decides what
the other stages run on, and runs them. It is what `byakugan build` runs.

```sh
byakugan-parse build --in FILE|DIR --out DIR [--artefacts k1,k2] [--host H] [--derive] [--stix]
byakugan-parse build --batch DIR [--out ROOT] [--force] [--derive] [--stix]
byakugan-parse discover --processed DIR
byakugan-parse route --in FILE|DIR
```

`build` takes the arguments the Python pipeline took and does the whole
build in one process: it parses the source's files with the maps they are
routed to (or reads a memory image's `car.db`), enriches the events against
each other and no others, and writes the tree:

- a `car_<object>.jsonl` for each object that has rows;
- `sources.yaml`, the manifests of the sources that contributed;
- `car_relationships.jsonl`, and with `--derive` the derived edges in it,
  `car_inferred.jsonl` and `car_content.jsonl`.

Stdout gets one line of JSON, the summary the Python pipeline printed, and
the exit code is the same: 0 when something was built, 1 when nothing was.
`--batch` builds every source under a processed tree into
`<out>/<source name>`, one after another. A source that is built already
(its `car_relationships.jsonl` exists) is passed over unless `--force` is
given, and a source that fails does not stop the rest.

`discover` prints the sources under a processed tree, one line each
(`[name, path, host]`), in the order they are built. A source is found by
the files each tool writes, at any depth, so older layouts keep building
beside current ones: a directory of event-log output, a Zeek capture, a
Plaso item or raw container, a Go tool's item or flat asset file, a memory
image's `car.db`. A `_`-prefixed staging directory is never walked, and a
name is used once.

`route` prints the files that make up one source and, for each, the maps it
is routed to and whether it is a raw log2timeline container, which its first
record says. Routing is by
file name, from the `routes` table of the embedded IR, which is made from the
list of parsers (`SSOT/model/schema/profiles.yml`): the longest name in it that
the file's name holds decides. A
`.jsonl` file whose own name matches nothing is routed by its parent
directory, which in the flat layout names the tool.

Three things the build needs that are not Go code of this module:

- **The manifests.** A manifest says how a source's rows were derived, and
  depends only on the maps. `python -m SSOT.utils.generator.gen_sources --write-go`
  renders each as the YAML document the Python pipeline wrote, into
  `internal/pipeline/source_manifests.json`, which is embedded; `make regen`
  runs it and `make drift` checks it. The engine has no YAML writer.
- **The `car.db` reader.** It is another module's binary, because it needs
  SQLite. The build runs `byakugan-anamnesis`: the one `$BYAKUGAN_ANAMNESIS_BIN`
  names, else the one beside the engine's own binary, else one on `PATH`.
- **The STIX export.** It is Python and stays Python: `build --stix` starts
  `python -m SSOT.utils.stix_export.stix export` on each finished tree and puts
  its summary in the build's, under `stix`.

How it is held to the Python pipeline it replaced:

- the vectors record what the Python module answered for 316 file names, 26 files that are or are not raw containers,
  and trees written from a list of their files, directories and links;
  `tests/test_go_pipeline.py` holds discovery and routing on the trees the
  discovery tests write to the record.
- `tests/test_go_build.py` builds every source of `tests/port_sources.py`,
  with and without `--derive`, and holds each tree to the record file by
  file (a line count and a digest), with its summary and its exit code;
  then the same for a batch, for maps and hosts named by the caller, and for three sources
  of about 3,000 events each, written at random from a seed so that many
  rows share a time, a pid, a hash or an account.

Deliberate differences from the Python pipeline:

- The sub-directories of a source are read in name order. Python read them
  in whatever order the file system lists them, so the order of a nested
  source's rows could differ from one machine to another; a directory's own
  files were always in name order.
- A failed source's error is Go's text. Python's was `<ExceptionName>:
  <message>`.
- A host directory's name is upper-cased by Go's rules (delta 9 in
  [DESIGN.md](DESIGN.md)).

Measured once, before the Python pipeline was deleted: on a source of 40,000
records (42,000 events, 51,000 relationships) the build took about 9 seconds,
against 12 to 17 for the Python pipeline with this binary as its parser. Most
of what is left is JSON encoding and garbage collection; none of it has been
tuned.

## Reading a written tree: verify and timeline

Two stages read what a build wrote and change nothing in it. Both are
ports, `internal/verify` of `byakugan/verify.py` and `internal/timeline` of
`byakugan/timeline.py`: `byakugan verify` and `byakugan timeline`.

```sh
byakugan-parse verify [CAR_DIR]
byakugan-parse timeline CAR_DIR [--out FILE] [--host H] [--after ISO] [--before ISO]
                        [--objects-only | --edges-only] [--in-range-only]
                        [--entries FILE|- | --elastic URL [--namespace NS] [--es-...]]
```

`verify` is the run-through over a tree, or over every tree under a
directory: each object that has rows has its key fields filled and its
values sane (an IP is an IP, a port a port, a SID a SID, an action one the
model gives the object), every row names the one artefact it came from, and
every edge names both ends and a verb the rules declare. It prints the
report the Python module printed, line for line, and exits the same way: 0
when every check passed, 1 when one failed, 2 when the directory holds no
tree.

`timeline` joins the object events and the relationship edges of a tree, or
of every tree under a directory, into one stream in time order, writes it
as `timeline.jsonl` and prints a one-line summary: how many entries, the
first and the last timestamp an event can really carry, and how many
entries carry one it cannot (before 1980, or after the run). It exits 0
when the timeline has entries and 1 when it has none. The order depends on
the entries alone: the instant a timestamp names, however it is written; an
object before its edges; then the entry's own JSON with its keys in order.

The timeline has a second source, Elasticsearch, read back through the
loader's inverse projection. That reader belongs to the Elastic loader and
stays Python: `--elastic URL` starts it (`python -m elastic.loader.entries`),
and `--entries FILE|-` takes entries made elsewhere. Both are filtered,
ordered and written exactly as a tree's are.

Both lean on `internal/pypath`, which holds the part of `os.path`,
`os.walk` and `glob` the Python engine was written against, so a path one
prints is the path the other prints, and a tree is found the same way: by
real path, through links to directories for the timeline and not through
them for the run-through, never into a hidden directory for the timeline.

How they are held to the Python modules they replaced:

- the verify vectors record what the Python run-through answered for 492
  values of every kind a row can hold, for 3,900 strings
  that are or are not IP addresses (well-formed ones, and the same with a
  character dropped, doubled or changed), and for 19 trees written from a
  list of their files: every check passing, every check failing, lines that
  are not rows, bytes that are not UTF-8, links, and the four it raises on.
- the timeline vectors record the lines the Python timeline wrote for 13
  trees under up to 17 sets of filters each, the order it
  puts 23 lists of entries in (or that it cannot order them), and which
  timestamps are in range.
- `tests/test_go_verify.py` and `tests/test_go_timeline.py` put the
  recorded trees through the binary, then every source of
  `tests/port_sources.py`, built, tree by tree and all of them as one: the
  report, the file, the summary and the exit code the record holds.

Deliberate differences from the Python modules:

- A directory whose path holds `[`, `*` or `?` is read as it is named. The
  Python timeline handed the path to `glob`, which reads those as a pattern
  and finds nothing.
- Two timestamps that cannot be read as an instant are ordered as text, or
  as numbers; the timeline refuses a pair that is a list or a NaN, which
  Python ordered somehow (the same rule as enrichment).
- A line nested deeper than the decoder reads is passed over by `verify`,
  where the Python module stopped.
- `--objects-only` with `--edges-only` is refused with exit code 2, in
  Go's words.

One thing the port found, in the Python as in the Go: two entries that hold
the same content with their keys in another order tie to the last, so they
are written in the order they were read. For such a pair the file depends
on where the entries came from, which the ordering otherwise rules out.

## Across sources: one entity, every property

Every stage above keeps to one source. `internal/crosssource` is the port of
`byakugan/crosssource.py`, the one stage that does not: it reads every
source's tree under a case directory and converges the rows that describe
the same entity in two or more of them. Nothing in a tree is changed.

```sh
byakugan-parse crosssource CASE_DIR [--out FILE] [--registry DB]
```

A convergence is a merged view of the rows' properties, each with the
sources that gave it, every value kept where sources disagree, and the tier
it was joined at, strongest first:

- `definitive_record`: the same record parsed by two tools. Same machine,
  object and guid, where the guid is a sensor's own id or was minted from
  the row's content under an identity that names a record or an entity
  (`spindle.EquatableAcrossSources`).
- `definitive_content`: the same bytes, by content hash, whatever object
  they came in on.
- `definitive_native_id`: a volume GUID, a hardware MAC or a USB device
  serial, from its column or from the native record (`internal/nativeids`).
- `heuristic_image`: the same binary on the same machine. A lead.

It writes `crosssource.jsonl`, prints a one-line summary by tier and by
object, and exits 0 when there are convergences and 1 when there are none.

Which machine a row belongs to is settled in this order: the host id the
parser stamped on the record; else the host id the case's L1-physical
registry records for the asset the source is named after; else the one host
id the registry lists the row's host name under; else the name itself. A
name the registry lists under two host ids names no machine and joins
nothing, and neither does an empty name or `localhost`.

The registry is a SQLite file (`.L1-physical.db` in the case directory, or
the one `--registry` names), so it is read by another module's binary, as a
memory image is: `byakugan-l1physical spindles --db PATH` prints its rows as
they are stored, and the engine reconciles them. The engine runs the one
`$BYAKUGAN_L1PHYSICAL_BIN` names, else the one beside its own binary, else
one on `PATH`; `make -C go/l1physical build` builds it. A case with no
registry never asks for it.

How it is held to the Python stage it replaced:

- the vectors record what the Python stage made of 18 cases written as the store writes them (each tier, noise that must not
  join, hosts that name no machine, sources that disagree, six of them with
  a registry), the five it raises on, 81 rows that may or may not be
  equated across sources, and three registries with the machines they
  reconcile to and the machine of 26 rows each.
- `tests/test_go_crosssource.py` puts the recorded cases through the two
  binaries, registry and all, then every source of `tests/port_sources.py`,
  built and read as one case: the file and the summary the record holds.

Deliberate differences from the Python stage:

- Host names are matched by Go's lower-casing, where Python used
  `casefold`: `ß` and `ss` were one name to Python and are two here, and a
  dotted capital `İ` is `i` here and was `i` with a dot to Python.
- A case that has a registry needs `byakugan-l1physical`, and fails without
  it. The Python stage read the registry itself.

## Behaviour: the MITRE analytics and Sigma rules

The stages above say what was logged. `internal/analytics` and
`internal/sigma` ask what was done: they read the rows of a written tree and
flag the ones that show a behaviour, each with its ATT&CK technique. They
are ports of `byakugan/analytics.py` and `byakugan/sigma.py`. The STIX
export calls the analytics; nothing calls the Sigma rules yet.

```sh
byakugan-parse analytics [--json]
byakugan-parse analytics (--car-dir DIR | --in ROWS.jsonl)
byakugan-parse analytics --catalogue
python SSOT/utils/import/detections_sigma/rules.py --rules RULES_DIR |
    byakugan-parse sigma --rules-json - [--car-dir DIR [--hits]] [--include-noisy]
```

**The analytics** are MITRE CAR's, pinned as a submodule and rendered by
`SSOT/utils/generator/go_inputs.py` into `internal/analytics/car_analytics.json`,
which is embedded. The package compiles an analytic's CAR-native pseudocode
(`search Process:Create`, then `filter ... where (...)`) to a test of a row.
Only one search with its filters compiles: an analytic that needs a join, an
aggregation, an object the model lacks, or whose pseudocode does not read is
recognised and not run, with the reason. `analytics` prints how much of the
corpus runs (43 of 102 today), as the Python module did; with `--car-dir`
it runs them over a tree and prints the hits, one JSON object a line, and
with `--in` over rows given one a line, each with its `car_object`.
`--catalogue` prints the analytics themselves, one a line: what each is, its
pseudocode, what it covers, whether it runs and, if not, why. The STIX
export makes its behaviour layer from the catalogue and the hits, which is
how it projects behaviour without importing an analytics engine of its own.

**Sigma rules** come from outside, as YAML, which this module cannot read.
The rule reader stays Python (`SSOT/utils/import/detections_sigma/rules.py`,
standalone): it writes the rules as JSON lines, with hayabusa's noisy and
exclude lists, and `sigma` compiles them to the same analytic shape. A
rule's `logsource.category` names the object it runs over, its fields are
resolved through `sigma_fields.json`, the map the engine's own artefact maps
give (generated by `SSOT/utils/generator/sigma_fields.py`), and its tags are
its coverage. `sigma` prints the report the Python module printed, and with
`--car-dir` what the rules scored; `--hits` prints the hits themselves.

How they are held to the Python modules they replaced:

- the analytics vectors record the whole corpus as the Python module
  compiled it, 30 pieces of pseudocode written to reach every branch, 50
  expressions over 20 rows, 3,000 comparisons, and every hit over 1,300 rows
  built from the corpus's own literals: 42 of the 43 runnable analytics fire
  on them. (The 43rd cannot fire: its pattern begins with `$`.)
- the Sigma vectors record 65 conditions with their tokens, 9,000 tests of a value under a modifier, and 302 rules (82 written
  to reach every branch, 220 generated from the rows' own values) as they
  compile, with the report and every hit, hayabusa's lists honoured and not.
- `tests/test_go_analytics.py` and `tests/test_go_sigma.py` put real trees
  through the binary: every test source's build for the analytics, and for
  Sigma a rules directory read by the rule reader, with the recorded report
  and every recorded hit.

Deliberate differences from the Python modules:

- A rule's regular expression that Python reads and Go does not (a
  lookaround, a backreference, an atomic group, a possessive repeat, verbose
  mode) does not run: its test never holds, and `sigma` says on stderr how
  many such patterns a corpus has. The Sigma specification asks rules to
  keep clear of these. `\uXXXX` and `{,n}` are translated.
- `\d`, `\w` and `\b` in a pattern are ASCII (the `pyre` point below).
- Rules reach the engine as JSON, so a rule Python stops on because of a
  YAML type JSON does not have (a key that is a number) compiles here.

Two things the port settled for the stages that came last (the forms of the
model, the analytics, Sigma, the cross-source stage): Python's `str.lower()`
is `record.PyLower` (the dotted capital I, and the capital sigma that ends a
word, are lower-cased as Python does), and a case-blind pattern takes the
dotted and the dotless i for an i, as Python's does. Enrichment, the derived
pass and the markers still lower-case by Go's rules (delta 9 in
[DESIGN.md](DESIGN.md)).

## The `car.db` reader

Reading an Anamnesis `car.db` needs SQLite, and this module has no
dependencies. So a sibling module reads the file, `go/anamnesis`, with the
same pure-Go driver `go/l1physical` uses (`modernc.org/sqlite`, no cgo). It
prints the rows as they are stored, one line of JSON each, and knows nothing
of the model, so it does not depend on this module and cannot fall behind it.
What a row means is said here, in `internal/anamnesis`, the Go port of
`load_anamnesis_car` in `byakugan/readers.py`.

```sh
make -C go/anamnesis build                         # writes go/bin/byakugan-anamnesis
byakugan-anamnesis --in car.db [--skip TABLE]      # the rows
byakugan-parse anamnesis --in car.db [--image NAME]    # the events it makes of them
```

`byakugan-parse store-export --in -` takes the events as they are. The
events in `internal/anamnesis/testdata/anamnesis_vectors.json` were recorded
from the Python reader before it was retired, and
`tests/test_go_anamnesis.py` holds both programs to them, to the rows Python's
own SQLite reads, and to the record.

Deliberate differences from the Python reader:

- **No value stops the reading.** What was carved out of memory can be anything.
  Text that is not UTF-8 has U+FFFD for what is not, and a BLOB is given in hex. A
  native record that is not an object is kept in one, under `unconverted`.
- **Each value has the kind its column has** in a stored row (`internal/kinds`).
  Python handed it on as SQLite holds it: a truth value as 1, and an address as a
  number until it is too large for one.
- **A missing file is an error.** Python would create an empty database. The file
  is opened read-only.

## Asking a stage what it makes

A stage command writes its files, or prints a summary. Each can also be
asked for what it makes of an input by itself, with nothing written:

```sh
byakugan-parse build --in FILE|DIR --out DIR --parsed            # the events a source parses to, before enrichment
byakugan-parse resolve --spec MARKER_JSON --in RECORDS.jsonl     # a map's marker over records
byakugan-parse native-ids --values --in VALUES.jsonl             # what each identifier's reading makes of a value
byakugan-parse relationships --print --in EVENTS.jsonl           # the declared edges, as made
byakugan-parse derive --stage links|actors|reconstruct --in EVENTS.jsonl [--observed JSON]
byakugan-parse derive --content (--car-dir DIR | --in EVENTS.jsonl)
byakugan-parse analytics --filter EXPR --in ROWS.jsonl           # a filter expression, row by row
byakugan-parse analytics --catalogue | --in ROWS.jsonl
byakugan-parse sigma --rules-json RULES --catalogue | --in ROWS.jsonl --hits
```

They are how a test states what it expects of one stage, and how the STIX
export gets the content entities, the analytics and the behaviour hits.
`tests/engine.py` gives them the names the tests use (`enrich.enrich`,
`superset.edges_from_events`, `sigma.compile_rule` and so on): a behaviour
test asks the engine through it.

## Tests

`make -C go test` replays the committed vectors under each package's
`testdata/` — recorded from the Python reference engine before it was retired,
so they are the byte-level spec now — and `TestRegistryAgainstIR` /
`TestEveryRegisteredPredicateHasAVector` hold the predicate registry complete
against the IR. The CAR behaviour is exercised end to end by the Python
tests (`pytest -q`), which drive this binary through `tests/go_engine.py`
(the maps) and `tests/engine.py` (every other stage).

There is no second engine to compare against any more: the Python engine
(`byakugan/`) is deleted. Two records hold this engine to that one:

- **The vectors** under each package's `testdata/`: what each Python stage
  returned for inputs written to reach every branch. They are frozen:
  nothing records them again. `go test` replays them against the packages
  and `tests/test_go_*.py` against the binaries.
- **`tests/golden/`**: what the engine writes for real sources, whole builds
  and every command that reads one: an exit code and a summary as written,
  every file by its line count and digest. It was recorded from this engine
  and, before the Python engine was deleted, made again by that engine entry
  by entry: all 460 were the same.

A change to what the engine writes fails `tests/test_go_*.py`. When the
change is meant, `make golden` records it again, and the diff of
`tests/golden/` says which files of which builds moved. A vector that a
meant change moves has to be changed with it, by hand, because nothing
records the vectors again: a new field of an object, which the store writes as
a column, moves the events of every vector that has that object. An update
mode in the Go tests, which writes what the engine returns back into the
vector, would make each vector a second golden file. Whether to have one is not
decided.

### Fuzz tests

Evidence can be made by whoever is being looked for, and a memory image or a file
that was cut off is damaged without anybody's doing. So one rule holds for all that
reads it: **an odd record costs itself, and no other.** It does not stop the build of
its source, let alone the engine. What it cannot supply is empty, and what it says
instead is kept in `native`.

The fuzz tests put made-up input through the code until it breaks that rule:

| test | in | puts |
| --- | --- | --- |
| `FuzzOddValue` | `internal/pipeline` | one odd value into a valid record of any parser, through a whole build |
| `FuzzBuild` | `internal/pipeline` | any bytes into a file of any parser, through a whole build |
| `FuzzMemoryImage` | `internal/pipeline` | one odd value into a row of a memory image, through a whole build |
| `FuzzRule`, `FuzzPseudocode` | `internal/sigma`, `internal/analytics` | an odd value into a Sigma rule, any text into the logic of an analytic |
| `FuzzDecode`, `FuzzWritten`, `FuzzIn` | `internal/pyjson`, `internal/carmodel`, `internal/nativeids` | anything into the JSON reader, the forms, the finders of ids |
| `FuzzRow`, `FuzzDamaged` | `go/anamnesis` | any value into a `car.db`, and a `car.db` with other bytes |
| `FuzzRegister` | `go/l1physical` | what a disk may say of itself, for a case folder of any name |

A build has to finish, its tree has to be one that every reader of a tree takes, with
each value of the kind and in the form of its column, and a second build has to give
the same files.

`go test` tries the inputs that are committed. To look for new ones:

```sh
cd go && go test -run '^$' -fuzz '^FuzzOddValue$' -fuzztime 2m ./internal/pipeline
```

An input that breaks something is written to `testdata/fuzz/` beside the test. Commit it
with the repair, under a name that says what it is: from then on every test run tries
it. Valid records to start from are in `internal/pipeline/testdata/records.jsonl`, one for
each thing that a map makes: a new map adds its own.

## Benchmark

Measured once, while the Python parse path still existed: a since-retired
`scripts/bench-parse.py` synthesised a corpus from the parity fixtures, proved
both sides emitted **byte-identical output on a head slice of that very corpus**
before timing anything, then timed the frozen pre-migration Python path against
this binary (best wall clock of three runs per side, both writing to
`/dev/null`, each a fresh child process; CPU time from the child's rusage, peak
RSS from its `/proc/<pid>/status` VmHWM). The script went with the parity
harness and the Python path it measured; the numbers stay as the record of
what the move bought.

| corpus | input | records | events | Python wall (cpu) | Go wall (cpu) | wall speed-up | peak RSS py / go |
| --- | --- | --- | --- | --- | --- | --- | --- |
| EvtxECmd Security -> evtx_security | 98 MiB | 200,000 | 120,000 | 7.81 s (7.81) | 6.52 s (9.62) | **1.20x** | 21.5 / 11.9 MiB |
| Zeek conn.json -> zeek_conn | 63 MiB | 150,000 | 130,000 | 6.09 s (6.08) | 5.26 s (7.93) | **1.16x** | 21.6 / 11.7 MiB |
| raw l2t container -> split-l2t | 155 MiB | 400,000 | 6 tables | 8.92 s (8.91) | 8.56 s (9.05) | **1.04x** | 18.2 / 10.0 MiB |
| l2t L2tFilestat table -> l2t_filestat | 48 MiB | 82,155 | 76,678 | 7.85 s (7.83) | 4.11 s (5.78) | **1.91x** | 22.3 / 12.1 MiB |

Host: Intel Xeon @ 2.80GHz, 4 vCPU · Linux 6.18.44 · CPython 3.11.15 · go1.24.7
— a shared cloud VM, so the absolute seconds are host-specific; the ratios are
what travels. The Python column carries interpreter start-up and import cost
(~0.25 s), exactly as the pipeline used to pay it per source.

Read honestly, that is a **modest win, not an order of magnitude**, and the
shape of it is worth knowing before optimising anything here:

- The margin tracks how much MAPPING work a record carries. The l2t table row
  (many marker resolutions, predicates and identity per record) is ~1.9x; the
  `split-l2t` row is JSON decode + re-encode and almost nothing else, so the two
  implementations are level (1.04x) — Go buys nothing where CPython's C-coded
  `json` already does the work.
- Go spends MORE CPU than Python on three of four corpora while finishing sooner
  in wall clock: the runtime's collector runs on other cores. On a machine with
  no spare core the wall-clock win would shrink toward the CPU ratio.
- Peak RSS is roughly halved on every corpus, and both sides stream — neither
  grows with input size.
- The ceiling is deliberate: this engine reproduces CPython's `json` and `str()`
  byte for byte (ordered objects, Python-identical float and escape rendering,
  a boxed value model — see `internal/pyjson`). Fidelity is the product; speed
  is the bonus. The honest reason to have moved the stage is that ingestion is
  now one self-contained, testable binary with a byte-pinned contract, with a
  ~1.0–1.9x wall-clock and ~2x memory improvement on top.

## Dependencies

`go.mod` is this engine's requirements file and it is **stdlib-only** — no
`require` block, no third-party modules, and therefore no `go.sum` (CI sets
`cache: false` for exactly that reason). The mapping tables it needs are not
fetched either: `internal/ir/ir.json` is embedded at build time. Upgrading the
Go side means bumping the `go` directive in `go.mod` (CI reads the toolchain
version from it; update the prerequisite in CONTRIBUTING.md), then re-running
`make -C go build test` and `pytest -q`.
`tests/test_requirements_sync.py::test_go_module_is_stdlib_only` fails the
moment a third-party module or a `go.sum` appears, so this paragraph cannot go
stale. The Python side's inventories are `requirements.txt` and
`requirements-dev.txt` at the repo root.

Code that needs a third-party module lives in a sibling module with its own
`go.mod` and `go.sum`: `go/l1physical` and `go/anamnesis`, both for SQLite.
Each builds a small binary the engine runs when it has a SQLite file to
read (`byakugan-l1physical` for a case's registry, `byakugan-anamnesis` for
a memory image's `car.db`), so an image that runs the engine ships four
binaries from `go/bin/`: `byakugan`, `byakugan-parse`, which the Python tools
ask for a tree's analytics and content, and the two readers. `make build` at
the repository root builds them.

Neither depends on this module, nor this module on them: a module that is
released on its own is built from what is published, so one that needed another
at the same commit could not be. They hand each other JSON.

The package `carmodel` is for programs outside this repository
(`github.com/Get-Sybers/Byakugan/go/carmodel`): the header, the objects, the
other rows and the shape of a `car.db`, as this module itself has them from the
one generated `car_model.json` (`internal/carmodel`). A program that writes or
reads CAR rows imports it at a pinned version of this module (a tag
`go/vX.Y.Z`) instead of keeping a copy of the model. Anamnesis does. `Written`
gives it a value as a row has it. This module
has no dependencies, so it brings in nothing else.

This module also stays clear of `encoding/json`: it decodes with its own
`pyjson`, and the vulnerability scan fails if a flawed standard-library
function becomes reachable.

## Regenerating the IR

The map tables live in `internal/authoring`; regenerate the embedded ir.json
from them (byte-identical, committed) and gate drift in CI with:

```sh
make -C go gen-ir          # rewrites internal/ir/ir.json from the authoring layer, then rebuilds
make -C go gen-ir-check    # CI drift gate (byakugan-parse gen-ir --check)
make -C go ir-check        # the embedded IR matches ir.json; every predicate has a Go port
```

`gen-ir` builds the engine twice: once to compile the authoring tables that
write the file, once more to embed what was written. From the repository
root, `make regen` runs it and then every generator that reads the IR.

```sh
make regen                 # the schema's build, gen-ir, every other generator, then every drift gate
```

The Go predicate/marker replay vectors under
`go/internal/predicates/testdata/` and `go/internal/markers/testdata/` are
committed static fixtures: nothing generates them, and a new case is written
by hand. The CAR behaviour is exercised end to end by the Python map tests,
which drive `byakugan-parse` directly (tests/go_engine.py).

## Known, deliberate deltas from Python

The parse stage's are numbered in [DESIGN.md](DESIGN.md) ("The deltas"); those
of the later stages are in the sections above. The ones that bite most often:

- `pyre`: Go's `\d`/`\w`/`\b` are ASCII-only where Python 3's are
  Unicode-aware. No mapping pattern relies on non-ASCII digits/words; the
  recorded vectors would catch a regression.
- `pyjson` stores a decoded lone surrogate as WTF-8 so it re-encodes
  identically; the parity vectors are lone-surrogate-free by design.
- `pyjson` reads lists and objects nested 9,998 deep and refuses deeper
  ones with `ErrTooDeep`. That is where CPython 3.13's `json.loads` raises
  `RecursionError`; other Python versions draw the line elsewhere. The record of a
  source may be 900 deep (`DecodeRecord`): its row is a few levels deeper, and has to
  be read by every Python the tools run on, of which 3.11 stops at 994.
- `nativeids` inherits the `pyre` point. The case of what it finds is the
  form's (`carmodel.Form`), which gives capital letters by Go's rules, where
  Python's map a few letters to more than one (`ß` to `SS`). No form with
  capital letters takes such a letter.
- `enrich` lower-cases the same way and refuses a time it cannot order: see
  [Enrichment, step by step](#enrichment-step-by-step).
- `superset` and `derive` refuse the same times, and `derive` inherits the
  `pyre` point for the digits of a SID: see [Relationships](#relationships).
- A hex number is read when it has no more than 4,300 digits in base 10, the
  limit that CPython and `pyjson` both have there. CPython has none for hex.
- A record that Python stopped on is one with a value missing: an infinite
  process id or offset, DNS answers that are a number, a line that is no record.
- `verify` and `timeline`: see
  [Reading a written tree](#reading-a-written-tree-verify-and-timeline).
- `crosssource`: see
  [Across sources](#across-sources-one-entity-every-property).
- `analytics` and `sigma`: see
  [Behaviour](#behaviour-the-mitre-analytics-and-sigma-rules).
