# Architecture

## Principles

- **Artefact ≠ processor.** Maps are keyed to the *artefact* (the Windows event
  log, the filesystem, a flow), never to the tool that parsed it. EvtxECmd and
  log2timeline share one set of event-log maps via a format adapter
  (`go/internal/adapt`, in the parse engine), verified to produce byte-identical
  CAR from the same evidence. A new processor for a mapped artefact is a new *adapter*, never
  a second map set.
- **One source → one database.** Enrichment is self-contained within a source;
  no source ever depends on another being present. Cross-source correlation is a
  separate, opt-in end stage over the finished trees (`go/internal/crosssource`,
  [CAR-CrossSource.md](CAR-CrossSource.md)).
- **Grab maximally, never fake.** Every record that carries a valid CAR object +
  a canonical action is normalised (file MAC times and browser visits as much as
  process creations); nulls and duplicates are fine. What a record cannot supply
  stays **null** (never a near-miss); a record with no canonical action stays raw
  (never an action-less phantom). The only floor is that the object must exist in
  the model.
- **The model is written once, as data.** The rows, the rules, the identities and the
  parsers are in `SSOT/model/`, in [seven layers](datamodel/Layers.md), and what the
  engine, the loader and the exporter use is generated from there
  ([DataModel.md](DataModel.md)). A check fails when a generated file differs. The
  engine has the mechanics, and the data has the rules.
- **Confidence is explicit.** Every enrichment link is tagged `definitive` (a
  natively-carried guid) or `heuristic` (a pid + create-time-window match).

## The materialised tree + the in-memory engine

Byakugan is an elastic engine: for the duration of one source's build it holds
that source's finished CAR events and relationship edges **in memory** —
`store.CarStore` (the object events) and `superset.SupersetStore` (the
relationship instances) — and writes only the materialised JSONL tree.
There is no SQLite anywhere in the engine (the one exception is
`go/anamnesis`'s read of an Anamnesis `car.db` — Anamnesis's own output
format, a component boundary, not Byakugan's store).

- **`store.CarStore`** — the CAR **object** events: one in-memory list per CAR
  object, one row per finished CAR event, exported as one `car_<object>.jsonl`
  each.
- **`superset.SupersetStore`** — the **relationship instances** the cascade
  produces between the object events — `source → relationship → target` edges,
  timestamped, linking the object rows by guid: a second, more granular
  *relationship* timeline, exported as `car_relationships.jsonl` (always
  written, even empty — the build's done-marker) and, with `--derive`,
  `car_inferred.jsonl`.

That materialised JSONL tree — never the in-memory stores behind it — is the
one contract every consumer reads: downstream ingestion, `go/internal/verify`,
`go/internal/timeline`, `elastic.loader.load`, `SSOT.utils.stix_export.stix`, `go/internal/crosssource`.

## Components

| | |
| --- | --- |
| `SSOT/model/` | the model, written by hand: the LinkML schema, and the rules, the identities and the lists beside it |
| `SSOT/utils/generator/build.py` | writes from it what the engine, the loader, Elasticsearch and the STIX export use |
| `go/internal/carmodel` | the model as the engine has it: the objects, the header, the other rows, and how each value is written |
| `SSOT/utils/generator/build_data_model.py` | reads MITRE's two models from the pinned files: CAR's 13 objects, and what CAR and ATT&CK have together (38), with ATT&CK's relationships |
| `go/internal/authoring/` → `go/internal/ir/ir.json` | the declarative per-artefact maps, authored in Go (one `maps_<family>.go` per family, predicates in `go/internal/predicates/`) and serialised to the IR the engine embeds; `SSOT/utils/generator/mappings/` decodes the same tables from `ir.json` for the Python introspection consumers |
| `go/internal/normalize` | the marker DSL constructors and value normalisers — the introspection substrate for `sources_model`, `spindle` and `sigma`; the resolver that runs the markers at parse time is `go/internal/markers` |
| `go/` | the **parse engine** (`go/bin/byakugan-parse`, `make -C go build`): line reading, the format adapters (Plaso winevt(x) → EvtxECmd shape; jump lists), l2t container splitting, the marker resolver and the spindle identity — proven byte-identical to the Python path it replaced before that path was retired; the committed Go vectors are the spec now |
| `SSOT/model/relationships/relationships.yml` | the within-source cascade & inheritance rules, as data |
| `SSOT/model/relationships/cascade_relationships.yml` | the CAR-action → ATT&CK-verb bridge for relationship instances |
| `go/internal/enrich` | the cascade: identity, two-tier owner/parent links, LUID auth↔session join, file→process, null-only inheritance, dedupe |
| `go/internal/superset` | the in-memory `SupersetStore`: materialises relationship instances, exports `car_relationships.jsonl`/`car_inferred.jsonl` |
| `SSOT/utils/generator/sources_model.py` + `gen_sources.py` | generates the per-source manifests (objects/actions/properties + provenance) from the maps |
| `go/internal/store` | the in-memory `CarStore` + `car_<object>.jsonl` export/read-back |
| `go/internal/pipeline` | source discovery, routing, batch mode; drives the parse engine per file |
| `go/internal/nativeids` | mines the native join keys no CAR field carries (volume GUID, hardware MAC, USB serial) out of `native` |
| `go/internal/crosssource` | the opt-in end stage: converges rows of different sources that describe one entity, by tier, with host identity reconciled over the L1-physical registry |
| `go/l1physical` | the L1-physical registry's DDL and read path ([L1-Physical-Registry.md](L1-Physical-Registry.md)) |

## Coverage

| artefact | CAR objects filled |
| --- | --- |
| Windows event logs (goevtx, EvtxECmd **and** Plaso — same maps) | authentication (logons, Kerberos, NTLM), user_session, process, service, http (BITS), file/module/flow (audit + WMI + SMB), and Sysmon process/flow/file/registry/module/driver/thread |
| Zeek | flow (conn, dns, ssl), http, email (content-gated), file (files, x509) |
| Plaso execution artefacts (prefetch/amcache/appcompatcache/userassist/bam/cron) | process (shimcache rows labelled `execution_inferred`; the amcache Link Time row is a timestamp-less file record carrying `compile_time`) |
| Plaso filesystem + sessions (filestat/mft/usnjrnl/utmp/ssh/fsevents) | file, user_session |
| Plaso registry, shell items, PE, OLE | registry, file; the Services key also as service and driver state rows |
| Plaso browser/download (IE, Firefox, Java idx) + lnk + recycle bin | http, file |
| RECmd (registry), SRUM | registry, flow, process |
| gowindowlicker: Recycle Bin, ShimCache, Amcache, shortcuts | file, process |
| memory (Anamnesis `car.db`) | passthrough — all memory objects, links preserved |

Records with no canonical CAR object/action are routed to nothing **explicitly**
(known, not unknown); their rows stay raw. Unvalidated inference specs live in
`docs/to-be-validated/` until confirmed against real evidence.
