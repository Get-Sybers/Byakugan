# Architecture

## Principles

- **Artefact ≠ processor.** Maps are keyed to the *artefact* (the Windows event
  log, the filesystem, a flow), never to the tool that parsed it. EvtxECmd and
  log2timeline share one set of event-log maps via a format adapter
  (`go/internal/adapt`, in the parse engine), verified to produce byte-identical
  CAR from the same evidence. A new processor for a mapped artefact is a new *adapter*, never
  a second map set.
- **One source → one tree.** Enrichment is self-contained within a source;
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
`store.Store` (the object events) and `superset.Store` (the relationship
instances) — and writes only the materialised JSONL tree. The engine has no
SQLite store of its own. Two sibling modules read the SQLite files it is
handed: `go/anamnesis` an Anamnesis `car.db`, which is Anamnesis's own output
format, and `go/l1physical` the registry of a case's evidence.

- **`store.Store`** — the CAR **object** events: one in-memory list per CAR
  object, one row per finished CAR event, exported as one `car_<object>.jsonl`
  each.
- **`superset.Store`** — the **relationship instances** the cascade
  produces between the object events — `source → relationship → target` edges,
  timestamped, linking the object rows by guid: a second, more granular
  *relationship* timeline, exported as `car_relationships.jsonl` (always
  written, even empty — the build's done-marker) and, with `--derive`,
  `car_inferred.jsonl` and `car_content.jsonl`.

That materialised JSONL tree — never the in-memory stores behind it — is the
one contract every consumer reads: downstream ingestion, `go/internal/verify`,
`go/internal/timeline`, `elastic.loader.load`, `SSOT.utils.stix_export.stix`, `go/internal/crosssource`.

## The served store: Elasticsearch, with the graph as documents

A tree is served from Elasticsearch: the `logs-car.*` data streams, one for each
object, and the relationships as documents of their own (`logs-car.rel-*`), each
with an id that is made from the row ([elastic/README.md](../elastic/README.md)).
No graph database is added, for these reasons:

- Elasticsearch is the stack that DX_DFIR already runs, with Kibana for the
  timeline. A graph database would be a second server, a second query language
  and a second surface to back up and to guard, and nothing in any repository
  asks it a question.
- The detection rules ([rules/](../rules/README.md)) are written against the
  ECS fields that the projection gives.
- The enrichment cascade has already made every relationship a timestamped
  row before anything is stored. So the store has to hold edges and answer
  term queries on their two ends, and `LOOKUP JOIN` puts an edge beside a row.
  The pivots that are run are one or two hops over those edges. Elasticsearch
  does not traverse, and a graph database wins only on deep traversal of
  variable length, which no consumer does.
- For a consumer that does want a graph, such as OpenCTI, the STIX export is
  the exchange ([STIX-Exchange.md](STIX-Exchange.md)). It reads the tree, not
  the store.

## Components

| | |
| --- | --- |
| `SSOT/model/` | the model, written by hand: the LinkML schema, and the rules, the identities and the lists beside it |
| `SSOT/utils/generator/build.py` | writes from it what the engine, the loader, Elasticsearch and the STIX export use |
| `go/internal/carmodel` | the model as the engine has it: the objects, the header, the other rows, and how each value is written |
| `SSOT/utils/generator/build_data_model.py` | reads MITRE's two models from the pinned files: CAR's 13 objects, and what CAR and ATT&CK have together (38), with ATT&CK's relationships |
| `go/internal/authoring/` → `go/internal/ir/ir.json` | the declarative per-artefact maps, authored in Go (one `maps_<family>.go` per family, predicates in `go/internal/predicates/`) and serialised to the IR the engine embeds; `SSOT/utils/generator/mappings/` decodes the same tables from `ir.json` for the Python introspection consumers |
| `go/internal/normalize` | makes one event of one record: the variant, the action, the columns in order, the native record, the guid, then the kind and the form of each column's value (`go/internal/kinds`). The resolver that runs a map's markers is `go/internal/markers` |
| `go/` | the engine (`make build`): `go/bin/byakugan`, the command, and `go/bin/byakugan-parse`, which runs one stage at a time. It was held to the Python engine byte for byte before that was deleted; the committed vectors and `tests/golden/` are the spec now ([go/README.md](../go/README.md)) |
| `go/cmd/byakugan`, `go/internal/contract` | the command and its sub-tools (`build`, `timeline`, `verify`, `car-vocab`, `load`, and the four of the STIX exchange), each run by its `BYAKUGAN_<SUBTOOL>_*` variables and ending in one summary line |
| `SSOT/model/relationships/relationships.yml` | the within-source cascade & inheritance rules, as data |
| `SSOT/model/relationships/cascade_relationships.yml` | the CAR-action → ATT&CK-verb bridge for relationship instances |
| `go/internal/enrich` | the cascade: identity, two-tier owner/parent links, LUID auth↔session join, file→process, null-only inheritance, dedupe |
| `go/internal/superset` | the in-memory `superset.Store`: materialises relationship instances, exports `car_relationships.jsonl`, `car_inferred.jsonl` and `car_content.jsonl` |
| `go/internal/derive` | the derived pass (`--derive`): the links that are worked out from an identity two rows share, the nodes no row is about, and the content that rows have in common |
| `SSOT/utils/generator/sources_model.py` + `gen_sources.py` | generates the per-source manifests (objects/actions/properties + provenance) from the maps |
| `go/internal/store` | the in-memory `store.Store` + `car_<object>.jsonl` export/read-back |
| `go/internal/pipeline` | source discovery, routing, batch mode; drives the parse engine per file |
| `go/internal/nativeids` | mines the native join keys no CAR field carries (volume GUID, hardware MAC, USB serial) out of `native` |
| `go/internal/crosssource` | the opt-in end stage: converges rows of different sources that describe one entity, by tier, with host identity reconciled over the L1-physical registry |
| `go/l1physical` | the registry of a case's evidence: its table, which is generated from `SSOT/model/spindle/l1_physical.yaml`, its writer and its reader, and `byakugan-l1physical`, through which the cross-source stage reads it ([L1-Physical-Registry.md](L1-Physical-Registry.md)) |
| `go/anamnesis` | reads the `car.db` that Anamnesis writes for a memory image ([Anamnesis-Interchange.md](Anamnesis-Interchange.md)) |
| `go/internal/verify`, `go/internal/timeline` | the run-through of a written tree against the model, and the one timeline of its rows and relationships |
| `go/internal/analytics`, `go/internal/sigma` | the runnable analytics of MITRE CAR, and Sigma rules, over the rows of a tree |

## Coverage

What goes in, and what becomes of it, is on three generated pages:
[what each kind of evidence is and shows](ingest-sources/Artefact-Classes.md),
[what each parser writes](ingest-sources/Parser-Profiles.md) and
[what each map makes of it](ingest-sources/Model-Mapping.md), which has every
map with the object, the actions and the columns it fills. Event logs are read
by the same maps whether goevtx, EvtxECmd or Plaso parsed them. A memory image
comes as the `car.db` that Anamnesis wrote, with its links as they are.

Records with no canonical CAR object/action are routed to nothing **explicitly**
(known, not unknown); their rows stay raw. Unvalidated inference specs live in
`docs/to-be-validated/` until confirmed against real evidence.
