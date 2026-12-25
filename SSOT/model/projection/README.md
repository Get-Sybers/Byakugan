# `SSOT/model/projection/` — the CAR → ECS boundary contract

**Hand-authored. Validated by `validate_elastic.py` and rendered to `elastic/`
by `render_elastic.py`, both in `SSOT/utils/generator/`. Owned by Byakugan.**

This directory is the one place that decides *how a finished MITRE CAR event
lands in Elastic*: the mapping of every CAR object and every CAR field onto
**Elastic Common Schema 8.x** (`ecs.version: 8.11.0`). It is the boundary
contract `byakugan load` (`elastic.loader.projection`) projects by to write
CAR events into Elastic as `logs-car.<object>-*` data streams — one data
stream per CAR object, one ECS document per CAR event row, no envelope — and
the source the repo-root [`elastic/`](../../../elastic/README.md) config tree
(templates + the Byakugan Kibana space) is rendered from.

A projection is a *decision* (which ECS field is the honest home for
`thread.start_address`? none — so it stays native), and decisions are
authored, reviewed and versioned by hand.

**Where each column and field goes is written on it, in the schema**: the
header's columns (`SSOT/model/car/header.yaml`), each object's fields
(`SSOT/model/car/objects/<object>.yaml`), and the columns of the
relationship, inferred-node and content-node rows
(`SSOT/model/relationships/rows.yaml`). So a column and its home cannot drift
apart: there is one list of each. What is written in this folder is what is
not per column or per field. `validate_elastic.py` holds all of it to the model
and fails the build on drift.

## Layout

```text
SSOT/model/projection/
├── README.md                      this file
├── conventions.yml                cross-cutting rules: data-stream shape, the constants,
│                                  the car.* custom namespace, precedence/coercion rules
│                                  (the header, each object's fields and the relationship,
│                                  inferred-node and content-node rows are in the schema:
│                                  ../car/header.yaml, ../car/objects/<object>.yaml,
│                                  ../relationships/rows.yaml)
└── rel_lookup.yml                 the car-relationships LOOKUP index (one row per edge-endpoint) — a
                                   NATIVE-Elastic ES|QL LOOKUP JOIN layer over the relationship rows

SSOT/utils/generator/              the scripts (the model folder holds only the model)
├── validate_elastic.py            the drift check (pyyaml only) — exit 1 on any problem
└── render_elastic.py              renders the repo-root elastic/ tree from the contract (pyyaml only)
                                   — --check for drift

elastic/                           GENERATED, committed (see elastic/README.md)
├── elasticsearch/templates/
│   ├── component/                 logs-car@header, logs-car@<object> (13), @rel, @inferred, @content
│   ├── index/                     logs-car-<object> (13), -rel, -inferred, -content
│   └── lookup/                    car-relationships (index.mode: lookup; the ES|QL LOOKUP JOIN layer)
└── kibana/dashboards/byakugan/    the Byakugan Kibana space: space.json + its saved objects
```

## The shape of the contract

### The header: in the schema

Each column's home is on the column, in `SSOT/model/car/header.yaml`
(`ecs_field`, `es_type`, `ecs_also`, `ecs_note`). The decisions:

- **Identity.** `timestamp → @timestamp`, `car_action → event.action` (the CAR
  verb, verbatim), `guid → event.id` (and, for `process`, `process.entity_id`),
  `owning_guid → process.entity_id` (the owning/acting process — in ECS the
  `process.*` block on a file/registry/module/… event *is* the process that
  acted), `parent_guid → process.parent.entity_id` (a MITRE `process` field, on
  the process object). The process object's addition to `guid`'s home is in its
  own module, on `guid`.
- **Provenance / scope.** `source_artefact → event.provider`,
  `source_host → host.name`; `event.dataset` / `data_stream.dataset` are the
  constant `car.<object>`.
- **Confidence.** `link_confidence → car.link_confidence` (float:
  `definitive = 1.0`, `heuristic = 0.5`, the `es_value` of each value of the
  `LinkConfidence` enum) plus the verbatim word in `labels.link_confidence`. Deliberately *not* `event.risk_score` — it measures
  the owner/parent join, not event risk, and the Detection Engine's
  `risk_score_mapping` would otherwise read it as such.
- **Native.** `native → car.native` (ECS `flattened`): the source-evidence bag,
  keys verbatim. CAR *object* fields ECS cannot home land at
  `car.<object>.<field>` with a declared type. **Nothing homeless is dropped.**

### `conventions.yml`

- **The custom namespace**: every `car.*` path, declared. A header column whose
  home is a `car.*` path must be declared there, with the same type.
- **Rules** the projection relies on: `one_home`, `fallback` (explicit
  precedence when two CAR fields share an ECS target), `coercion` (an
  unparseable value for a typed ECS field is kept verbatim under `car.*`),
  `verbatim` (only ECS-demanded normalisations, each called out on its entry),
  `nulls`, `event_action`.
- The **data-stream shape** (`logs-car.<object>-<namespace>`, the constants
  stamped on every document, a recommended deterministic `_id`). Each object's
  `event.category` is on its class, in the schema (`ecs_category`).

### An object's fields: in the schema

```yaml
# SSOT/model/car/objects/process.yaml
classes:
  Process:
    is_a: CarRow
    annotations:
      car_object: process
      es_data_stream: logs-car.process-*
      ecs_category: process            # ECS event.category for the object
    attributes:
      command_line:
        description: ...
        annotations:
          ecs_field: process.command_line   # its ONE primary ECS home ...
      user:
        annotations:
          ecs_field: user.name
          ecs_also: related.user            # ... plus optional unconditional copies
      uid:
        annotations:
          ecs_field: user.id
          ecs_fallback: true                # shares user.id with `sid`: fills it only when sid is null
      integrity_level:
        annotations:
          es_native: true                   # ECS has no honest home -> car.process.integrity_level
          es_type: keyword                  # its mapping type there
          es_rationale: ECS has no process integrity-level field ...
enums:
  ProcessAction:
    permissible_values:
      create:
        annotations:
          ecs_event_type: start             # every car_action has its event.type
```

`python -m SSOT.utils.generator.build` writes these as
`elastic/loader/car_projection.json`, in the shape the `objects/<object>.yml`
files had (`fields:` entries with `car`, `ecs`, `also`, `fallback`, `native`,
`type`, `rationale`), which is what the loader, `validate_elastic.py` and
`render_elastic.py` read.

An entry is **mapped** (`ecs:`) or **native** (`native: true` + `rationale` +
`type`) — never both, never neither. `derived:` entries name ECS fields the
loader builds from CAR data that is not a field of its own (e.g.
`http.request.method` from `car_action`).

### Namespace decisions, per object

| object | ECS home | native (`car.<object>.*`) |
| --- | --- | --- |
| authentication | `user.*` = the account **being authenticated**, `source.user.*` = the initiating account, `related.user`, `event.outcome`, `source.domain`, `destination.domain` | `method`, `user_type`, `target_user_type` |
| driver | `file.*` (the driver image; ECS has no driver object), `file.code_signature.*`, `process.pid` | `base_address` |
| email | `email.*` (sender = envelope, from = header, to = envelope recipient), `source/destination.*` | `dest`-vs-`to` overflow, `server_relay`, `message_links`, `src_domain`, `message_body` |
| file | `file.*`, `file.hash.*` (the file's own hash), `process.*` (the acting process) | `previous_creation_time`, `content` |
| flow | `network.*`, `source.*` (initiator), `destination.*` (responder), `event.start/end`, `process.*` | `content`, `proto_info`, `tcp_flags` |
| http | `url.*`, `http.*`, `user_agent.*`, `source.ip` | — |
| module | `dll.*` (+ `file.*` copies, as Elastic's Sysmon 7 does), `process.*` | `base_address` |
| process | `process.*`, `process.parent.*`, `process.hash.*`, `process.code_signature.*`, `user.*` | `integrity_level`, `access_level`, `call_trace`, `target_guid/pid/address/name` (ECS has no target-process block) |
| registry | `registry.*` (key verbatim; hive abbreviated per ECS), `process.*` | `new_content` |
| service | `service.name`, `process.*`, `user.*`; Windows-service specifics arrive via `car.native` | — |
| socket | `source.*` = local end, `destination.*` = remote end, `network.transport/type`, `event.outcome` | — |
| thread | `process.*` = the **acting** process/thread, `dll.*` for the start module | `tgt_pid`, `tgt_tid`, every stack/start address, `start_function` |
| user_session | `user.*`, `related.user`, `source/destination.*`, `event.outcome` | `login_id` (the LUID join key), `login_type` |

Recording where ECS *lacks* a field is the point of a hand-authored contract:
a bad mapping is worse than an honest `native`.

## Validating

```sh
python -m SSOT.utils.generator.validate_elastic      # exit 1 + a problem list on drift; one-line summary on success
pytest -q tests/test_projection_contract.py tests/test_projection_rel_lookup.py tests/test_schema.py   # the same, as tests
```

`validate_elastic.py` asserts: every CAR object has a file and there is no orphan
file; every `object_field` has exactly one entry and no entry names a field the
object does not have; every common-header field is projected; `ecs:` paths are
ECS-shaped (a known ECS 8.x top-level field set — `car.*` homes must be
`native: true`, never an `ecs:` path); shared targets declare `fallback: true`;
`event_defaults` cover every `car_action` and only those; `derived:` sources
exist. The same run also checks the projections of the relationship, inferred-node and content-node rows: their
`fields:` cover exactly the exported `relationship` / `inferred_node`
column lists (no dup, no unknown key), every entry's `type:` is explicit, the
`document_id.recipe` names real source columns, and `constants:` carries the
data_stream identity. The type of a path is not checked here: it is the
`es_type` its field states in the schema, and the build holds one path to one
type. It also checks `rel_lookup.yml` (the car-relationships LOOKUP-index
projection): `index.mode: lookup`, join keys that are ECS-shaped and mapped,
each field a `path` + `type`, and a `document_id.recipe` over `REL_COLUMNS` plus
its declared synthetics — while `tests/test_projection_rel_lookup.py` binds the
projector's emitted paths to that declared `fields:` set (a `dynamic: strict`
index would reject any drift).

## Rendered assets

`render_elastic.py` (pyyaml only, like `validate_elastic.py`) renders the contract —
what the schema generates (the header, the objects' fields, the relationship,
inferred-node and content-node rows, the type of each path) +
`conventions.yml` + `rel_lookup.yml` — into the repo-root **`elastic/`** config
tree (committed output, drift-gated), laid out the way DX_DFIR's own
`elastic/` tree is so either deployer can walk it — `byakugan load --setup`
(from the engine's checkout or the baked image) or a stack role that deploys
such a tree verbatim:

- `elastic/elasticsearch/templates/component/logs-car@header.json` — the common-header
  mapping every stream shares (composed first everywhere): the eleven
  `go/internal/store` HEADER fields at their ECS/custom homes, plus the
  CAR-name aliases (`car.guid → event.id`, `car.owning_guid → process.entity_id`, ...)
  a query can use either name through.
- `elastic/elasticsearch/templates/component/logs-car@<object>.json` (13) /
  `logs-car@rel.json` / `logs-car@inferred.json` / `logs-car@content.json` —
  one stream's own mapped fields (typed by the `es_type` each states in the
  schema, keyword by default), its `native: true` fields as concrete `car.<object>.<field>`, and
  (objects only) a CAR-name alias for every mapped field — deduplicated
  against the header, which already supplies `@timestamp`, `host.name`,
  `process.entity_id`, ... Component templates are named `logs-car@<model>`,
  Elastic's own `<type>@<name>` convention and the one DX_DFIR's
  `logs-dxdfir@<lane>` tree uses.
- `elastic/elasticsearch/templates/index/logs-car-<object>.json` (13) + `logs-car-rel.json` +
  `logs-car-inferred.json` + `logs-car-content.json` — `index_patterns`,
  `data_stream: {}`, `composed_of: [logs-car@header, the stream's own
  component, logs-car@custom]`, with `ignore_missing_component_templates` so
  the template applies before DX_DFIR creates its own `@custom`
  customization component.
- `elastic/elasticsearch/templates/lookup/car-relationships.json` — the relationship LOOKUP
  index (`rel_lookup.yml`): NOT a composed data-stream template but a single
  self-contained index template (`index.mode: lookup`, `dynamic: strict`,
  `index_patterns: car-relationships-*`), in the shape
  [`rules/car-detections`](../../../rules/car-detections/car-detections.index-template.json)
  uses, so ES|QL `LOOKUP JOIN car-relationships-<ns> ON event.id` stamps each
  CAR object with its relationships (`car.related.*`) inline — a native join
  layer ON TOP of the `logs-car.rel-*` edge stream and `byakugan timeline`,
  never replacing them. The loader derives its rows from the same
  `car_relationships.jsonl` (one edge → up to two per-endpoint rows;
  `elastic.loader.projection.project_relationship_lookup`).
- `elastic/kibana/dashboards/byakugan/` — the **Byakugan Kibana space**:
  `space.json` (id `byakugan`, steel blue, as Kibana's spaces API takes it),
  `00-data-views.ndjson` (the `logs-car.*` data view) and
  `car-timeline.ndjson` (the CAR timeline saved search, its Lens histogram
  and the dashboard, the dashboard last) — minimal and hand-editable, the
  saved-object shapes modelled on the uSaid Kibana bundle conventions. A
  space directory is imported as one payload, so a reference may cross files.

```sh
python -m SSOT.utils.generator.render_elastic           # write elastic/elasticsearch + elastic/kibana
python -m SSOT.utils.generator.render_elastic --check    # verify elastic/ is in sync; write nothing
```

`--check` is the drift guard (the same idea as `SSOT.utils.generator.gen_sources --check`):
it re-renders to memory and byte-compares against the files on disk, exiting 1
with a missing/drifted/orphan-file list on any mismatch — so `elastic/` going
stale after a contract edit is caught exactly like an un-regenerated `SSOT/model/spindle/`
manifest is (only `elasticsearch/` and `kibana/` are the renderer's;
`loader/` and `elastic/README.md` are hand-written). `tests/test_projection_contract.py` runs
`--check` in CI; `tests/test_kibana_assets.py` separately checks the Kibana
assets' own internal consistency (every column/sort/timeField resolves against
the rendered mappings of the streams its data view matches, references resolve
within the space, ids are unique, `space.json` is API-shaped);
`tests/test_schema.py` holds the rows the engine really writes (their keys,
their order and their values) to the schema's relationship, inferred-node and
content-node rows.

## Changing it

- **A new field** is added to its object in the schema, with its decision on
  it: the build fails on a field that has neither an `ecs_field` nor
  `es_native`.
- **A mapping decision** changes on the field or the header column in the
  schema, followed by `make regen`; bump `contract.version` in `conventions.yml` when a target
  field *path* changes — the loader and any rule written against the old path
  need to know.
- Do not add a `car.*` path as an `ecs:` target; mark the field `native: true`
  and let the namespace rule place it.

## What this is not

- Not runtime code: nothing here talks to a live cluster. The component/index
  templates and the Kibana space ARE rendered from here (`render_elastic.py`
  → `elastic/`); *putting* them (`_component_template` / `_index_template`,
  the spaces and saved-objects APIs) and writing CAR events into the
  resulting streams is `elastic.loader.load` (`byakugan load --setup`), the
  engine's own runtime — DX_DFIR drives that same sub-tool from its image.
- Not the Sigma/detection layer: rules are authored against the ECS fields this
  contract produces (and the `car-detections` lookup joins on `event.id`), in a
  later phase.
- Not a replacement for the existing per-object JSONL export
  (`store.export_jsonl()`) — this is additive.
