# `SSOT/model/projection/` — how a CAR row lands in Elasticsearch

Every finished CAR row becomes one document in **Elastic Common Schema 8.x**
(`ecs.version: 8.11.0`): one data stream for each CAR object
(`logs-car.<object>-<namespace>`), one for each other kind of row, no envelope.
`byakugan load` ([`elastic/loader/`](../../../elastic/loader/__init__.py))
writes them, and the templates and the Kibana space under
[`elastic/`](../../../elastic/README.md) go with them.

**Where a column or a field goes is written on it, in the schema**, beside its
description, so a column and its home cannot drift apart:

| what | where |
| --- | --- |
| the header's 11 columns, and how a document's id is made | [`../car/header.yaml`](../car/header.yaml) |
| each object's fields, its `event.category`, each action's `event.type` | [`../car/objects/<object>.yaml`](../car/objects/) |
| the relationship, inferred-node and content-node rows | [`../relationships/rows.yaml`](../relationships/rows.yaml) |
| the row of the relationship lookup index | [`../relationships/lookup.yaml`](../relationships/lookup.yaml) |

What Elasticsearch needs besides is in **one small file, written by hand**:
[`elasticsearch.yml`](elasticsearch.yml). It holds the constants on every
document, what the loader stamps, and the settings of the templates. It is the
design's escape hatch for what a schema cannot say: the build refuses any other
section in it, so a field cannot be described there.

`python -m SSOT.utils.generator.build` reads the two and writes everything
Elasticsearch and the loader use:

```text
elastic/
├── loader/car_projection.json       what the loader projects by, the one file it reads at run time
├── elasticsearch/templates/
│   ├── component/                   logs-car@header, logs-car@<object> (13), @rel, @inferred, @content
│   ├── index/                       logs-car-<object> (13), -rel, -inferred, -content
│   └── lookup/                      car-relationships (index.mode: lookup; the ES|QL LOOKUP JOIN layer)
└── kibana/dashboards/byakugan/      the Byakugan Kibana space: space.json + its saved objects
```

## The decisions

A home is a decision, authored and reviewed by hand: is there an honest ECS
field for `thread.start_address`? There is none, so it stays native. Recording
where ECS *lacks* a field is the point: a bad mapping is worse than an honest
`es_native`.

### The header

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
  `LinkConfidence` enum) plus the verbatim word in `labels.link_confidence`.
  Deliberately *not* `event.risk_score`: it measures the owner/parent join, not
  event risk, and the Detection Engine's `risk_score_mapping` would otherwise
  read it as such.
- **Linkage keys.** `volume_guid`, `mac_address` and `device_serial` go to
  `car.*`: ECS has no field for a volume GUID or a device serial, and its mac
  fields each belong to one role.
- **Native.** `native → car.native` (`flattened`): the source evidence that has
  no CAR home, keys verbatim. **Nothing homeless is dropped.** One limit is
  Elasticsearch's: by its documentation a `flattened` field takes 20 levels of
  nesting unless the mapping sets `depth_limit`, and the templates do not set
  it, so a row whose native record nests deeper is refused and counted as
  failed. No source here writes one
  ([#189](https://github.com/Get-Sybers/Byakugan/issues/189)).

### The objects

[Objects.md](../../../docs/datamodel/Objects.md) has every field of every object with its
home, and says which have none in ECS. It also says what decided them, which is on the
object in the schema (`ecs_note`): that the `process.*` of a registry row is the process
that acted, for example, or that the `user.*` of an authentication is the account being
authenticated.

As it is written on a field:

```yaml
# SSOT/model/car/objects/process.yaml
      user:
        annotations:
          ecs_field: user.name              # its one home ...
          ecs_also: related.user            # ... plus copies
      uid:
        annotations:
          ecs_field: user.id
          ecs_fallback: true                # shares user.id with `sid`: fills it only when sid is empty
      integrity_level:
        annotations:
          es_native: true                   # no honest ECS home -> car.process.integrity_level
          es_type: keyword                  # its type there
          es_rationale: ECS has no process integrity-level field ...
```

[Annotations.md](../../../docs/datamodel/Annotations.md) has the whole vocabulary.

### The relationship lookup index

The edges reach Elasticsearch twice. `logs-car.rel-*` is the stream of them, on
the `@timestamp` axis. `car-relationships-<namespace>` is a **lookup index** over
the same edges, one row for each end, so that ES|QL resolves an object to its
relationships at query time: `LOOKUP JOIN car-relationships-<ns> ON event.id`.
Making two rows from one edge is code (`relationship_ends` in the loader); where
each of their columns goes is the schema's, as for every other row. The index's
template is `dynamic: strict`: a row carries the columns of its class and
nothing else.

## The rules

The loader follows these. The code and the notes in the schema cite them by name.

- **`rules.one_home`** Every column and field has exactly one home: an ECS field,
  or, when it is native, `car.<object>.<field>`. Its copies (`ecs_also`) receive
  the same value, always: the ECS `related.*` pivots, and `file.*` beside `dll.*`
  for a module.
- **`rules.fallback`** Two fields of one object may share a home only when exactly
  one of them owns it and every other is an `ecs_fallback`. The home takes the
  owner's value, or, when that is empty, the first fallback's that is not, in the
  order of the model. A fallback's own value is also kept verbatim at
  `car.<object>.<field>`, whether or not its home was free, so nothing is lost. That
  name is a field of its own in the template. The name of every other mapped field
  is an alias of its home, and no document may write to it: Elasticsearch refuses
  the whole document.
- **`rules.form`** A field whose values have one way to be written has it in a row
  already: the field's `range` names it, and the engine writes it
  ([`../car/types.yaml`](../car/types.yaml)). The loader reads each value by the
  same form, for a tree of an older engine, and a value that is not of it is kept
  as `rules.coercion` says.
- **`rules.coercion`** Where the home is typed (`date`, `long`, `float`, `boolean`)
  and the value does not parse, the value is kept verbatim at
  `car.unconverted.<field>` and the home is left unset. Ports and byte counts are
  integers, durations are nanoseconds, timestamps are UTC. In a row the engine
  writes, a number is a number, a truth value is one and an address is one, so
  what may not parse is a time; the rest of the rule is for a tree of an older engine.
- **`rules.verbatim`** Values are projected as a row has them. Two things differ in
  ECS, and the schema says both: a text that is a list there (`ecs_separator`, on
  `env_vars`), and the word of an action that is a field of its own there
  (`ecs_value`, for `http.request.method`).
- **`rules.nulls`** An empty value gives no field, never an empty string.
- **`rules.event_action`** `event.action` carries the CAR verb verbatim.
  `event.category`, `event.type` and `event.outcome` are worked out from what the
  object's class and its actions say (`ecs_category`, `ecs_event_type`,
  `ecs_event_outcome`): they are ECS's categories, not CAR data. Where the outcome
  comes from a field (a socket's `success`), the field's value is kept at
  `car.<object>.<field>`, too.

## The way back

`byakugan timeline --elastic` reads the documents, not the tree, and gives the same
file as `byakugan timeline` of the tree, byte for byte
([`inverse_projection.py`](../../../elastic/loader/inverse_projection.py) follows the
rules backwards, by the same contract). Three things a document no longer says:

- **Which of two fields that share a home had a value, when both had the same one.**
  A process whose `hostname` and `fqdn` are the same text makes the document of one
  that has only the `fqdn`. The fallback comes back, the owner does not.
- **How a typed value was written.** A time in `creation_time` comes back in UTC with
  a `Z`; a number that a tree of an older engine has as text comes back as a number.
  The row's own `timestamp` is kept as it was (`car.timestamp`), and so is a value
  that its home could not hold.
- **How a value was written before it had its form** (`TCP`), in a tree of an older
  engine: it comes back in the form.

## What holds it

- **The build** fails, in `make drift` and in CI, when a generated file differs
  from the schema, when a folder of generated files holds one that is not, and
  when the schema breaks a rule: a field without a home, or with two; a home ECS
  does not have; a home two fields own; an action without an `event.type`; one
  path given two types; a document id made from a column that is not there.
- **`tests/test_schema.py`** tries each rule on a broken copy of the schema, and
  holds every row the engine and the loader really make to it.
- **`tests/test_projection.py`**, `tests/test_projection_rel_lookup.py` and
  `tests/test_kibana_assets.py` hold the loader and the Kibana space to it.
- **CI's job `elastic`** loads the model's fixtures into a real
  Elasticsearch, and compares what each stream maps there with the schema, field
  for field.

## Changing it

- **A new field** is added to its object in the schema, with its home on it.
- **A home, a type or a note** changes on the column or the field. Then `make
  regen`. When a home changes, raise `contract.version` in `elasticsearch.yml` and
  the version of the release: whoever wrote a query or a rule against the old one
  needs to know. `make drift` fails until both are raised
  ([the rules](../README.md#versions)).
- **A field ECS has no home for** is `es_native`. It is never mapped to a `car.*`
  path: the build refuses that, and the rule above places it.

## What this is not

- Not run-time code: nothing here talks to a cluster. `byakugan load --setup`
  applies the templates and the Kibana space, and `byakugan load` writes the rows.
- Not the detection rules: they are written against the fields this gives
  ([`rules/`](../../../rules/README.md)).
