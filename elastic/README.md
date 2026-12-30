# `elastic/` — Byakugan's Elastic config tree

**Generated. Committed. Drift-gated.** `python -m SSOT.utils.generator.build`
writes it from the model: where each column and each field goes is written on it
in [the schema](../SSOT/model/README.md#the-schema), and the decisions and rules
behind that are in [`SSOT/model/projection/`](../SSOT/model/projection/README.md).
Nothing generated is edited here. It is laid out
the way DX_DFIR's own `elastic/` tree is — *configuration as data*, a folder for
each Elastic product: templates by kind, a Kibana space as a directory — so the
same walk deploys either.

One folder here is written by hand: [`loader/`](loader/__init__.py) is the
Python that projects CAR rows to ECS and loads them (`byakugan load`). It is
the package `elastic.loader`, named by its path. The build writes three files
into it: `car_projection.json`, `car_rows.schema.json` and `car_models.py`.

```text
elastic/
├── loader/                    # hand-written: the Elastic runtime (elastic.loader):
│                              #   projection.py, inverse_projection.py, load.py, entries.py, _http.py
│                              #   (generated into it: car_projection.json, car_rows.schema.json, car_models.py)
├── elasticsearch/
│   └── templates/
│       ├── component/         # component templates, one logs-car@<model> each:
│       │                      #   logs-car@header (the common header every stream composes first),
│       │                      #   logs-car@<object> (13), logs-car@rel, logs-car@inferred, logs-car@content
│       ├── index/             # one index template per data stream (logs-car-<object> ×13, -rel, -inferred, -content):
│       │                      #   index_patterns logs-car.<stream>-*, data_stream: {}, priority 500,
│       │                      #   composed_of [logs-car@header, logs-car@<stream>, logs-car@custom]
│       └── lookup/            # the relationship LOOKUP index template (NOT a data stream):
│                              #   car-relationships (index.mode: lookup, dynamic: strict, priority 500,
│                              #   index_patterns car-relationships-*) — the ES|QL LOOKUP JOIN layer
└── kibana/
    └── dashboards/
        └── byakugan/          # the Byakugan Kibana SPACE: space.json + its saved objects
            ├── space.json     #   id byakugan, name Byakugan, initials By, steel blue (#4682B4), every feature enabled
            ├── 00-data-views.ndjson   # the logs-car.* data view (car-logs-all)
            └── car-timeline.ndjson    # the CAR timeline: saved search, Lens histogram by car.object, the dashboard
```

Template **names are the filenames** (minus `.json`): `logs-car@<model>` for a
component template (Elastic's own `<type>@<name>` convention, the one DX_DFIR's
`logs-dxdfir@<lane>` uses), `logs-car-<stream>` for an index template.
`logs-car@custom` is the one component *not* rendered here: the optional
operator-owned customization slot every index template composes last, with
`ignore_missing_component_templates` so the templates apply before it exists
(DX_DFIR's risk-gate remedy hook — retention, `lifecycle: {}`).

**Nothing is deleted, and no stream rolls over.** Evidence is not logs: the
templates give no lifecycle, and a case goes when someone deletes its streams
(the two calls under "After an upgrade" below). A document's `_id` is made
from its row, which is what makes a second load of a case change nothing, and
Elasticsearch holds an `_id` to be unique within one backing index only. So a
`logs-car.*` stream that is given a rollover policy, in `logs-car@custom` or
by hand, stores a row a second time at the next load.

There are no ingest pipelines: the CAR → ECS projection happens engine-side
(`elastic.loader.projection`), so a `logs-car.*` document arrives already
shaped. There is no Filebeat config: `byakugan load` is the only writer.

## The relationship lookup join (`car-relationships-<namespace>`)

The relationships Byakugan derives reach Elastic two ways, and the second is
**in addition to** the first — neither replaces the flat CAR timeline
`dx byakugan export-timeline` (`byakugan timeline`) writes:

- **`logs-car.rel-<namespace>`** — the relationship *timeline* stream
  (the schema's `Relationship` row, `SSOT/model/relationships/rows.yaml`): one flat `source →verb→ target` edge document per
  edge, interleaved with the object events on the `@timestamp` axis. What the
  export-timeline union reads.
- **`car-relationships-<namespace>`** — a native-Elastic **lookup index**
  (`elasticsearch/templates/lookup/car-relationships.json`, from the schema's
  [`RelationshipEnd`](../SSOT/model/relationships/lookup.yaml)): one row
  per **(edge, endpoint)**, so an object can be resolved to its relationships
  *inline, at query time* — the one thing a flat edge stream cannot do itself.
  `index.mode: lookup` (single shard, enforced by Elasticsearch) is what makes
  it joinable, exactly as [`rules/car-detections`](../rules/car-detections/join-keys.yml)
  stamps detection hits onto evidence lines:

  ```esql
  FROM logs-car.*-<namespace>
  | LOOKUP JOIN car-relationships-<namespace> ON event.id
  | WHERE car.related.guid IS NOT NULL
  | KEEP @timestamp, event.id, car.object, car.related.direction,
         car.related.relationship, car.related.object, car.related.guid
  | SORT @timestamp ASC
  ```

  Each matched object row comes back stamped with `car.related.*` — the related
  guid, the verb, the `direction` (`out`/`in`), and the edge's provenance
  (`class`/`confidence`/`method`). Join on `event.id` for an object's own edges,
  or on `process.entity_id` to cascade a process's edges onto the files, modules
  and threads it owns (the car-detections cascade key). The index carries no
  `@timestamp` (a lookup row's would overwrite the joined object's own through
  `LOOKUP JOIN`); the edge's observed time is kept verbatim at
  `car.related.timestamp`. Requires `LOOKUP JOIN` (a technical preview in Elasticsearch 9.0, generally available since 9.1).

`byakugan load` populates it from the same `car_relationships.jsonl` the edge
stream reads (deterministic `_id`, 409-tolerant, like every other stream), and
`--setup` PUTs its template alongside the component/index templates.

## How it is deployed

`byakugan load` reads this tree out of the engine's own checkout — or, in the
`get-sybers/byakugan` image [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz/tree/main/byakugan)
builds from this repository, out of the baked `/opt/byakugan/elastic/` — and
applies it on a push-mode run with `--setup` (`BYAKUGAN_LOAD_SETUP=1`):

1. in `elasticsearch/templates/`, every `component/*.json` is PUT as
   `_component_template/<name>`, then every `index/*.json` and `lookup/*.json`
   (the `car-relationships` lookup index) as `_index_template/<name>` — each GET
   first and left alone when the stored body already matches, so a re-setup
   is a no-op. A kind with no template fails the setup;
2. with a Kibana URL (`--kibana-url` / `BYAKUGAN_LOAD_KIBANA_URL`): the
   `byakugan` space is created from `kibana/dashboards/byakugan/space.json` (or
   updated when a field differs), then that directory's `*.ndjson` are
   imported **into the space** (`/s/byakugan/api/saved_objects/_import`,
   `overwrite=true`) as one payload, in file order. Any `kibana/dashboards/*.ndjson`
   at the top level would go to the default space the same way (none are
   rendered today — the slot DX_DFIR's tree shape has).

The space is then at `<kibana>/s/byakugan/app/dashboards` — open the
**CAR timeline** dashboard once the load finishes. `byakugan timeline --elastic`
reads the same streams back into `timeline.jsonl`.

**What a load's `ok` says.** After a push the loader asks each stream how many
of the ids it sent are there, and a stream that is short makes the load
`partial` or `failed`. That finds a document that is missing. It does not find
one that was changed after it was stored: nothing reads a document back and
compares it. A setup that fails is in the report (`setup.ok`, `setup.errors`)
and does not change the status by itself: a load of a new case then fails on
the streams that were made without their templates, as below, but where older
templates are in place, or only Kibana could not be reached, the load ends
`ok`. Read `setup` in the summary of a `--setup` run.

```sh
# from a checkout (any Elasticsearch + Kibana, http or https):
python -m elastic.loader.load <car-tree> \
    --es-url https://127.0.0.1:9200 --es-ca-file <ca.crt> \
    --es-user elastic --es-password "$ELASTIC_PASSWORD" \
    --setup --kibana-url http://127.0.0.1:5601 --namespace <case>

# the same run from the standalone image (the GoDFIR-toolz README has the full env contract):
docker run --rm --network <stack network> --read-only --tmpfs /tmp:rw,uid=2000,gid=2000 \
    -v "$PWD/car:/input:ro" -v "$PWD/elastic-out:/output" -v "$PWD/certs:/certs:ro" \
    -e BYAKUGAN_LOAD_ES_URL=https://elasticsearch:9200 -e BYAKUGAN_LOAD_ES_USER=elastic \
    -e BYAKUGAN_LOAD_ES_PASSWORD="$ELASTIC_PASSWORD" -e BYAKUGAN_LOAD_SETUP=1 \
    -e BYAKUGAN_LOAD_KIBANA_URL=http://kibana:5601 -e BYAKUGAN_LOAD_NAMESPACE=<case> \
    get-sybers/byakugan:latest load
```

**Two identities.** The `--setup` run needs cluster and Kibana privileges, so
it authenticates as `elastic`. Every load after that, of a new case too,
authenticates as the least-privilege `byakugan_loader` with no `--setup`. Its
role, `logs_car_writer`, has `create_doc`, `create_index`, `auto_configure`,
`read` and `view_index_metadata` on `logs-car.*` and `car-relationships-*`: it
cannot alter or delete a document it has written, nor touch templates or
Kibana. It needs `auto_configure` to start a case, because a stream's first
document sets the stream's constants, which Elasticsearch counts as a change of
the mapping. The stack creates that identity: DX_DFIR's `dxdfir_stack` role does
on deploy, and CI's job `elastic` ([ci.yml](../.github/workflows/ci.yml)) makes the
same two `_security` calls against its throwaway cluster.

**The templates have to be there first.** Elasticsearch makes a stream at its
first document. Without the templates it guesses the type of every field, and
keeps the guess. A load that finds such a stream stops writing to it and ends as
`failed`. Delete the stream, and load again with `--setup`.

**After an upgrade, load a case again from its tree.** Elasticsearch applies a
template when it makes a stream, so a case that is loaded already keeps its old
mapping. When the contract's version (`_meta` in a template, `manifest.json` in a
load) has gone up, or the changelog says that something breaks, delete the case's
streams and its lookup index, and load its tree with `--setup --force`. The tree has everything that is in them. Rolling the
streams over instead would store every document a second time.

```sh
curl -u elastic -X DELETE "https://127.0.0.1:9200/_data_stream/logs-car.*-<case>"
curl -u elastic -X DELETE "https://127.0.0.1:9200/car-relationships-<case>"
```

## Inside DX_DFIR

DX_DFIR's [`elastic/`](https://github.com/Get-Sybers/DX_DFIR/tree/main/elastic)
tree configures the `logs-dxdfir.*` raw-evidence family and the `malcolm`
space; `logs-car.*` is deliberately *not* configured there. This tree is how
the Byakugan family reaches that stack: `dx byakugan load` (the
`dxdfir_car_load` role) runs the `get-sybers/byakugan` image's `load` sub-tool
in push mode with `BYAKUGAN_LOAD_SETUP`, so the templates — and, with
`--kibana`, the `byakugan` space — land in the stack `dx deploy stack` brought
up, from the engine's own pinned copy of this tree. Nothing is copied into the
DX_DFIR checkout; the image imports it.

## Regenerating

```sh
python -m SSOT.utils.generator.build            # rewrite elasticsearch/, kibana/ and the loader's projection
python -m SSOT.utils.generator.build --check    # CI: byte-compare against a fresh build, and no stray file
pytest -q tests/test_schema.py tests/test_kibana_assets.py
```

A projection decision changes on a header column or a field in the schema
(`SSOT/model/car/`, `SSOT/model/relationships/`), or in
`SSOT/model/projection/elasticsearch.yml` for what is not about either; this
tree is generated again and committed with it. `--check` refuses a missing,
drifted or orphan file under `elasticsearch/` and `kibana/` (this README and
`loader/` are hand-written, but for the three files the build writes into it). The live proof — real templates, the real space,
a real least-privilege re-push — is `scripts/e2e_elastic.py`, which CI's job
`elastic` runs against a throwaway Elasticsearch + Kibana started with plain
`docker run`: this repository ships no compose file, Dockerfile or stack of its own.
