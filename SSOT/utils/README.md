# `SSOT/utils/` — the code that generates and checks the model

`SSOT/` is where the single source of truth for Byakugan's model is being
assembled. This folder holds the tools that work on it.

## `generator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `build.py` | **the schema's build**: reads the LinkML schema (`SSOT/model/byakugan.yaml`) and the one hand-written file beside it (`SSOT/model/projection/elasticsearch.yml`), checks them against its own rules and the annotation vocabulary, and writes what is generated from them: the Go engine's model (`go/internal/carmodel/car_model.json`, and `go/carmodel/`), the loader's projection (`elastic/loader/car_projection.json`), the Go and Python types, the templates (`elastic/elasticsearch/`) and the Kibana space (`elastic/kibana/`). Needs LinkML and gofmt, a development dependency; nothing that runs in the image imports it | `python -m SSOT.utils.generator.build` (`--check` verifies without writing; part of `make drift` and CI) |
| `elastic_templates.py` | the build's emitter for Elasticsearch: the 17 component templates, the 16 index templates and the lookup index's, from the projection. It decides no home and no type, and reads no file | imported by `build.py` |
| `kibana_space.py` | the build's emitter for Kibana: the Byakugan space, its data view and the CAR timeline | imported by `build.py` |
| `row_types.py` | the build's emitter for types, by LinkML's own generators: the Go structs (`go/carmodel/types.go`), the Pydantic models (`elastic/loader/car_models.py`), and the fixtures as JSON for the Go module's test. Needs gofmt | imported by `build.py` |
| `shapes.py` | holds a file of the model that is data to the LinkML schema beside it, with LinkML's own validator | imported by `rule_files.py`, `identity_files.py` and `layer_files.py` |
| `layer_files.py` | holds the artefact classes, the evidence rules and the parser profiles (`SSOT/model/schema/`) to the schema and to the names the model has, and gives the Go engine its routing table: which maps read a file (`go/internal/authoring/parsers.json`) | imported by `build.py` |
| `layers.py` | holds the same lists and the maps together, and writes a page for each of the model's first three layers (`docs/ingest-sources/`) | `python -m SSOT.utils.generator.layers` (`--check` verifies without writing) |
| `edges.py` | every relationship the engine can write: its two ends, its verb, and whether ATT&CK has it, from the rule files and the schema | imported by `relationship_pages.py` and `schema_gen.py` |
| `relationship_pages.py` | writes the page of those relationships (`docs/datamodel/Relationships.md`), and the page of the objects and the relationships that CAR and ATT&CK have (`docs/authoritative-sources/Superset.md`) | `python -m SSOT.utils.generator.relationship_pages` (`--check` verifies without writing) |
| `pages.py` | what the generated pages are made with: Markdown tables, and a writer that can also check | imported by `layers.py` and `relationship_pages.py` |
| `schema_gen.py` | writes the schemas a STIX bundle is held to (`SSOT/model/schema/wire/`): OASIS's own, composed with what Byakugan adds | `python -m SSOT.utils.generator.schema_gen` (`--check` verifies without writing) |
| `conform.py` | the rules that hold those schemas | `python -m SSOT.utils.generator.conform --strict` |
| `gen_sources.py` | exports the per-source manifests for reading, and writes them as the Go build embeds them (`go/internal/pipeline/source_manifests.json`) | `python -m SSOT.utils.generator.gen_sources --out DIR`; `--write-go` (`--check-go` verifies without writing) |
| `sources_model.py` | builds the per-source manifests, from the maps and from the list of parsers (`SSOT/model/schema/profiles.yml`) | imported |
| `build_data_model.py` | reads the upstream model: MITRE's CAR objects and the CAR + ATT&CK superset, from the pinned files under `SSOT/model/sources/`. The schema began as a copy of its objects, and `tests/test_schema.py` fails when the two differ | imported by the other generators; `python -m SSOT.utils.generator.build_data_model --write DIR` exports it |
| `rule_files.py` | holds the two hand-written rule files to the schema (`SSOT/model/relationships/rules.yaml`) and to the names the model has, and gives them as the JSON the Go engine embeds (`go/internal/rules/`), because the engine module has no YAML reader | imported by `build.py` |
| `go_inputs.py` | writes what the Go engine embeds from the pinned sources: a copy of the well-known GUID nodes (`go/internal/nativeids/wellknown_guid_nodes.json`), and the pinned MITRE CAR analytics, cut down to what the behaviour layer reads (`go/internal/analytics/car_analytics.json`) | `python SSOT/utils/generator/go_inputs.py` (`--check` verifies without writing) |
| `sigma_fields.py` | writes the map from a Sigma rule's field to the CAR columns the engine's own maps put it in, for each object (`go/internal/sigma/sigma_fields.json`) | `python SSOT/utils/generator/sigma_fields.py` (`--check` verifies without writing); run by path |
| `identity_files.py` | holds the identity registry, the id namespaces and the well-known accounts (`SSOT/model/spindle/`) to the schema, to the model and to the recipe, and gives what the Go engine embeds of them (`go/internal/authoring/identity.json`, `go/internal/ids/namespaces.go`, `go/internal/rules/accounts.json`) | imported by `build.py` |
| `spindle.py` | holds the identity registry and the maps together: each map's entry reads what the map emits, and each guid that is not made here has one of the registry's external forms | `python -m SSOT.utils.generator.spindle` |
| `mappings/` | reads the engine's maps, routing table and EVTX family back from `go/internal/ir/ir.json`, as data the generators can walk. It runs no map | imported |
| `ids.py` | the id recipe: canonical JSON and `mint`. The engine's own is `go/internal/ids`, and both are held to the samples in the registry | imported by `identity_files.py` and the tests |
| `l1physical_ddl.py` | renders the L1-physical registry's DDL from its column definitions (`go/l1physical/schema.sql`, which the Go module embeds) | `python -m SSOT.utils.generator.l1physical_ddl` (`--check` verifies without writing) |

The engine is Go, and none of them imports it or runs it. What they need of
the engine they take from what the engine writes (`ir.json`) or from the model's own files:
the stored header and the objects from the model generated from the schema
(`go/internal/carmodel/car_model.json`), which also holds the columns of the
relationship, inferred-node and content-node rows, and the relationship rules
from `SSOT/model/relationships/`, through `tree.py`.

`build.py` is the first of these to work from the schema, and the layers the
others generate move to it one at a time (issue 158).

## `stix_validator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `validate.py` | checks that the CAR to STIX contract in `SSOT/model/stix/` still matches the CAR objects and the rules the engine declares | `python SSOT/utils/stix_validator/validate.py` (part of `make drift`) |
| `wirecheck.py` | validates a produced STIX bundle against the wire schemas in `SSOT/model/schema/wire/` and tallies every violation | `python -m SSOT.utils.stix_validator.wirecheck bundle.json` (`--strict` exits 1 on findings); imported by `conform` |

`validate.py` stands alone and is run by path. It finds the native keys the
contract names in the Go engine's sources (`go/internal/enrich`, `derive`,
`normalize`, `spindle`). `wirecheck.py` imports `conform`, so it is run as a
module.

## `stix_export/`

The Python that turns CAR rows into STIX 2.1 and exchanges it. It stays
Python: it is not part of the engine's port to Go.

| file | what it does | how it is used |
| --- | --- | --- |
| `stix.py` | projects the rows of a built tree to a STIX bundle, by the contract in `SSOT/model/stix/` | `python -m SSOT.utils.stix_export.stix export <car-dir>`; the `--stix` step of a build |
| `exchange/` | the detection exchange: bundles of hits and behaviours, the object helpers and identifiers, the ATT&CK index, the sightings sent back to OpenCTI, and its command line | the `stix-export`, `stix-behaviour`, `cti-pull` and `cti-sightings` sub-tools; `python -m SSOT.utils.stix_export.exchange` |

`SSOT/utils/stix_export/stix.py` and `SSOT/utils/stix_export/exchange` are links to these, so the import
names, the sub-tools and the image are unchanged. Neither imports the Python
engine: the export reads the built tree and the model through `tree.py`, and
asks the engine's binary for the content entities, the analytics and the
behaviour hits. It owns the STIX id recipe (`STIX_NS`, `CAR_NS`,
`canonical_json`), which the engine's row identities hang one level under.

`exchange/extension/dxdfir-extension.schema.json` carries a published
address in its `$id`, which still names `main/byakugan/exchange/extension/`,
as does `EXTENSION_SCHEMA_URL` in `exchange/objects.py`. Neither was changed.

## `tree.py`

What the Python tools share: a built CAR tree and the published model, as
they read them. The Elastic loader and the STIX export use it, and so does
`scripts/e2e_elastic.py`.

| what | where it comes from |
| --- | --- |
| the CAR model: `objects()`, `object_fields()`, `actions()`, `header()` | the model generated from the schema, as the engine embeds it (`go/internal/carmodel/car_model.json`) |
| the columns of the relationship, inferred-node and content-node rows: `rows()` | the same generated model (`car_model.json`, `rows`) |
| the projection to ECS, whole (`projection()`), or of the header, of each object and of those rows: `projection_header()`, `projection_objects()`, `projection_rows()` | generated from the schema (`elastic/loader/car_projection.json`) |
| the strong identities: `identity()`, `accepts()`, `normalize()` | `SSOT/model/relationships/relationships.yml` |
| the namespaces ids are made under: `namespace()` | `SSOT/model/spindle/namespaces.yml` |
| a tree's rows: `read_jsonl()`, `read_object_jsonl()`, `read_events()` | the tree's own JSONL files |
| values: `parse_ts()`, `to_int()` | no rule in them |
| `content_entities()`, `analytics_catalogue()`, `behaviour_hits()`, `engine()` | the engine's binary, `byakugan-parse` |

It re-implements nothing of the engine. The binary is the one
`$BYAKUGAN_PARSE_BIN` names, else `go/bin/byakugan-parse` of the checkout,
else `byakugan-parse` on `PATH`.
`tests/test_tree.py` holds it to the model the engine embeds.

## `import/`

Code that brings outside data in. `cti_stix/` is the OpenCTI side:

| file | what it does | how it is used |
| --- | --- | --- |
| `indicators.py` | turns OpenCTI's STIX 2.1 indicators into the `cti-*` Elasticsearch documents that Elastic's indicator-match rule reads | the `cti-pull` sub-tool; imported as `SSOT.utils.stix_export.exchange.cti.indicators` |
| `opencti.py` | the OpenCTI client: one call to pull indicators, one to push a bundle | imported as `SSOT.utils.stix_export.exchange.opencti` |
| `pattern-mapping.yml` | hand-written: which STIX pattern paths map to which ECS `threat.indicator.*` fields | read by `indicators.py` |
| `cti.index-template.json` | hand-written: the Elasticsearch index template for `cti-*` | read by `indicators.py` |

`indicators.py` still imports the rest of `SSOT.utils.stix_export.exchange` (the bundle
reader and writer, the object helpers and the configuration), so these files
are reached through links in `stix_export/exchange/`. `import` is a Python
keyword: this folder cannot be named in an `import` statement, so anything
here is run by path or reached through such a link.

Two scripts refresh source data that is committed under
`SSOT/model/sources/`, from an upstream checkout. They are run by path, by
hand, when the upstream changes:

| file | what it does | how it is used |
| --- | --- | --- |
| `wellknown_guids.py` | rebuilds `SSOT/model/sources/wellknown_guid_nodes.json`, the well-known GUID nodes the engine recognises, from two upstream checkouts | `python SSOT/utils/import/wellknown_guids.py --guidmapping DIR --win32json DIR` (`--check` verifies without writing) |
| `forensicartifacts.py` | rebuilds `SSOT/model/sources/forensicartifacts.index.json`, the index of the pinned ForensicArtifacts definitions | `python SSOT/utils/import/forensicartifacts.py` (`--check` verifies without writing) |

`detections_sigma/` reads detection rules written elsewhere:

| file | what it does | how it is used |
| --- | --- | --- |
| `rules.py` | reads a directory of Sigma rules (YAML, in hayabusa's layout or any other) with hayabusa's noisy and exclude lists, and writes them as JSON lines, because the Go engine reads no YAML | `python SSOT/utils/import/detections_sigma/rules.py --rules DIR \| byakugan-parse sigma --rules-json -`; it stands alone (pyyaml only) |

## How the tools are named and run

Each tool is a module named by its path: `SSOT/utils/generator/spindle.py` is
`SSOT.utils.generator.spindle`, and the Elastic loader in `elastic/loader/` is
`elastic.loader`. There is no package in between and no link: the folder
`byakugan/`, which once held the Python engine and a link to every file here,
is gone.

Run a tool with `python -m <module>`, unless the table says otherwise, with
the repository's root on the Python path. Any of these puts it there:

- the working directory, when you run from the root of a checkout (`make`
  and CI do);
- `PYTHONPATH=<checkout>`, which is how the image runs them;
- `pip install -e .`, which also installs the two dependencies.

The tools import each other the same way: relatively inside one folder
(`from . import sources_model`), by the folder above for a neighbour
(`from ..stix_export.stix import CATALOGUE_NS`), and by full name from the
loader (`from SSOT.utils import tree`).

Two things do not follow the files:

- **`SSOT/utils/import/`** cannot be named in an `import` statement, because
  `import` is a Python keyword. The OpenCTI import's two modules are therefore
  linked into the exchange package (`stix_export/exchange/cti/indicators.py`,
  `stix_export/exchange/opencti.py`), which is where they are imported from.
  The Sigma rule reader is run by its path.
- **The published address of the extension schema** names the path the schema
  had: `.../main/byakugan/exchange/extension/dxdfir-extension.schema.json`. It
  is written into every STIX bundle, so it stays as published until what
  replaces it is decided (`docs/restructure-handover.md`, open decisions).

The `byakugan` command itself is the Go binary (`go/bin/byakugan`). It starts
the loader and the STIX tools as `$BYAKUGAN_PYTHON -m <module>`.
