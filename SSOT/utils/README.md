# `SSOT/utils/` — the code that generates and checks the model

`SSOT/` is the single source of truth for Byakugan's model. This folder holds
the tools that work on it.

## `generator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `build.py` | **the schema's build**: reads the LinkML schema (`SSOT/model/byakugan.yaml`) and the two hand-written files beside it (`SSOT/model/projection/elasticsearch.yml`, `SSOT/model/stix/conventions.yml`), checks them against its own rules and the annotation vocabulary, and writes what is generated from them: the Go engine's model (`go/internal/carmodel/car_model.json`), the loader's projection (`elastic/loader/car_projection.json`), the Go and Python types, the templates (`elastic/elasticsearch/`) and the Kibana space (`elastic/kibana/`), and, through the modules below, the rules, the identities, the parsers, the notes, the evidence registry and the STIX files. Needs LinkML and gofmt, a development dependency; nothing that runs in the image imports it | `python -m SSOT.utils.generator.build` (`--check` verifies without writing; part of `make drift` and CI) |
| `forms.py` | how the values of a field are written: the types and the closed sets of the schema (`SSOT/model/car/types.yaml`), as the engine and the Python tools have them, and whether every example is of its field's form | imported by `build.py`, `rule_files.py` and `relationship_pages.py` |
| `layers.py` | which layer of the model each part of it is in (`SSOT/model/layers.yaml`), and whether it refers to nothing it may not | imported by `build.py`, `model_pages.py` and `relationship_pages.py` |
| `elastic_templates.py` | the build's emitter for Elasticsearch: the 17 component templates, the 16 index templates and the lookup index's, from the projection. It decides no home and no type, and reads no file | imported by `build.py` |
| `kibana_space.py` | the build's emitter for Kibana: the Byakugan space, its data view and the CAR timeline | imported by `build.py` |
| `stix_files.py` | the build's emitter for STIX: holds each `stix_path` of the schema to OASIS's own schemas, and writes the projection that the export makes objects by (`stix/car_projection.json`) | imported by `build.py` |
| `stix_schemas.py` | what a STIX bundle is held to (`stix/schemas/`): what the model says of each object, OASIS's schemas for the rest, the properties of the extension, the relationships of ATT&CK and the model's own | imported by `build.py` |
| `row_types.py` | the build's emitter for types, by LinkML's own generators: the Go structs (`go/carmodel/types.go`), the Pydantic models (`elastic/loader/car_models.py`), and the fixtures as JSON for that package's test. Needs gofmt | imported by `build.py` |
| `shapes.py` | holds a file of the model that is data to the LinkML schema beside it, with LinkML's own validator | imported by `rule_files.py`, `identity_files.py` and `evidence_files.py` |
| `evidence_files.py` | holds the artefact classes, the evidence rules and the parser profiles (`SSOT/model/schema/`) to the schema and to the names the model has, and gives the Go engine its routing table: which maps read a file (`go/internal/authoring/parsers.json`) | imported by `build.py` |
| `evidence_pages.py` | holds the same lists and the maps together, and writes a page for each of the model's first three layers (`docs/ingest-sources/`) | `python -m SSOT.utils.generator.evidence_pages` (`--check` verifies without writing) |
| `edges.py` | every relationship the engine can write: its two ends, its verb, and whether ATT&CK has it, from the rule files and the schema | imported by `relationship_pages.py` and `stix_schemas.py` |
| `relationship_pages.py` | writes the page of those relationships (`docs/datamodel/Relationships.md`), and the page of the objects and the relationships that CAR and ATT&CK have (`docs/authoritative-sources/Superset.md`) | `python -m SSOT.utils.generator.relationship_pages` (`--check` verifies without writing) |
| `model_pages.py` | writes the pages of the model itself: its layers, every row it has, the annotations of the schema and the table of the evidence registry (`docs/datamodel/`) | `python -m SSOT.utils.generator.model_pages` (`--check` verifies without writing) |
| `pages.py` | what the generated pages are made with: Markdown tables, and a writer that can also check | imported by `evidence_pages.py`, `model_pages.py` and `relationship_pages.py` |
| `gen_sources.py` | exports the per-source manifests for reading, and writes them as the Go build embeds them (`go/internal/pipeline/source_manifests.json`) | `python -m SSOT.utils.generator.gen_sources --out DIR`; `--write-go` (`--check-go` verifies without writing) |
| `sources_model.py` | builds the per-source manifests, from the maps and from the list of parsers (`SSOT/model/schema/profiles.yml`) | imported |
| `build_data_model.py` | reads the upstream model: MITRE's CAR objects and the CAR + ATT&CK superset, from the pinned files under `SSOT/model/sources/`. The schema began as a copy of its objects, and `tests/test_schema.py` fails when the two differ | imported by the other generators; `python -m SSOT.utils.generator.build_data_model --write DIR` exports it |
| `rule_files.py` | holds the two hand-written rule files to the schema (`SSOT/model/relationships/rules.yaml`) and to the names the model has, the notes of the engine among them, and gives them as the JSON the Go engine embeds (`go/internal/rules/`), because the engine module has no YAML reader | imported by `build.py` |
| `go_inputs.py` | writes what the Go engine embeds from the pinned sources: a copy of the well-known GUID nodes (`go/internal/nativeids/wellknown_guid_nodes.json`), and the pinned MITRE CAR analytics, cut down to what the behaviour layer reads (`go/internal/analytics/car_analytics.json`) | `python SSOT/utils/generator/go_inputs.py` (`--check` verifies without writing) |
| `compat.py` | compares the schema, and where its values go, with the last release: lists what breaks whoever uses it and what is new, and fails when the version is too low for that ([the rules](../model/README.md#versions)) | `python -m SSOT.utils.generator.compat` (`--against TAG` for another release); runs in `make drift` |
| `sigma_fields.py` | writes the map from a Sigma rule's field to the CAR columns the engine's own maps put it in, for each object (`go/internal/sigma/sigma_fields.json`) | `python SSOT/utils/generator/sigma_fields.py` (`--check` verifies without writing); run by path |
| `identity_files.py` | holds the identity registry, the id namespaces and the well-known accounts (`SSOT/model/spindle/`) to the schema, to the model and to the recipe, and gives what the Go engine embeds of them (`go/internal/authoring/identity.json`, `go/internal/ids/namespaces.go`, `go/internal/rules/accounts.json`) | imported by `build.py` |
| `spindle.py` | holds the identity registry and the maps together: each map's entry reads what the map emits, and each guid that is not made here has one of the registry's external forms | `python -m SSOT.utils.generator.spindle` |
| `mappings/` | reads the engine's maps, routing table and EVTX family back from `go/internal/ir/ir.json`, as data the generators can walk. It runs no map | imported |
| `ids.py` | the id recipe: canonical JSON and `mint`. The engine's own is `go/internal/ids`, and both are held to the samples in the registry | imported by `identity_files.py` and the tests |
| `note_files.py` | holds what the engine adds to a row's own record of its source (`SSOT/model/car/native.yaml`) to its rules, and gives the engine the names (`go/internal/notes/`) and the loader the kind of each, for its check of a row | imported by `build.py`, `rule_files.py` and `model_pages.py` |
| `registry_files.py` | holds the table of the registry of a case's evidence (`SSOT/model/spindle/l1_physical.yaml`) to what the Go module can write, and gives that module its DDL and the Go type of a row (`go/l1physical/`), and the engine the names of the columns (`go/internal/registry/`) | imported by `build.py` |

The engine is Go, and none of them imports it or runs it. What they need of
the engine they take from what the engine writes (`ir.json`) or from the model's own files:
the stored header and the objects from the model generated from the schema
(`go/internal/carmodel/car_model.json`), which also holds the columns of the
relationship, inferred-node and content-node rows, and the relationship rules
from `SSOT/model/relationships/`, through `tree.py`.

## `stix_validator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `wirecheck.py` | checks a STIX bundle: each object in it against the schemas in `stix/schemas/`, and what a schema cannot say. It reports everything that is wrong | `python -m SSOT.utils.stix_validator.wirecheck bundle.json` (`--strict` exits 1 on findings) |

## `stix_export/`

The Python that turns CAR rows into STIX 2.1 and exchanges it. It stays
Python: it is not part of the engine's port to Go.

| file | what it does | how it is used |
| --- | --- | --- |
| `stix.py` | makes a STIX bundle of the rows of a built tree. Where each column goes it reads from `stix/car_projection.json`, which is generated from the schema; [`SSOT/model/stix/`](../model/stix/README.md) describes the rest | `python -m SSOT.utils.stix_export.stix export <car-dir>`; the `--stix` step of a build |
| `exchange/` | the detection exchange: bundles of hits and behaviours, the object helpers and identifiers, the ATT&CK index, the sightings sent back to OpenCTI, and its command line. A behaviour bundle reads the row that a detection leads to by `stix/car_projection.json` too, so it has no list of columns of its own | the `stix-export`, `stix-behaviour`, `cti-pull` and `cti-sightings` sub-tools; `python -m SSOT.utils.stix_export.exchange` |

The export reads the built tree and the model through `tree.py`, and asks the
engine's binary for the content entities, the analytics and the behaviour hits.
It has the STIX id recipe (`canonical_json`), under the namespaces of
`SSOT/model/spindle/namespaces.yml`, which the engine's row identities are
made under too.

`exchange/extension/dxdfir-extension.schema.json` is published: every bundle of
the exchange carries its address, which is also its `$id`. It names a release, so
the file can move here without breaking a bundle (`exchange/objects.py`).

## `tree.py`

What the Python tools share: a built CAR tree and the published model, as
they read them. The Elastic loader and the STIX export use it, and so does
`scripts/e2e_elastic.py`.

| what | where it comes from |
| --- | --- |
| the version of this checkout: `version()` | `pyproject.toml` |
| the CAR model: `objects()`, `object_fields()`, `actions()`, `header()` | the model generated from the schema, as the engine embeds it (`go/internal/carmodel/car_model.json`) |
| the columns of the relationship, inferred-node and content-node rows: `rows()` | the same generated model (`car_model.json`, `rows`) |
| the projection to ECS, whole (`projection()`), or of the header, of each object and of those rows: `projection_header()`, `projection_objects()`, `projection_rows()` | generated from the schema (`elastic/loader/car_projection.json`) |
| how a value is written: `forms()`, `form_of()`, `as_written()` | the same generated model (`car_model.json`, `forms` and `written`), from `SSOT/model/car/types.yaml` |
| a value as a strong identity has it: `identified()` | `SSOT/model/relationships/relationships.yml` |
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
(`from ..stix_export.stix import catalogue_id`), and by full name from the
loader (`from SSOT.utils import tree`).

One thing does not follow the files:

- **`SSOT/utils/import/`** cannot be named in an `import` statement, because
  `import` is a Python keyword. The OpenCTI import's two modules are therefore
  linked into the exchange package (`stix_export/exchange/cti/indicators.py`,
  `stix_export/exchange/opencti.py`), which is where they are imported from.
  The Sigma rule reader is run by its path.

The `byakugan` command itself is the Go binary (`go/bin/byakugan`). It starts
the loader and the STIX tools as `$BYAKUGAN_PYTHON -m <module>`.
