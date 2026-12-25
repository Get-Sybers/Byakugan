# `SSOT/utils/` — the code that generates and checks the model

`SSOT/` is where the single source of truth for Byakugan's model is being
assembled. This folder holds the tools that work on it.

## `generator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `schema_gen.py` | writes the generated files under `SSOT/model/schema/` | `python -m byakugan.schema_gen` (`--check` verifies without writing) |
| `conform.py` | the conformance rules over `SSOT/model/schema/` and the files generated from it | `python -m byakugan.conform --strict` |
| `gen_sources.py` | exports the per-source manifests for reading, and writes them as the Go build embeds them (`go/internal/pipeline/source_manifests.json`) | `python -m byakugan.gen_sources --out DIR`; `--write-go` (`--check-go` verifies without writing) |
| `sources_model.py` | builds the per-source manifests from the maps, and holds `DERIVATIONS`, the hand-written provenance of each source | imported |
| `build_data_model.py` | rebuilds the CAR model and the CAR + ATT&CK superset from `SSOT/model/sources/` | imported by the other generators; `python -m byakugan.build_data_model --write DIR` exports it, and `--write-go-model` writes the copy the Go engine embeds (`go/internal/carmodel/car_model.json`) |
| `schemadata.py` | finds the `SSOT/model/schema/` directory at run time | imported |
| `go_inputs.py` | writes the files the Go engine embeds beside the Go code: the two hand-written rule files as JSON (`go/internal/rules/relationships.json` and `cascade_relationships.json`), because the engine module has no YAML reader, a copy of the well-known GUID nodes (`go/internal/nativeids/wellknown_guid_nodes.json`), and the pinned MITRE CAR analytics, cut down to what the behaviour layer reads (`go/internal/analytics/car_analytics.json`) | `python SSOT/utils/generator/go_inputs.py` (`--check` verifies without writing); it stands alone and has no link in `byakugan/` |
| `sigma_fields.py` | writes the map from a Sigma rule's field to the CAR columns the engine's own maps put it in, for each object (`go/internal/sigma/sigma_fields.json`) | `python SSOT/utils/generator/sigma_fields.py` (`--check` verifies without writing); run by path |
| `spindle.py` | assembles the row-identity registry from the IR's `spindle` and `golden` sections and the notes in `SSOT/model/spindle/spindle.yml`, checks it against the maps, the model and the vectors the IR pins, and writes its snapshot (`SSOT/model/spindle/identity.yml`, `record.yml`, `golden.yml`) | `python -m byakugan.spindle` (`--check` verifies without writing); `SSOT/model/generate.py` |
| `mappings/` | reads the engine's maps, routing table and EVTX family back from `go/internal/ir/ir.json`, as data the generators can walk. It runs no map | imported |
| `ids.py` | the id recipe as the registry and its golden vectors state it: the namespaces, canonical JSON, and `mint`. The engine's own is `go/internal/ids`, and both are pinned by the same vectors | imported by `spindle.py` and `conform.py` |
| `l1physical_ddl.py` | renders the L1-physical registry's DDL from its column definitions (`go/l1physical/schema.sql`, which the Go module embeds) | `python -m byakugan.l1physical_ddl` (`--check` verifies without writing); `SSOT/model/generate.py` |

None of them imports the Python engine. What they need of the engine they
take from what the engine writes (`ir.json`) or from the model's own files:
the stored header and the relationship columns from the projection contract
(`SSOT/model/projection/conventions.yml` and `relationships.yml`), the
relationship rules from `SSOT/model/relationships/`, through `tree.py`.

`generator/linkml_trial/` is a trial of the LinkML schema that is to replace
these generators; see its README.

## `stix_validator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `validate.py` | checks that the CAR to STIX contract in `SSOT/model/stix/` still matches the CAR objects and the rules the engine declares | `python SSOT/utils/stix_validator/validate.py` (part of `make drift`) |
| `wirecheck.py` | validates a produced STIX bundle against the wire schemas in `SSOT/model/schema/wire/` and tallies every violation | `python -m byakugan.wirecheck bundle.json` (`--strict` exits 1 on findings); imported by `conform` |

`validate.py` stands alone and is run by path. It finds the native keys the
contract names in the Go engine's sources (`go/internal/enrich`, `derive`,
`normalize`, `spindle`). `wirecheck.py` imports `conform`, so it is still a
module of the `byakugan` package, through a link.

## `stix_export/`

The Python that turns CAR rows into STIX 2.1 and exchanges it. It stays
Python: it is not part of the engine's port to Go.

| file | what it does | how it is used |
| --- | --- | --- |
| `stix.py` | projects the rows of a built tree to a STIX bundle, by the contract in `SSOT/model/stix/` | `python -m byakugan.stix export <car-dir>`; the `--stix` step of a build |
| `exchange/` | the detection exchange: bundles of hits and behaviours, the object helpers and identifiers, the ATT&CK index, the sightings sent back to OpenCTI, and its command line | the `stix-export`, `stix-behaviour`, `cti-pull` and `cti-sightings` sub-tools; `python -m byakugan.exchange` |

`byakugan/stix.py` and `byakugan/exchange` are links to these, so the import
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
| the CAR model: `objects()`, `object_fields()`, `actions()`, `header()` | the published files, `SSOT/model/car/objects/*.yml` |
| the strong identities: `identity()`, `accepts()`, `normalize()` | `SSOT/model/relationships/relationships.yml` |
| a tree's rows: `read_jsonl()`, `read_object_jsonl()`, `read_events()` | the tree's own JSONL files |
| values: `parse_ts()`, `to_int()` | no rule in them |
| `content_entities()`, `analytics_catalogue()`, `behaviour_hits()`, `engine()` | the engine's binary, `byakugan-parse` |

It re-implements nothing of the engine. The binary is the one
`$BYAKUGAN_PARSE_BIN` names, else `go/bin/byakugan-parse` of the checkout,
else `byakugan-parse` on `PATH`. `byakugan/tree.py` is a link to it.
`tests/test_tree.py` holds it to the model the engine embeds.

## `import/`

Code that brings outside data in. `cti_stix/` is the OpenCTI side:

| file | what it does | how it is used |
| --- | --- | --- |
| `indicators.py` | turns OpenCTI's STIX 2.1 indicators into the `cti-*` Elasticsearch documents that Elastic's indicator-match rule reads | the `cti-pull` sub-tool; imported as `byakugan.exchange.cti.indicators` |
| `opencti.py` | the OpenCTI client: one call to pull indicators, one to push a bundle | imported as `byakugan.exchange.opencti` |
| `pattern-mapping.yml` | hand-written: which STIX pattern paths map to which ECS `threat.indicator.*` fields | read by `indicators.py` |
| `cti.index-template.json` | hand-written: the Elasticsearch index template for `cti-*` | read by `indicators.py` |

`indicators.py` still imports the rest of `byakugan.exchange` (the bundle
reader and writer, the object helpers and the configuration), so these files
are reached through links in `stix_export/exchange/`. `import` is a Python
keyword: this folder cannot be named in an `import` statement, so anything
here is run by path or reached through such a link.

`detections_sigma/` reads detection rules written elsewhere:

| file | what it does | how it is used |
| --- | --- | --- |
| `rules.py` | reads a directory of Sigma rules (YAML, in hayabusa's layout or any other) with hayabusa's noisy and exclude lists, and writes them as JSON lines, because the Go engine reads no YAML | `python SSOT/utils/import/detections_sigma/rules.py --rules DIR \| byakugan-parse sigma --rules-json -`; it stands alone (pyyaml only) |

## Why the commands still say `byakugan`

The modules here import each other with relative imports, and what is left
of the Python engine in `byakugan/` (and its tests) imports some of them. So
each one is still a module of the `byakugan` package: `byakugan/<name>.py` is
a link to the file here, the same way `byakugan/_schema` is a link to
`SSOT/model/schema`. Imports, commands and the built package are unchanged.

Run them with `python -m byakugan.<name>`, not by file path, unless the table
says otherwise.

Nothing here imports the Python engine any more. The links, and the name,
go with `byakugan/` itself, once the tests no longer import the engine
(tracking issue 152, steps 9d and 9e).
