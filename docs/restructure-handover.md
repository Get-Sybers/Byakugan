# Restructure handover: what to do with `byakugan/`

Written 2026-12-24, in the working session that reviewed `main` and the first
`SSOT` attempt and landed the first twelve pull requests into `SSOT`. It is
meant to be read cold: by the owner, or by a new session that has none of
that context.

**The short answer, as of pull request 157: `byakugan/` is deleted.** The
engine is Go (`go/`), the Python that is left is tools named by their path
(`SSOT/utils/`, `elastic/loader/`), and nothing links one to the other.
Sections 2 to 5 are kept as the record of how that was reached; where they
describe a state that is gone, they say so.

## 1. Where things stand

Decisions the owner has made:

- **`SSOT` became `main` on 26 December**, at the owner's word: a fast-forward to
  the merge of pull request 177, so both are the same history. It was the
  integration branch until then, and `main` was left alone. Pull requests target
  `main` again, and nothing works on `SSOT` any more.
- **The engine is to be ported to Go.** Python stays for the Elastic loader
  (under `elastic/`) and for the STIX export, the STIX validators, the STIX
  import and the generators (all under `SSOT/utils/`). The owner settled the
  STIX export on 24 December: it is moved, not ported.
- **The single source of truth is a LinkML schema**
  ([design doc](https://claude.ai/artifact/KjbFuuGCSRQT3wccXHkEmf)), organised
  by the layers on the
  [model canvas](https://claude.ai/artifact/WuRprwGiqkpAcK4LFwCkcU). The
  design doc settles how: the schema is the one hand-edited place for a
  field, a type or a closed set of values; every consumer's file is
  generated from it; a target's own hints are annotations with that target's
  prefix; the fixtures are the contract; a hand edit to a generated file
  fails CI. It is not a list of options to choose between again. The object
  layer is built this way (section 5a), and
  [issue 158](https://github.com/Get-Sybers/Byakugan/issues/158) tracks the
  layers that are left.
- **Folder names are lowercase** (`SSOT/model`, `SSOT/utils`), and generated
  files do not live under `SSOT/`.

The old `main` ended at `e6ed2b6`, the last commit with the Python engine whole.
The first twelve pull requests after it, which ported the engine (the later ones
moved the model into the schema, section 5a):

| pull request | what it did |
| --- | --- |
| 145 | moved the Elastic runtime to `elastic/loader/` and the generators to `SSOT/utils/generator/` |
| 146 | made CI run for `SSOT`, and added this brief and the LinkML trial |
| 147 | moved `model/` to `SSOT/model/` and the STIX validators to `SSOT/utils/stix_validator/` |
| 148 | moved the hand-written rule files to `SSOT/model/` and the OpenCTI import to `SSOT/utils/import/cti_stix/` |
| 149 | started the Go port of the engine: the row store and the Anamnesis `car.db` reader |
| 150 | the first step of enrichment in Go: the fold of same-event rows; and the STIX export moved to `SSOT/utils/stix_export/` |
| 151 | the second step of enrichment in Go: the native identifiers |
| 153 | the last step of enrichment in Go (the links and inheritance, and the `enrich` command), then the relationship timeline in Go (the declared edges and the derived pass, and the `relationships` and `derive` commands) |
| 154 | the pipeline's first step in Go: finding sources and routing their files, and the `discover` and `route` commands |
| 155 | the build in Go: `byakugan-parse build` runs every stage in one process, for one source or a batch |
| 156 | reading written trees in Go: `byakugan-parse verify`, `timeline`, `crosssource`, `analytics` and `sigma`, the registry reader `byakugan-l1physical`, and the Sigma rule reader |
| 157 | the command in Go: `go/cmd/byakugan`, the container contract of `cli.py` |

[Issue 152](https://github.com/Get-Sybers/Byakugan/issues/152) tracks the
port: each step, each engine module, what still imports it and what each
step lets us delete. Update it when a port pull request merges.

The first `SSOT` attempt (commit `aedad6c`) was discarded on the owner's
instruction. It moved `model/` to `SSOT/Model` without updating any
reference, so 10 of 15 checks failed. Its only unique content was a short
`SSOT/README.md` note about four dimensions (D1 evidence spine, D2
attribution spine, D3 activity, D4 implied inferences).

The target layout agreed so far:

```text
SSOT/                 the source: nothing generated lives here
  model/              car/objects, sco, sdo, sro, smo, superset, relationships,
                      spindle, schema, projection, stix, sources
  fixtures/           rows every target must accept, and rows it must reject
  utils/
    generator/        writes into elastic/, go/, stix/ and docs/ from the model
    stix_validator/
    import/           CTI STIX, Sigma detections, YARA detections
go/                   the engine, once ported, plus generated Go types
stix/                 what STIX gets, generated: the export's projection, and the schemas of a bundle
elastic/              elasticsearch/, kibana/, loader/ (done; logstash/ and beats/ when a generator can write them)
docs/                 architecture, datamodel, ingest-sources, authoritative-sources, research/
tests/
```

## 2. What was in `byakugan/`, and where each thing is

The folder held three kinds of thing. All are gone from it:

- **The engine, in Python.** Each module was ported to Go and held to the
  Python byte for byte before it was deleted (section 5).

  | Python module | Go package |
  | --- | --- |
  | `pipeline` | `go/internal/pipeline` |
  | `enrich`, `native_ids` | `go/internal/enrich`, `go/internal/nativeids` |
  | `store`, `carmodel` | `go/internal/store`, `go/internal/carmodel` |
  | `superset`, `derive` | `go/internal/superset`, `go/internal/derive` |
  | `normalize` | `go/internal/normalize`, `go/internal/markers` |
  | `readers` | `go/anamnesis` (the `car.db` reader), `go/internal/readers` |
  | `verify`, `timeline` | `go/internal/verify`, `go/internal/timeline` |
  | `crosssource`, `l1physical` | `go/internal/crosssource`, `go/l1physical` |
  | `analytics`, `sigma` | `go/internal/analytics`, `go/internal/sigma` |
  | `cli`, `__main__` | `go/internal/contract`, `go/cmd/byakugan` |

- **Links** to the tools and data that had moved (section 3). The tools are
  now imported and run by their real names, so the links are deleted.
- **One data file**, the node set of the well-known GUIDs. It is at
  `SSOT/model/sources/wellknown_guid_nodes.json`.

## 3. What has moved, and how the links work

| moved | from | to | pull request |
| --- | --- | --- | --- |
| `projection`, `inverse_projection`, `load`, `_http` | `byakugan/elastic/` | `elastic/loader/` | 145 |
| `schema_gen`, `conform`, `gen_sources`, `sources_model`, `build_data_model`, `schemadata` | `byakugan/` | `SSOT/utils/generator/` | 145 |
| the whole model tree and both submodules | `model/` | `SSOT/model/` | 147 |
| `wirecheck`, the STIX bundle validator | `byakugan/` | `SSOT/utils/stix_validator/` | 147 |
| `validate.py`, the STIX contract drift check | `model/stix/` | `SSOT/utils/stix_validator/` | 147 |
| `relationships.yml`, `cascade_relationships.yml` | `byakugan/` | `SSOT/model/relationships/` | 148 |
| `spindle.yml` | `byakugan/` | `SSOT/model/spindle/` | 148 |
| `car_source_schema.yaml` | `byakugan/` | `SSOT/model/sources/` | 148 |
| `indicators.py`, `pattern-mapping.yml`, `cti.index-template.json` | `byakugan/exchange/cti/` | `SSOT/utils/import/cti_stix/` | 148 |
| `opencti.py` | `byakugan/exchange/` | `SSOT/utils/import/cti_stix/` | 148 |
| `stix.py`, the CAR to STIX projection | `byakugan/` | `SSOT/utils/stix_export/` | 150 |
| the `exchange/` package, with its data files | `byakugan/` | `SSOT/utils/stix_export/` | 150 |

Until 157, everything the Python engine imported or read kept its old path
as a link in `byakugan/`, because the image ran from the source tree by those
names, the moved code and the engine imported each other, and a built wheel
had to stay the same. All three reasons went with the engine, and so did the
links.

How the tools are named now:

- A tool is a module named by its path: `SSOT.utils.generator.spindle`,
  `SSOT.utils.stix_export.stix`, `elastic.loader.load`. Run it with
  `python -m <module>` with the repository's root on the Python path: the
  working directory (as `make` and CI do), `PYTHONPATH` (as the image does),
  or `pip install -e .`.
- The tools find the repository from where their files really are, three or
  four folders up, and read the model beside them. A wheel does not carry
  the model, so the tools need a checkout.
- **Four links are left, inside `SSOT/utils/stix_export/exchange/`**, to the
  OpenCTI import's files in `SSOT/utils/import/cti_stix/`. `import` is a
  Python keyword, so a module under a folder of that name cannot be named in
  an `import` statement, and the exchange package imports those two modules.
  A checkout still needs symbolic-link support for them (on Windows,
  Developer Mode or `core.symlinks=true`). They go when the import stands
  alone (section 4).
- **The image has to change with this** (GoDFIR-toolz, outside this
  repository): build the binaries of `go/bin/`, make `byakugan` the entry
  point, keep `PYTHONPATH=/opt/byakugan` for the tools, and import
  `elastic.loader.load` and `SSOT.utils.stix_export.exchange` in its check
  in place of `byakugan.cli`, `byakugan.pipeline` and the rest.

## 4. What is left, in a workable order

Done: every tool and the model tree have moved (section 3), the engine is
ported to Go and its Python deleted (section 5), the tools are named by
their paths, and CI runs and passes on `SSOT` (section 6).

1. **Change the image** (GoDFIR-toolz), as section 3 says. Its pull request 137
   builds the image from this branch, with the Go command as the entry point;
   the same evidence through both images gives the same files. The image is
   published by hand after it merges, from the release. The image that is
   published today still starts `python -m byakugan`. It pins an older commit, so
   the change of `main` does not touch it.
2. **Let the STIX import stand alone.** `indicators.py` and `opencti.py` are in
   `SSOT/utils/import/cti_stix/`, but `indicators.py` still imports
   `exchange.config`, `export`, `hits` and `objects`, and `opencti.py` is the
   one client for both pull and push. They need those helpers, or a slimmer
   rewrite, before the four links can go. `exchange/attack_index.py`, which
   builds the committed ATT&CK index from MITRE's STIX data, is a second
   importer. It lives with the export in `SSOT/utils/stix_export/exchange/`,
   because the export reads the same file. There is no YARA importer. The
   Sigma rule reader is `SSOT/utils/import/detections_sigma/rules.py`.
3. **`SSOT/model/` holds only the model** (done). Its scripts are under
   `SSOT/utils/`: `import/wellknown_guids.py` and `import/forensicartifacts.py`
   (the two `ingest_*.py`). `generate.py` and the projection's two scripts became
   part of the schema's build and of the pages (section 5a). Nothing generated is
   left in the folder.
   `scripts/e2e_elastic.py` still needs a home (`elastic/` or `SSOT/utils/`).
4. **Move the remaining layers into the schema**, one at a time, deleting
   the hand-written definitions as each one moves (issue 158). STIX was the last with
   definitions of its own. The version checks are left.

## 5a. The schema: where it stands

Built as the design doc describes, in the repository's own layout:

| the design doc's | here |
| --- | --- |
| `schema/*.yaml`, one file per module | `SSOT/model/byakugan.yaml` (the root), `car/header.yaml`, `car/types.yaml`, `car/objects/<object>.yaml`, `relationships/rows.yaml`, `relationships/lookup.yaml`; and `relationships/rules.yaml`, `spindle/registry.yaml` and `schema/evidence.yaml`, the shapes of the rule files, of the identity registry and of the lists of the evidence and the parsers |
| `manual/es/`, what the schema cannot say about a target | `SSOT/model/projection/elasticsearch.yml` and `SSOT/model/stix/conventions.yml` |
| `emit_stix`, a class for each type | `stix_files.py`, a projection: one row becomes several objects of the standard, not one of ours |
| `fixtures/valid`, `fixtures/invalid` | `SSOT/fixtures/` |
| `tools/build.py` | `SSOT/utils/generator/build.py` (`python -m SSOT.utils.generator.build`, `--check`) |
| the annotation vocabulary, and the lint that rejects unknown keys | `VOCABULARY` in `build.py`; the table in `SSOT/model/README.md` |
| CI: lint, fixtures, build, consumer tests | `make drift`, a CI step, `tests/test_schema.py` |

What is in the schema: every row the engine writes, and every row the Elastic
loader writes. The row header (11 columns), the 13 objects with their 219
fields and their actions, the relationship, inferred-node and content-node
rows (14, 11 and 8 columns), and the row of the relationship lookup index (13),
with where each column and field goes in Elasticsearch (its ECS field, its
copies, or that it is native and why; each action's `event.type`), how a
document's id is made, and where each column goes in STIX.

What is generated from it, and who uses it:

- `go/internal/carmodel/car_model.json`: the Go engine embeds it. The header,
  the object list and the three column lists that were written out in Go code
  (`store.Header`, `verify.Objects`, `superset.RelColumns` and its two
  siblings) are gone: all come from this file. The Python tools read the same
  file (`SSOT/utils/tree.py`).
- `elastic/loader/car_projection.json`: the loader projects by it. It is the one
  file of the projection the loader reads at run time.
- `elastic/elasticsearch/` and `elastic/kibana/`: the 34 templates and the
  Kibana space that `load --setup` applies. The build writes them itself
  (`elastic_templates.py` and `kibana_space.py`), and fails on a file there that
  nothing generates.

What it replaced, all deleted: the 13 generated object files
(`SSOT/model/car/objects/*.yml`), the 13 hand-written projection files
(`SSOT/model/projection/objects/*.yml`), the object writer in
`SSOT/model/generate.py`, the Go-model writer in `build_data_model.py`, and
the trial folder.

How it was held to what was there before:

- What the schema generates was compared with what was committed: the Go
  model's objects, fields and actions were identical, and so were all 13
  projection documents, field for field and in order.
- Nothing the engine or the loader writes changed: `tests/golden/` is
  untouched. The 34 Elastic templates that changed differ only in `_meta`,
  where they name their source.
- Every row the engine builds from the test sources (about 3,200) is valid
  against the JSON Schema that LinkML generates from the schema.

Things to know:

- **A column holds one kind of value, whatever the source wrote.** MITRE's
  model has no types, and sources differ: a pid is `"100"` in a Sysmon record
  and `100` in a memory image. The schema gives each field one range, the build
  writes the ones that are not text into `car_model.json` (`kinds`), and the
  engine converts where it makes an event (`go/internal/kinds`, called by
  `normalize` and by the `car.db` reader). What was found on the way: a memory
  image's addresses were numbers or text by their size, its truth values were 1
  and 0, and a Zeek mail's recipients are a list. A value that is not of the
  kind stays in `native.unconverted`. The conversion comes after the row's
  identity is minted, so no guid moved. `tests/golden/` did, on purpose: the
  whole content behind all 460 records was compared before they were recorded
  again, and every difference is text that became the number it says.
- **And one form**, where its values have one (`car/types.yaml`). How a value is
  written was in six places: `Lower(...)` in the maps, patterns and cases in the
  identity rules, the code that finds ids in native records, a table of
  transformations in the Elastic loader, the STIX export, and the import of
  indicators. All of them take it from the schema now. No guid moved: 42,000 rows,
  edges and nodes of random sources are the same as before, and the test sources
  differ in the values that got a form. What came to light: an indicator with
  `HKEY_LOCAL_MACHINE` or a hash in capital letters never matched a row, a SID in
  small letters was no account, and 375 of the export's objects over the test rows
  were not valid STIX. None is now, and the bundles' schemas say what the model says.
- **The header's Elasticsearch homes are on its columns**, in
  `car/header.yaml`, and the process object's two additions to them are in
  its own module. The `common_header` block of `conventions.yml` and the
  header tables that were written out again in `render_elastic.py` are gone;
  the generated header was compared with the block before it was deleted,
  and the header template's mappings did not change. `link_confidence` is an
  enum (`LinkConfidence`), whose values carry the number each is stored as.
- **The relationship, inferred-node and content-node rows are in the
  schema** (`SSOT/model/relationships/rows.yaml`), with their Elasticsearch
  homes. The engine's three column lists are generated into `car_model.json`
  (`rows`) and no longer written in Go. The three hand-written projection
  files, the copies of the lists in `validate.py`, the test that compared the
  copies and the generated snapshot `superset/relationship-schema.yml` are
  gone. Each generated projection was compared with its hand-written file
  before the file was deleted, and every relationship and node the engine
  builds in the tests (about 3,900) is valid against the schema.
- **The projection has no hand-written model left.** `conventions.yml` and
  `rel_lookup.yml` are gone, and so are the validator and the renderer. The
  lookup index's row is a class of the schema (`RelationshipEnd`), the recipe of
  a document's id is on `CarRow`, and the list of `car.*` paths is not written
  again: each was a column the schema already described. The rules those files
  stated are in `SSOT/model/projection/README.md`, and what the validator
  checked is a rule of the build, tried on a broken copy of the schema. What is
  left by hand is `elasticsearch.yml` (22 lines without its comments): the
  constants, what the loader stamps, the templates' settings. Held to what was
  there before: the 34 templates differ only in `_meta`, the loader writes the
  same bytes for 3,407 real rows, and the lookup rows of 20,000 random edges are
  the same.
- **The classes are types too.** LinkML's own generators give Go structs
  (`go/carmodel/types.go`, in the module other repositories import) and Pydantic
  models (`elastic/loader/car_models.py`). One repair is needed: gen-golang
  writes "any value" as an empty struct, which nothing decodes into, so the
  build writes `type Any = any`. Neither has a user in this repository yet; the
  tests hold both to the fixtures, and the Python ones to every row the engine
  builds.
- **A map is held to the schema where the IR is made.** `BuildIR`
  (`go/internal/authoring/model.go`) refuses one that names an object, an action
  or a field the model lacks, or that takes its action from the record as it is.
  Only `tests/test_schema.py` still reads MITRE's own files for the objects.
- **A relationship rule is held to the schema too.** The rules stay in the two
  hand-written files, which are data and not a model. `rules.yaml` is a schema of
  its own that says what a rule is made of, and the build validates both files
  with LinkML's validator. What a shape cannot say it checks itself
  (`rule_files.py`): each name a rule uses is one the model has, and each action
  has its verb. The verbs are an enum in `vocabulary.yaml`, which the row classes
  use too. The second list of the rules under `SSOT/model/schema/enrichment/` is
  gone, with its schema and its conformance rule: nothing read it.
- **Two rows of a logon's edge are one now.** The engine wrote the edge twice
  when the session a logon opened is the one it was asked from. `tests/golden/`
  moved for that alone: in the whole content behind all 460 records, the only
  difference is a row that was the same as another, and the counts of rows.
- **The identity registry is one file.** `SSOT/model/spindle/spindle.yml` has the
  rules, the samples with their guids, and the notes. The rules and the samples
  were 1,400 lines of Go tables, and `identity.yml`, `record.yml` and `golden.yml`
  were generated from both halves; all of that is gone. `registry.yaml` is its
  shape, and the build (`identity_files.py`) checks what a shape cannot say, makes
  each guid again, and refuses one that moved without its `version`. It writes the
  IR's `spindle` and `golden` sections, which `ir.json` has byte for byte as
  before. `spindle.py` still holds the registry and the maps together, because the
  maps are in Go.
- **The namespaces are one file too** (`namespaces.yml`). They were written out in
  `ids.py`, `ids.go`, `stix.py`, twice in `objects.py`, and in `constants.yaml`.
  The tools read the file at run time (`tree.namespace`), and `ids.go` gets the two
  seeds it needs from the build.
- **So are the well-known accounts** (`accounts.yml`): the `canon_user` section of
  the IR, the `identity` rules of the enrichment and the list Anamnesis had were the
  same fact three times, and Anamnesis had other names (`Local System` for
  `SYSTEM`). A build evens those out, so only a `car.db` read by itself shows them.
- **The loader checks each row against its class** (`car_rows.schema.json`), by the
  JSON Schema that LinkML generates. The one written by hand in `schema_gen.py`
  knew the header and the actions; this one knows every column and its kind.
  LinkML puts a reference where a column has a closed set of words, and following
  it for every row made a load 45 percent slower, so the build writes the words out
  in place. A load takes as long as before. The old check demanded four things the
  schema did not say: an edge's ends, its class, a node's id, and a closed set of
  words for how sure an edge is. They are in `relationships/rows.yaml` now. Before a
  hand-written check goes, break a row in each way it finds, and see that the
  generated one finds it too.
- **The schema has the canvas's layers.** `layers.yaml` names the seven, and the
  projection, as LinkML subsets, with the canvas's arrows between them. A module says
  which one it is of (`in_subset`), and what it has of another layer says so itself, as
  three classes of `schema/evidence.yaml` do. The build finds a file that is in no layer,
  and a class that refers to one it may not. `docs/datamodel/Layers.md` is the canvas's
  first page and `Objects.md` its thirteen others, made from the schema: they cannot
  fall behind, as the canvas and `docs/design/schema-layers.md` had. That was the plan
  of October, and each of its sections said that it was built another way. It is
  deleted. A field is of its class's layer and names none: what fills it is said once
  already, by the maps and by the rules.
- **The canvas's first three layers are two lists, the maps and three pages.**
  `schema/classes.yml` has the artefact classes with what each shows, and
  `schema/profiles.yml` the parsers; `evidence.yaml` is their shape. They were three
  "seed" files, and 110 YAML files were generated from them and the maps, which
  nothing but their own checks read. Those are three pages under
  `docs/ingest-sources/` now (`evidence_pages.py`). What the pages say was compared with
  the 110 files, entry by entry. All 124 rows of the classes are the same. The rest
  of the differences were faults of the old generator: it called the action of two
  maps open, because it took the `upper` of `map_value` for a fallback; in 14
  profiles it listed 37 names that are Byakugan's own, not the parser's; and it
  missed what a map reads only for the time or the guid of a row, or only keeps. A
  new check found a fault in the lists too: a rule was for the time `bounded|none`,
  as one word. CI skips the Python job for a change to `docs/` alone. The job
  `generated`, which nothing skips, holds these pages to the model.
- **A parser is one entry.** `schema/profiles.yml` had its versions and its record. Its
  home, developer and evidence were a table in Python (`DERIVATIONS`), and which maps
  read its files were 400 lines of Go (`irRoutes`). All of it is in the entry now: the
  build gives the engine its routing table (`parsers.json`), and `sources_model.py`
  reads the rest. The two old tables disagreed on the home of two parsers. Eight of the
  twelve sub-tools of gowindowlicker had no entry, and the other four were read from an
  older release.
- **The longest name in a file's name decides.** The routing table was ordered by hand
  and the first match won, so `.L2tUtmp` took the files of `.L2tUtmpx`: macOS logins
  were written as `l2t_utmp`. The build writes the longest name first, so the order in
  the list means nothing. Four recorded vectors held the wrong answer.
- **The relationships and MITRE's models are two pages.**
  `docs/datamodel/Relationships.md` has every relationship the engine can write,
  and `docs/authoritative-sources/Superset.md` what CAR and ATT&CK have
  (`relationship_pages.py`). They were four YAML files under `SSOT/model/`, which
  `snapshots.py` wrote. Two facts were only in that script's code, and are in the
  schema now: what is at the ends of the seven edges that have a name
  (`SpecialEdge` in `rules.yaml`), and which of ATT&CK's data elements an object
  is (`attack_elements`). `edges.py` gives the edges as data, to the page and to
  the STIX schemas. Both pages were read back and compared with the four files:
  every relationship, rule, identity, object and verb is the same. The old file
  said that a `process/execute` row makes an edge, and none does: the page has
  only what the engine writes, which a test holds it to.
- **Where a column goes in STIX is on the column** (`stix_path`), as STIX's own patterns
  write it. The prose of `stix/objects.yml` said it, and the 13 builders of `stix.py`
  did it again in code. `stix_files.py` looks each path up in OASIS's schemas and
  writes `stix/car_projection.json`, and one maker in `stix.py` makes every object by
  it. The old exporter and the new one were run on every row the tests build (3,174),
  on 12 whole trees and on 146,000 random objects: ids, properties and references are
  the same, but for what the changelog lists. The property list and the version of the
  extension are read from its own schema, where they were written a second time in
  `objects.py`, and the ids of a bundle are described once, in
  `SSOT/model/stix/README.md`.
- **The fixtures go into a real Elasticsearch** (`scripts/e2e_elastic.py`, step
  F), which takes every valid one, and each stream's mapping there is compared
  with the schema, field for field.
- **The Elasticsearch type of a field is on the field** (`es_type`), where
  it is not what the field's range gives. The hand-written table by ECS path
  (`projection/ecs_types.yml`) is gone: the table the loader and the renderer
  look types up in is generated, and was compared with the hand-written one
  before that was deleted. The build holds one path to one type.
- **Anamnesis takes the model from here.** It imports the package
  `github.com/Get-Sybers/Byakugan/go/carmodel`, which gives out the model the engine
  embeds, at the version of the engine's module that its `go.mod` pins. (It was a
  module of its own with a second copy of the file, until release 0.3.0: a module
  has to build from what is published, so none may need another at the same commit.
  For the same reason `go/anamnesis` prints the rows of a `car.db` and leaves their
  meaning to the engine.) Its vendored copy of the model is gone, and so is this
  repository's copy of that copy. The shape of a `car.db` (the key, the 12
  header columns, the side table) is in the schema too
  (`SSOT/model/car/car_db.yaml`): the reader here and Anamnesis's store both
  take it from what is generated.
- **MITRE is upstream, not the source.** `build_data_model.py` still reads
  the pinned files, for the superset, and `tests/test_schema.py` fails when
  the schema's objects, fields or actions differ from them.
- **LinkML is a development dependency**, pinned at 1.12.2. Nothing that runs
  in the image imports it.
- **`native` cannot be said to be an object.** LinkML's generators have no
  "an object with any keys", so its range is `Any`.

## 5. Porting the engine to Go

What must not change for anyone running Byakugan:

- The `byakugan` command and its sub-tools: `build`, `timeline`, `verify`,
  `car-vocab`, `load`, `stix-export`, `stix-behaviour`, `cti-pull`,
  `cti-sightings`. Each reads its `BYAKUGAN_<SUBTOOL>_*` variables, prints one
  JSON summary line and exits by the uniform table (0 ok, 1 nothing or verify
  failed, 2 config error, 3 partial). GoDFIR-toolz ships a `contract.yml`
  that describes this.
- The materialised tree: `car_<object>.jsonl`, `car_relationships.jsonl`,
  `car_inferred.jsonl`, byte for byte.
- Every minted identifier (`ids.py`, `spindle.py`, the five uuid5 namespaces
  in `SSOT/model/spindle/namespaces.yml`). These are wire format.

The order, one pipeline stage at a time, each proven identical to the Python
it replaces before that Python is deleted:

| stage | Python | state |
| --- | --- | --- |
| 1 | `store`: hold rows, write and read the JSONL tree | ported in 149 (`go/internal/store`) |
| 1 | `readers`: read an Anamnesis `car.db` | ported in 149 (`go/anamnesis`, its own module) |
| 2a | `enrich.fold`: the rows of one event become one row | ported in 150 (`go/internal/enrich`) |
| 2b | `native_ids`: the volume GUID, MAC address and device serial that enrichment lifts out of `native` | ported in 151 (`go/internal/nativeids`), the whole module |
| 2c | the rest of `enrich`: owner and parent links, the LUID and session joins, the Zeek and DNS stamps, inheritance, canonical accounts | ported in 153 (`go/internal/enrich`); `byakugan-parse enrich` runs the whole stage |
| 3 | `superset` and `derive`: declared and derived relationships, inferred nodes | ported in 153 (`go/internal/superset`, `go/internal/derive`); `byakugan-parse relationships` and `derive` run them |
| 4a | `pipeline`: which sources a processed tree holds, which files make one, which maps each is routed to | ported in 154 (`go/internal/pipeline`); `byakugan-parse discover` and `route` |
| 4b | `pipeline`: the build of one source and batch mode (`process_file`, `run_batch`) | ported in 155; `byakugan-parse build` |
| 5 | `verify` and `timeline` | ported in 156 (`go/internal/verify`, `go/internal/timeline`, on `go/internal/pypath`); `byakugan-parse verify` and `timeline` |
| 6 | `crosssource`, the read side of `l1physical` | ported in 156 (`go/internal/crosssource`; `go/l1physical` reads its own rows); `byakugan-parse crosssource` |
| 7 | `analytics` and `sigma` | ported in 156 (`go/internal/analytics`, `go/internal/sigma`); `byakugan-parse analytics` and `sigma`; the Sigma rule reader stays Python |
| 8 | the command line (`cli.py`, `__main__.py`) | ported in 157 (`go/internal/contract`, `go/cmd/byakugan`); the switch is the image's: see below |
| 9 | cut the Python tools and the tests loose from the engine, then delete it | |

How a stage is ported, as stage 1 did it:

1. Port the module to a package under `go/internal/`.
2. Give `byakugan-parse` a subcommand that runs the stage over JSONL, one
   event per line (`store-export`, `store-read`). That is the seam between
   stages while both languages are in play: `byakugan-anamnesis --in car.db`
   piped into `byakugan-parse enrich --in -` and then into
   `byakugan-parse store-export --in -` takes a memory image to its object
   rows without Python, and `byakugan-parse relationships --derive` over the
   same enriched events writes the three relationship files
   (`tests/test_go_derive.py` holds the whole tree against the Python
   pipeline). Since 155 `byakugan-parse build` does all of it in one
   process, files to tree, and the subcommands remain as the seams the
   parity tests use.
3. Record vectors from the Python module with a recorder that has a `--check`
   mode, commit them under the package's `testdata/`, and replay them with
   `go test`. (The 13 recorders, `tests/gen_go_*_vectors.py`, were deleted in
   stage 9d with the engine they recorded from; they are in the history.)
4. Add a pytest file (`tests/test_go_store.py`) that checks the vectors are
   current, drives the binary over them, and runs whole builds through both
   implementations by wrapping the Python function and capturing what the
   pipeline really hands it.
5. Wire the recorder into `make regen` and its check into `make drift`.
6. Delete the Python module only when nothing imports it. `store.py` is still
   imported by the Elastic loader, the STIX export and every reader of the
   tree, so stage 1 deleted nothing: the first deletions come when the build
   path (stages 2 to 4) is ported.

What stage 1 left open or found:

- **Code that needs SQLite goes in a sibling module.** Go has no SQLite in its
  standard library, and the engine module has no dependencies
  (`make -C go tidy-check` holds that). The owner chose a sibling module for
  the `car.db` reader, as `go/l1physical` already is: `go/anamnesis`, with
  `modernc.org/sqlite`. It imports the engine's `internal/` packages through a
  `replace` to `../`, and builds its own binary, `byakugan-anamnesis`. When
  the build path is ported, the engine has to run that binary or be linked
  with it from a module that may depend on both.
- **CI installs the Go version `go.mod` names, and scans it.** That was
  1.27.1, whose `encoding/json` has a known flaw (GO-2026-7038, fixed in
  1.27.5). The vulnerability scan failed the moment the first version of
  `carmodel` made that code reachable. Two things changed in 149: `carmodel`
  decodes with `pyjson`, so the engine module still does not use
  `encoding/json`, and the owner had the three `go.mod` files raised to
  1.27.5. When the scan fails on a standard-library advisory, look at the Go
  version first.
- **The Go reader refuses two things the Python reader lets through**: a BLOB
  column, and a `car.db` that does not exist (Python creates an empty one).
- **The vectors found a real difference in the existing Go decoder.** Python
  reads a number too large for a float (`1e400`) as infinity; the Go decoder
  rejected the line. Fixed in 149. Expect each stage's vectors to find a few of
  these.
- **Python's own rules are part of the behaviour.** The fold groups rows by a
  dict key and compares values with `==` and `str()`, so `1`, `1.0` and `True`
  are one key and `1` against `"1"` is not a conflict. `go/internal/record`
  has these rules (`PyEq`, `PyIn`, `PyKeyPart`, `PyStr`, `Truthy`); use them
  instead of Go's own comparisons, and where Python would raise, return an
  error.
- **A value JSON cannot carry** is written by the Python store as `str(value)`
  (`default=str`). A stage that hands events to Go has to serialise them the
  same way.

What stage 2 found:

- **A whole build proves a link only if the build makes it.** The shared test
  sources make four of the fourteen things enrichment writes. So
  `tests/test_go_enrich.py` writes two sources through the real maps, an
  event-log host and a Zeek capture, and fails if any link went unwritten.
  Do the same for stage 3: check what the builds exercise before trusting
  that they agree.
- **Enrichment changes events in place**, and a row is changed again when a
  later row links to it (a logout writes into its login). The Go stage reads
  JSON, so it never shares a row with Python; compare what each returns.
- **Ordering is Python's too.** Times are compared as text or as numbers,
  never across the two; `record.PyOrder` does it exactly.
- **Three deliberate differences**, none reachable from a real row: a time
  that is a NaN or a list is refused; a row whose host is a NaN joins
  nothing; text is lower-cased by Go's rules. `go/README.md` has the detail.

What stage 3 found:

- **The test sources are shared now.** `tests/port_sources.py` writes an
  event-log host, a Zeek capture and a memory image through the real maps,
  and builds every source with the Python pipeline, keeping what each stage
  was handed. A later stage's test starts from there and adds what it needs
  the builds to make.
- **Two rules no real source makes**, so only the vectors hold them: the
  process-modify edge (no map names a modifier) and the session an
  authentication opened but no row shows (the logon that opens a session
  writes its row too). A third, the http row to the file it carried, cannot
  fire at all: see section 8.
- **`internal/event` holds what the stages share** when they read an event
  as Python does (the blank test, the native record, a tuple as a dict key,
  an ordering). Stage 4 onwards should use it, not write those again.
- **The decoder had no nesting limit.** The derived pass reads a join value
  written as JSON text, which is the first time the engine decodes text a
  record's field carries. A few million brackets overflowed the stack. The
  decoder now stops at 9,998 levels, where CPython 3.13 raises.
- **The rule files reach Go quoted.** The build refuses a YAML key that is not
  a string, so an unquoted `on:` (which YAML reads as `true`) fails the drift
  check instead of voiding a rule's scope.

What stage 4 found and settled:

- **`sources.yaml`.** Each build writes the manifests of the maps that
  contributed, as YAML, from `sources_model.build_source_doc`, a Python
  generator. A manifest depends only on the maps, so
  `python -m byakugan.gen_sources --write-go` renders them when the maps
  change and the build embeds them, like the rules: no YAML writer in the
  engine, and the file stays byte for byte. The `sensor_version` in them is
  the package version at generation time.
- **The `car.db` reader is another module's binary.** The build runs
  `byakugan-anamnesis` (`$BYAKUGAN_ANAMNESIS_BIN`, else beside
  `byakugan-parse`, else on `PATH`), as Python runs `byakugan-parse` today.
  That keeps the engine module free of dependencies.
- **The parse loop is a package now** (`go/internal/parse`): the `parse`
  command and the build both call it.
- **Events are copied where JSON used to separate them.** The Python
  pipeline read each event from the parser as JSON, so no two shared
  anything. In one process they could share what their record held, and
  enrichment changes events in place: the build clones each event as it
  leaves the parser (`pyjson.Clone`).
- **Small sources cannot show ties.** Whether two engines break ties alike
  only shows on many rows that share a time, a pid or a hash.
  `port_sources.bulk_source` writes such a source at random from a seed;
  the two builds agree on every one tried, up to 42,000 events.
- **The first whole build showed the lifts were slow.** Enrichment rendered
  each native record three times and ran every pattern over it. It now
  renders once and tests cheaply for what a pattern cannot match without.
  The build is still only about half again as fast as the Python pipeline
  (which already parses in Go): JSON encoding and garbage collection are
  what is left, untuned.

The order was settled on 24 December: the owner asked to port the rest and
then remove the Python, so the switch comes with the command line (stage 8)
and nothing is deleted before the ports are done. Deleting earlier would
free very little: the modules still to port import the ported ones (`verify`
imports `enrich` and `superset`, `timeline` imports `store`, and so on), and
they stay as the reference their Go ports are checked against. Issue 152
lists which module waits on what.

What the switch touches:

- **The image ships one Go binary and would need three.** The engine reads
  SQLite through two small binaries of the sibling modules:
  `byakugan-anamnesis` (a memory image's `car.db`) and
  `byakugan-l1physical` (a case's registry, for the cross-source stage).
  GoDFIR-toolz builds them with `make build` and sets nothing else: the
  engine finds them beside `byakugan-parse`.
- **`--stix` stays Python.** The batch's optional STIX step calls the Python
  export, so whatever runs a Go build still calls Python for it.
- **An error's text is the language's.** A failed source is reported as
  `"<ExceptionName>: <message>"` by Python; the Go build cannot say
  `KeyError`. Agree what a consumer may rely on there before the switch.
- **Row order in a nested source.** The Go build reads sub-directories in
  name order; Python read them as the file system listed them.

What stage 5 found and settled:

- **The timeline's second source stays Python.** `timeline.py` can read its
  entries back from Elasticsearch through the loader's inverse projection.
  That is Elastic tooling, so it is not ported: the Go timeline takes
  entries made elsewhere with `--entries`, and filters, orders and writes
  them as it does a tree's. Stage 8 has to give the Python fetch a home in
  `elastic/loader/` and have the command line run it.
- **A written tree is found by Python's rules**, which differ between the
  two: the run-through walks (`os.walk`: no links to directories, hidden
  directories included), the timeline globs (links followed, hidden
  directories passed over, and a link back up the tree read again each
  time round until the system refuses the path). `go/internal/pypath` holds
  those rules, and `os.path.realpath`, as a direct port.
- **Entries that differ only in the order of their keys** tie to the last
  in the timeline's ordering and are written in the order they were read,
  in Python as in Go. For such a pair the file depends on where the entries
  came from. Not changed: it would change the Python's output.
- **Two fixes to shared Go helpers** came out of the vectors: the integer
  parser now reads a decimal digit of any script and stops at 4,300 digits,
  as `int()` does, and the row reader takes a directory named like a tree
  file for a missing file.

What stage 6 found and settled:

- **The registry is read by its own module.** `crosssource` learns which
  machine a source belongs to from the case's L1-physical registry, a
  SQLite file. `go/l1physical` already owned its schema and its writes, so
  it now reads its rows too and prints them (`byakugan-l1physical spindles`);
  the engine reconciles them. That is a third binary. The alternative, one
  binary for both SQLite readers, would have meant renaming `go/anamnesis`
  or making `go/l1physical` depend on the engine module, which its outside
  users (the GoDFIR-toolz tools) would then have to resolve.
- **`l1physical.py` is two things.** Its reader is ported. Its other half
  renders the registry's DDL into `go/l1physical/schema.sql`, which is a
  generator: it stays until stage 9, and then either moves to
  `SSOT/utils/generator/` or the Go module keeps its own schema.
- **The rule for "the same record in two sources"** was in the Python
  spindle module only. It is `spindle.EquatableAcrossSources` in Go now,
  over the identities the IR already carries.
- **Host names are matched by Go's lower-casing.** Python uses `casefold`,
  which differs for a few letters beyond ASCII. A full case-folding table
  for host names did not seem worth carrying; the difference is pinned by a
  test and listed in `go/README.md`.

What stage 7 found and settled:

- **Sigma rules are YAML, and stay read by Python.** The engine reads no
  YAML. The MITRE analytics are pinned, so a generator renders them to an
  embedded JSON file. Sigma rules come from outside at run time, so reading
  them is an import: `SSOT/utils/import/detections_sigma/rules.py` writes
  them as JSON lines and `byakugan-parse sigma --rules-json` takes those.
  Stage 8's command line has to run the reader in front of the engine.
- **The Sigma field map is generated from the Python for now.**
  `SSOT/utils/generator/sigma_fields.py` imports `byakugan.sigma` to derive
  it from the maps. Stage 9 has to make it read `ir.json` itself.
- **Python-only regular expressions do not run in Go.** A lookaround, a
  backreference, an atomic group, a possessive repeat or verbose mode in a
  rule's `|re` value: the test never holds, and the command says how many.
- **Hits have a wire form now.** `analytics --car-dir` and `sigma --hits`
  print hits as JSON lines, with the fields of the Python `BehaviourHit`.
  That is what the STIX export will read once it stops importing
  `analytics` (stage 9).
- **Two rules about text became shared helpers**: `record.PyLower` is
  Python's `str.lower()` (the dotted capital I and the final sigma), and a
  case-blind pattern takes the dotted and the dotless i for an i, as
  Python's `re.IGNORECASE` does.
- **A lookup quirk kept as it is**: a dotted field name whose first part is
  not on the row is not looked for in the native record, so the pinned flow
  analytics over `proto_info.*` only see a top-level `proto_info`.
- **One pinned analytic cannot fire** in either engine: CAR-2014-11-003's
  pattern begins with `$`.

What stage 8 found and settled:

- **The command is a second binary.** `byakugan` (the container contract)
  and `byakugan-parse` (the stages, one sub-command each) share the
  commands in `go/internal/commands`. The contract layer runs them with
  their output caught, as `cli.py` ran the Python mains.
- **Five sub-tools drive Python tools, and the contract is Go for them
  too**: `load` and the four exchange sub-tools. The Go command reads their
  variables, starts the tool's own command line (`byakugan.elastic.load`,
  `byakugan.exchange`) and makes the summary from what the tool prints. So
  nothing the Go command starts goes through `cli.py`. The `--stix` step of
  a build starts `byakugan.stix export` the same way.
- **The timeline's Elasticsearch source moved to the loader**, as
  `elastic/loader/entries.py`: it prints entries, and the Go timeline
  filters, orders and writes them. `timeline.py` imports it until it is
  deleted.
- **The loader's secrets go by the environment.** A Python tool started as
  a process would otherwise carry the API key and the password on its
  command line. The loader reads `BYAKUGAN_LOAD_ES_API_KEY` and
  `BYAKUGAN_LOAD_ES_PASSWORD` when no flag gives them.
- **The switch is not in this repository.** Here the Go command exists, is
  built by `make build` and is proven against `cli.py`. What runs is
  decided by the GoDFIR-toolz image: its Dockerfile builds one Go binary
  and runs the Python command today. It has to build `go/bin/`'s three
  binaries and make `byakugan` its entry point, keeping Python for the five
  sub-tools.
- **One place where `cli.py` breaks its own contract**: a switch read after
  a sub-tool has started (`BYAKUGAN_BUILD_DERIVE=perhaps`) raises past the
  handler and ends on a traceback. The Go command reports a config error.
- **The module names are in one place**, `go/internal/commands`
  (`LoaderModule`, `EntriesModule`, `ExchangeModule`, `StixModule`). They
  change there when the tools get an import path of their own.

Stage 9 is the removal, in five steps (issue 152 has the list). What 9a and
9b settled:

- **9a is the stage 8 items above**: the Go command starts each Python tool
  by its own command line, so nothing it starts goes through `cli.py`.
- **9b: the tools that read a built tree read only that and the model.**
  `SSOT/utils/tree.py` is what they share: the published CAR model
  (`SSOT/model/car/objects/*.yml`), the identity rules
  (`relationships.yml`), a tree's JSONL, two value helpers, and the engine's
  binary for what only the engine computes. The STIX export gets the content
  entities, the analytics catalogue and the behaviour hits from
  `byakugan-parse` (`derive --content`, `analytics --catalogue`,
  `analytics --in` or `--car-dir`).
- **How 9b was checked**: 19 trees (real builds with and without the derived
  pass, the end-to-end sources, a row of every object, rows with the
  projection's special cases, and 1,300 rows on which 42 analytics fire)
  were exported before and after. Every bundle is byte-identical. The tree
  the end-to-end script now has the engine write is byte-identical to the
  one the Python engine wrote.
- **The STIX export owns the STIX id recipe** (`STIX_NS`, `CAR_NS`,
  `canonical_json`). `ids.py` still has its copy for the generators until
  9c; `tests/test_tree.py` holds the export's to the namespace in the IR.
- **The published model files are now read at run time** by the loader and
  the export. They were generated by `SSOT/model/generate.py` from the Python
  engine (`carmodel`, `store.HEADER`). 9c has to give that generation
  another source: the stored header has to be written down in the model.
- **The end-to-end workflow builds the engine** before the script runs, and
  runs on changes under `go/` too.

What 9c settled:

- **Nothing outside the engine imports it any more**, tests aside. The
  check is `engine_uses.py` in the session's scratch tools: it resolves
  every import against the package and lists the files outside the engine
  that reach in. It lists none.
- **Model facts the generators took from engine code come from the model.**
  The stored header is the schema's (`SSOT/model/car/header.yaml`, read as
  the generated `car_model.json`); the relationship columns are the
  `fields` of `projection/relationships.yml`; the relationship and cascade
  rules are the YAML files themselves. `tree.py` reads them all.
- **Four pieces of the old package were generator code all along**, and
  moved to `SSOT/utils/generator/` (with links, like the rest): `ids.py`
  (the recipe), `mappings/` (the IR reader), `spindle.py` (the registry
  snapshot and its checks) and the DDL half of `l1physical.py`, as
  `l1physical_ddl.py`. They are no longer counted as engine.
- **The registry renders external golden vectors itself**, where it called
  the Python resolver (`normalize._guid`) and `derive._as_guid`. The forms
  are three one-line renderings; `verify_registry` still holds them to the
  vectors the IR pins, and the Go engine's own tests hold the engine to the
  same pins.
- **`mappings/_common.py` is deleted**: helpers for Python maps that no
  longer exist, used by one test assertion, which now reads the registry.
- **The Go engine writes the four session keys out in full**
  (`target_session_guid` and its three siblings), where it built them from
  a prefix: the STIX contract check finds each native key as a literal in
  the engine's sources.
- **What is left of the engine in `byakugan/`** is 17 modules that nothing
  but each other and the tests import: `store`, `readers`, `carmodel`,
  `enrich`, `native_ids`, `superset`, `derive`, `pipeline`, `verify`,
  `timeline`, `crosssource`, `l1physical` (its read side), `analytics`,
  `sigma`, `cli`, `__main__`, `normalize`.

Where 9d stands:

- **Every behaviour test runs against the Go engine.** `tests/engine.py`
  is a facade: one namespace for each stage (`enrich`, `pipeline`,
  `store`, `superset`, `derive`, `timeline`, `verify`, `crosssource`,
  `native_ids`, `analytics`, `sigma`, `normalize`, `readers`,
  `l1physical`, `cli`, `carmodel`), each over `byakugan-parse`, the
  sibling binaries or `go/bin/byakugan`. A test changed its import from
  `byakugan` to `engine` and kept its expectations: 46 files.
- **The stage binary prints what a test asks one stage for**: `resolve`,
  `native-ids --values`, `relationships --print`, `derive --stage`,
  `analytics --filter`, `sigma --catalogue` and `--in`.
- **A test of a Python private was not dropped.** Either its cases are in
  the vectors the Go tests replay (checked case by case), or they became a
  Go test with the same cases (the reconstruct scope, a stamp out of range,
  the run-through's helpers and row loading, a default output directory
  that is a file or read-only, two machine names for one host id, the
  object and action words of a search), or it was restated on what the
  engine writes (the stored columns, the source manifests, the order of
  tied timestamps, the Sigma grammar as rules).
- **The parity layer no longer needs Python either.** Each of the 15
  `tests/test_go_*.py` files had four kinds of test:
  - the recorder's check that the vectors are current: gone, with the 13
    recorders and their 26 lines in `make regen` and `make drift`. The
    vectors are frozen;
  - the binary against the recorded vectors: kept, reading the committed
    JSON (`tests/vectors.py`);
  - Go against Python on real builds: now Go against a record of what both
    made (`tests/golden/`, 460 entries: an exit code and a summary as
    written, every file by its line count and digest);
  - tests of the command itself: kept.
- **The record is the Python engine's.** It was recorded from the Go engine,
  and then, before anything was deleted, made again by the Python engine
  entry by entry: 369 directly (every build, fold, enrichment, relationship
  file, read-back, re-derivation, report, timeline, route, convergence and
  hit), and the 91 of the command line by running the same tests with
  `python -m byakugan` in the Go command's place. All 460 were the same. So
  were the events each source parses to, which is what the stage-by-stage
  tests now start from (`byakugan-parse build --parsed`).
- **The stages are still chained against the build.** The tests that fed
  Go's stages the events Python's pipeline handed its own now take the
  events the build parses, run `enrich`, `store-export` and
  `relationships --derive` one after another, and hold the result to the
  tree the build wrote.
- **`make golden`** records `tests/golden/` again after a change that is
  meant. It is not part of `make regen`: the record moves only on purpose.
- **Nothing outside `byakugan/` imported the engine after that**: not a tool,
  not a generator, not a test.

Stage 9e, which deleted it:

- **`byakugan/` is gone**: the 16 engine modules, the package's two own
  files, the 20 links, and the one data file, which moved to
  `SSOT/model/sources/wellknown_guid_nodes.json`.
- **The tools are named by their paths** (section 3). Their relative imports
  were written for the linked layout (`from . import tree` from a generator,
  `from .exchange.objects import` from `conform`), and five of them found the
  repository by counting folders up from `byakugan/`. Both are rewritten for
  where the files are. The names changed in the Makefiles, CI, the Go
  command's four module names, the tests and the documents.
- **Nothing the engine or a tool writes changed.** `tests/golden/` is
  untouched, and it was the check: the first pass of the renaming changed two
  outputs, and the record caught both.
  - The extension schema's published address
    (`.../main/byakugan/exchange/extension/dxdfir-extension.schema.json`) is
    written into every STIX bundle. It is kept as published.
  - Every tree's `sources.yaml` carried a sentence that named
    `byakugan.mappings`. It was reworded when the parsers became one list.
- **The project file packages the tools, not an engine.** `pip install -e .`
  puts the checkout's `SSOT.utils` and `elastic.loader` on the path and
  installs the two dependencies. The `byakugan` console script is removed:
  the command is the Go binary.
- **Checked from three starting points**: a fresh environment with the
  project installed afresh, from the state CI starts in (the whole suite, and
  each test file by itself); the image's way (nothing installed, the
  repository on `PYTHONPATH`, another working directory), in which the Go
  command built a tree with its STIX step and loaded it; and `make check`.

The parse stage was ported this way before: the Go code was proven
byte-identical to the Python path, the vectors were committed under
`go/internal/*/testdata/`, and only then was the Python deleted.

The Go engine cannot import Python, so three things it gets from Python today
must come from generated files instead:

- the CAR object model: done in 149. `go/internal/carmodel/car_model.json` is
  generated by `python -m byakugan.build_data_model --write-go-model` and
  checked by `make drift`;
- the rules: `relationships.yml` is done in 150 and
  `cascade_relationships.yml` in 153 (`go/internal/rules/*.json`, written by
  `python -m SSOT.utils.generator.build` since layer 6);
- the schema directory (`schemadata`, gone since layer 8);
- generated data the engine reads at run time: `wellknown_guid_nodes.json`
  is copied beside the Go code by the same `go_inputs.py` (151). When the
  Python engine goes, `SSOT/utils/import/wellknown_guids.py` (it was
  `SSOT/model/ingest_wellknown_guids.py`) should write the Go copy directly.

That is the point where the LinkML generator and the Go port meet.

The Go module path is `github.com/Get-Sybers/Byakugan/go`. Do not rename the
`go/` folder: 102 import lines use the path, and `go/l1physical` is a module
other tools share.

## 6. CI: what was wrong, and where it stands

The main workflow, `.github/workflows/ci.yml`, failed at startup on every run
from 19 to 24 December, on `main` and on every pull request. No job started.
Only `elastic-e2e` ran, and it passed.

The cause: the workflow calls four reusable workflows as
`Get-Sybers/BalrogsGate/.github/workflows/reusable-*.yml@v0.1.0`, and
`.github/ci-deployment/requirements.yml` pins the same tag. BalrogsGate had
no tags at all. Its own README says every caller pins a reviewed, immutable
`vX.Y.Z` release tag, and Byakugan's `pinact.yaml` and `zizmor.yml` are
written around that rule.

Two changes fixed it:

1. **In BalrogsGate: the `v0.1.0` release.** The owner published it on
   24 December at commit `30d683b` ("read caller tool configuration from
   .github/"), the tip of its `main`. A cloud session cannot do this step: its
   tag push and its release request were both refused. Release immutability
   is now switched on in BalrogsGate's settings, but GitHub reports the
   `v0.1.0` release itself as not immutable, so that one release is not
   locked.
2. **In Byakugan: the workflow runs for `SSOT`.** Pull request 146 added
   `SSOT` to the pull request and push triggers of `ci.yml`, and to the push
   trigger of `elastic-e2e.yml`. It has no use there now that `SSOT` is `main`.

The first real run, on pull request 146, passed all 20 jobs, and the run on
`SSOT` after the merge passed too.

Most gates can be reproduced locally with the tool versions BalrogsGate pins:
the must-have file check, every hook over every file (prek 0.5.5), the
gitleaks scan of every commit, the comment budget (a 25% limit overall and
40% per file), the pull request title rule, Markdown style, offline links,
spelling, and in both Go modules gofmt, `go vet`, `go mod tidy -diff`,
golangci-lint, the build and the shuffled tests. Four things need the real
run: zizmor's online audits, `govulncheck`, the arm64 runner, and Python
3.12.

The comment budget is tight in `pyproject.toml`: 38.8%, against the 40% limit
per file. A few more comment lines fail CI.

## 7. The `model/` move: what it changed and what it left alone

`model/` moved to `SSOT/model/` in pull request 147, with every reference
updated. What is worth knowing afterwards:

- **The published addresses name a release now** (contract v8,
  `SSOT/model/stix/changelog/v8.md`). They named the files on `main`, at the paths
  they had before the move, and were left so on purpose until `SSOT` became `main`:
  three of them, which every exported STIX bundle carries, then gave a 404. A file
  of a release never moves. `tests/test_published_addresses.py` holds each address
  to its file.
- **The model's scripts are run as modules**, such as
  `python -m SSOT.utils.generator.build`. `make regen`, `make drift` and
  `make check` hide the commands.
- **Paths built from parts gained an `"SSOT"` part**
  (`os.path.join(root, "SSOT", "model", ...)`), in Python and in
  `go/internal/conform/conform_test.go`.
- **The submodules moved, their names did not.** They are at
  `SSOT/model/sources/car` and `SSOT/model/sources/forensicartifacts`. The
  names in `.gitmodules` are identifiers and stay as they were.
- **Generated files changed only by the path they name.** They were
  regenerated in the `Makefile` order, not edited.
- **Dated records keep the paths they were written with**: `docs/research/`,
  `docs/car-provenance/`, the STIX changelogs, `go/DESIGN.md` and old
  `CHANGELOG.md` entries still say `model/`.
- **Not moved:** `scripts/e2e_elastic.py`, and the scripts inside the tree
  (section 4, step 3).

## 8. Findings to keep in mind

- **The check that could not fail is fixed.** `make drift` ran
  `python SSOT/model/generate.py --check`, but the script had no check mode:
  it rewrote its outputs and exited 0, so a hand edit to a generated file passed
  every check. The script is gone. Each generator's `--check` writes nothing and
  fails on a file that differs: `tests/test_relationship_pages.py` edits a page by
  hand to see that it does.
- **A derived link that cannot fire.** `http_file_transfer` joins an http
  row's `native.resp_fuids` to a file row's `guid`. The Zeek files map mints
  that guid as `file-<fuid>`, so `FdEQ` never equals `file-FdEQ`, and a real
  capture gets no such edge. `tests/test_derive.py` passes because it builds
  the rows by hand with bare fuids as guids. Joining on `native.fuid` would
  fix it; it is a rule change, not part of the port, and both engines agree
  on today's behaviour.
- **Some objects of a STIX bundle break the standard**, as they always did. Of the
  3,174 rows in the tests, `wirecheck` finds: a registry key that starts with `HKLM`,
  where the standard asks for the hive in full; a header of a request that is a text,
  not a list; a connection that has neither end, from records that name none (SRUM,
  BITS); a registry key or a file that has neither a name nor what is in it; an IPv6
  address that maps an IPv4 one. It also refuses a process with nothing but an integrity level, which the
  standard's text allows: that is a slip in OASIS's schema. The export's `tunnel` is
  the method `connect`, and a host that is an address is written as a domain name. To
  correct them changes what a bundle holds, so it is a new version of the contract.
- **Elasticsearch refused every Windows logon (4624, 4625), in `main` too.** It
  refuses a whole document that writes to an alias. The templates made
  `car.<object>.<field>` an alias for every mapped field, and the loader wrote to
  that name in two cases: for a field that shares its home (`uid` beside
  `target_uid`), and for a value its home cannot hold (`*` for a UDP socket's
  remote address). Zeek DNS rows, the processes of a memory image that have a SID
  and its UDP sockets were refused the same way; Kerberos and NTLM events were
  not. The load said `partial`, but it often said that when nothing was wrong:
  the engine writes the edge of a logon twice when the session that asked for it
  is the one it opened (a SYSTEM service starting), and the loader took the twin
  for a failure. All three are fixed (contract version 4), and
  `tests/test_documents_fit.py` holds every document to the templates without a
  cluster. A case that is loaded already has to be loaded again
  (`elastic/README.md`). The engine writes that edge once since layer 6. Still
  open: a native record nested more than 20 levels deep is refused, which no
  source here writes.
- **A failed `--setup` does not fail a load.** When Elasticsearch refuses a
  template, or Kibana cannot be reached, `load` writes the error in its report
  and still ends with status `ok`, so the documents after it can be stored
  without their types. It has always been so. Making it a failure changes what
  the container reports, so it is a decision, not part of the restructure.
- **The least-privilege loader could not start a new case.** The first document
  of a data stream fills in its `data_stream.*` constants, which Elasticsearch
  counts as a change of the mapping, and the role `logs_car_writer` had no
  privilege for one: every document of a new namespace was refused, in every
  stream but the lookup index. It has `auto_configure` now, in the `elastic-e2e`
  workflow and in DX_DFIR (`dxdfir_stack/vars/main.yml`). The live gate starts a
  case as that account, and then tries what it must not do (steps F and G). Two
  things to know:
  - Without the templates, that role has every document stored in streams whose
    types Elasticsearch guessed, where the old one lost most of them. So the
    loader fails on such a stream and says what to do (step A2).
  - The lookup index is a plain index, and there Elasticsearch lets whoever has
    `create_doc` add a field to the mapping. The old role could do that too. It
    changes no document.
- **Documentation restates facts in many places.** The regeneration commands
  appear in about 15 documents and the repository layout in about 10. Three
  places still say the row header has eight columns; it has eleven.

## 9. Open decisions

- Is `import` run-time ingestion or a refresh that commits model data?
- Are mappings still authored in Go, or moved to data that Go reads?
- Are Logstash and Beats real targets? Nothing in the repository configures
  either today.
- How is a vector changed when a change to a stage is meant? The vectors
  under `go/**/testdata/` were recorded from the Python engine, and nothing
  records them again. A change to the model that moves what a stage returns
  (a new field in an object, say, which the store writes as a column) fails
  the Go tests that replay them, and today the vector is then edited by hand
  (one kind of value for each column took three events of one vector file,
  because the stages after `normalize` take what they are given).
  The alternative is an update mode in the Go tests, which writes what the
  engine returns back into the vector; that makes each vector a second
  golden file. `tests/golden/` already works that way (`make golden`).

## How to prove a checkout

```bash
make setup
```

```bash
make check
```

`make check` runs every drift check, the Go checks in all three modules and
the test suite. It needs the development dependencies, LinkML among them
(`pip install -e '.[dev]'`), and passes with 1,054 tests.

To reproduce the check the image has to make now, install only the two
runtime dependencies, then run from outside the checkout with the repository
on `PYTHONPATH`:

```bash
PYTHONPATH=/path/to/Byakugan python3 -c 'import elastic.loader.load, elastic.loader.entries, SSOT.utils.stix_export.stix, SSOT.utils.stix_export.exchange, SSOT.utils.tree'
```

```bash
PYTHONPATH=/path/to/Byakugan /path/to/Byakugan/go/bin/byakugan load --help
```

The second command is the Go command starting a Python tool: it needs the
interpreter (`$BYAKUGAN_PYTHON`, else `python3`, else `python`) and the path.
