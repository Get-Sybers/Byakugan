# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The Go engine has a row store, `go/internal/store`: the first stage of the
  engine port after parsing. It writes and reads the `car_<object>.jsonl` tree
  byte for byte as `byakugan/store.py` does, behind two new subcommands,
  `byakugan-parse store-export` and `store-read`. The pipeline still uses the
  Python store. The Go store lays rows out by
  `go/internal/carmodel/car_model.json`, generated from the pinned CAR sources
  (`python -m byakugan.build_data_model --write-go-model`).
- The Go engine can fold: `go/internal/enrich` ports the first step of
  enrichment, which makes one row of the rows that are the same event, behind
  a new subcommand, `byakugan-parse fold`. It gives the same rows as the
  Python fold, which the pipeline still uses. The rules it folds by reach Go
  as `go/internal/rules/relationships.json`, written from
  `SSOT/model/relationships/relationships.yml` by
  `python SSOT/utils/generator/go_inputs.py`.
- `go/internal/nativeids`, a Go port of `byakugan/native_ids.py`: the volume
  GUID, hardware MAC address and USB device serial a row carries only as
  text in its native record, the second step of enrichment. A new
  subcommand, `byakugan-parse native-ids`, prints them for each event. It
  finds what the Python module finds, which the pipeline still uses.
- The Go engine can enrich: `go/internal/enrich` now ports all of
  `byakugan/enrich.py`. After the fold and the native identifiers it links
  each row to the process that owns it, a process to its parent, an
  authentication and a logout to their sessions, a Zeek http or file row to
  its connection, a flow to the names DNS, TLS and its certificate give it, a
  BITS stop to its start, a file to the process that ran it and a remote
  thread to its target, and fills what a row inherits. A new subcommand,
  `byakugan-parse enrich`, runs the stage over one source's events. It gives
  the same events as the Python enrichment, which the pipeline still uses.
  It refuses a time that is a NaN or a list, which Python would compare.
- The Go engine can build the relationship timeline: `go/internal/superset`
  and `go/internal/derive` port `byakugan/superset.py` and
  `byakugan/derive.py`. A new subcommand, `byakugan-parse relationships`,
  writes `car_relationships.jsonl` from one source's enriched events: the
  declared edges, and with `--derive` the links on a shared identity, the
  actor edges, the inferred nodes (`car_inferred.jsonl`) and the content
  nodes (`car_content.jsonl`). `byakugan-parse derive` does the same again
  over a written tree. Both write what the Python modules write, which the
  pipeline still uses. The verbs reach Go as
  `go/internal/rules/cascade_relationships.json`, written by `go_inputs.py`.
- The Go engine can find its inputs: `go/internal/pipeline` ports the first
  part of `byakugan/pipeline.py`. `byakugan-parse discover` lists the
  sources under a processed tree, and `byakugan-parse route` says which files
  make up a source, which maps each is routed to and whether it is a raw
  log2timeline container. Both answer as the Python pipeline does, which
  still runs. The sub-directories of a source are read in name order, where
  Python read them in the order the file system listed them.
- The engine's command is in Go: `go/cmd/byakugan` is the port of
  `byakugan/cli.py`, the container contract. `build`, `timeline`, `verify`
  and `car-vocab` run in Go from end to end, with the summary line, the
  logs and the exit codes of the Python command. `load` and the four
  exchange sub-tools drive tools that stay Python: the contract is the Go
  command's for them too, and it starts each tool's own command line
  (`python -m byakugan.elastic.load`, `python -m byakugan.exchange`, by
  `$BYAKUGAN_PYTHON`, `python3` or `python`). `make build` builds it into
  `go/bin/`. The image still runs the Python command.
- The STIX export and the Elastic loader no longer import the Python engine.
  They read the built tree and the published model through
  `SSOT/utils/tree.py`, and the export asks the engine's binary for what only
  the engine computes: `byakugan-parse derive --content` (the content
  entities), `analytics --catalogue` (the analytics) and `analytics --in`
  or `--car-dir` (the behaviour hits). The bundles are byte-identical.
  `scripts/e2e_elastic.py` builds its tree and its timelines with the engine
  too, and its workflow builds the engine first.
- **The model's source is a LinkML schema**, for the object layer:
  `SSOT/model/byakugan.yaml`, `car/header.yaml` and one module for each of
  the 13 objects hold the row header, every field and action, and where each
  field goes in Elasticsearch. `python -m SSOT.utils.generator.build` writes
  what is generated from it, and `--check` (in `make drift` and CI) fails on
  a hand edit to a generated file or an annotation outside the vocabulary.
  - The Go engine's model (`go/internal/carmodel/car_model.json`) is
    generated from the schema, and now carries the header. The header and
    the object list that were written in Go code are gone.
  - The loader's projection of each object is generated
    (`elastic/loader/car_projection.json`), and the Elastic templates are
    rendered from it. Their mappings are unchanged; their `_meta` names the
    schema as the source.
  - Deleted: the 13 generated object files (`SSOT/model/car/objects/*.yml`),
    the 13 hand-written projection files
    (`SSOT/model/projection/objects/*.yml`), and the LinkML trial folder.
  - `SSOT/fixtures/` holds rows the model must accept and rows it must
    reject, and every row the engine builds in the tests is held to the
    schema.
  - LinkML 1.12.2 is a development dependency. Nothing that runs in the
    image needs it.
- **The header's Elasticsearch homes are in the schema**, on the header's
  columns (`SSOT/model/car/header.yaml`): each column states its ECS field
  and its type, and the process object's two additions to them are in its own
  module. `link_confidence` is an enum, `LinkConfidence`, whose values carry
  the number each is stored as. The loader's header projection and the
  `logs-car@header` template are generated from it; the template's mappings
  are unchanged.
  - Deleted: the `common_header` block and the `event_categorisation` table
    of `SSOT/model/projection/conventions.yml`, and the header tables that
    were written out again in `render_elastic.py`.
- **The relationship, inferred-node and content-node rows are in the
  schema**: `SSOT/model/relationships/rows.yaml` holds the columns of each, in
  stored order, with where each goes in Elasticsearch, the data stream of each
  and how a document's id is made. A relationship's `class` and
  `inferred_end` are enums.
  - The Go engine's three column lists (`RelColumns`, `InferredColumns`,
    `ContentColumns`) are no longer written in Go: they come from the
    generated model, which gains `rows`.
  - The loader's projections of the three rows and the `logs-car@rel`,
    `logs-car@inferred` and `logs-car@content` templates are generated from
    the schema. The templates' mappings are unchanged.
  - The constants each stream is stamped with are written once, in
    `conventions.yml`. The three copies in the deleted files are gone.
  - Deleted: `SSOT/model/projection/relationships.yml`, `inferred.yml` and
    `content.yml`; the column lists written out again in
    `projection/validate.py`; `tests/test_projection_rel_drift.py`, which
    only compared the copies; and the generated snapshot
    `SSOT/model/superset/relationship-schema.yml`, which nothing read.
- **The Elasticsearch type of a field is on the field**, in the schema
  (`es_type`), where its home is not a keyword: 48 fields. It was a separate
  hand-written table by ECS path. The table the loader and the renderer look
  types up in is generated (`car_projection.json`, `ecs_types`), and the build
  holds one path to one type. The templates' mappings are unchanged.
  - Deleted: `SSOT/model/projection/ecs_types.yml`, and the validator's checks
    that existed only for it.
- **`SSOT/model/` holds only the model.** Its five scripts moved to
  `SSOT/utils/`:
  - `SSOT/model/projection/validate.py` is
    `python -m SSOT.utils.generator.validate_elastic`, and
    `SSOT/model/projection/render_elastic.py` is
    `python -m SSOT.utils.generator.render_elastic`.
  - `SSOT/model/generate.py` is `python -m SSOT.utils.generator.snapshots`.
    Its `--check` was accepted and ignored: the script rewrote its files and
    exited 0, so a hand edit to a snapshot passed `make drift`. It is a real
    check now.
  - `SSOT/model/ingest_wellknown_guids.py` and
    `ingest_forensicartifacts.py` are `SSOT/utils/import/wellknown_guids.py`
    and `forensicartifacts.py`.
- **The model is a Go module other repositories can import**:
  `github.com/Get-Sybers/Byakugan/go/carmodel` (`go/carmodel/`), with no
  dependency. It carries the same generated `car_model.json` the engine
  embeds, which now says which version of the schema it was generated from,
  and gives the header, the objects with their fields and actions, and the
  columns of the relationship, inferred-node and content-node rows. A
  program that writes or reads CAR rows imports it at a pinned version
  instead of keeping its own copy of the model.
- **The shape of a `car.db` is in the schema** (`SSOT/model/car/car_db.yaml`):
  the key and the 12 header columns each object's table starts with, what
  each may hold, and the `image_context` side table. The reader
  (`go/anamnesis`) takes its column list from the model the engine embeds,
  and the shared Go module gives it to the producer (`CarDBKey`,
  `CarDBHeader`, `CarDBTable`). What the reader gives is unchanged.
  - Deleted: the column list written out in the reader, the one written out in
    the interchange test, and `tests/fixtures/anamnesis_car_data_model.json`,
    a copy of the copy of the model Anamnesis used to embed, with the test
    that compared them. Anamnesis imports the model now.
- **`byakugan/` is deleted: the engine is Go.** The 16 Python engine
  modules, the package's own two files and its 20 links are gone. The
  command is the Go binary `go/bin/byakugan`; `python -m byakugan` and the
  `byakugan` console script no longer exist.
  - The Python tools are modules named by their paths, run with the
    repository's root on the Python path (the working directory,
    `PYTHONPATH`, or `pip install -e .`): `python -m elastic.loader.load`,
    `python -m SSOT.utils.stix_export.stix`,
    `python -m SSOT.utils.stix_export.exchange`,
    `python -m SSOT.utils.generator.<name>`,
    `python -m SSOT.utils.stix_validator.wirecheck`. Before, each was
    `byakugan.<name>` through a link.
  - Nothing the engine or a tool writes changed. The extension schema's
    published address is kept as published.
  - The node set of the well-known GUIDs moved to
    `SSOT/model/sources/wellknown_guid_nodes.json`.
  - The image (GoDFIR-toolz) has to change with this: its entry point and
    its import check named the Python engine.
- No test needs the Python engine. The 15 files that compared the two
  engines (`tests/test_go_*.py`) now hold the Go engine to two records: the
  vectors recorded from each Python stage, now frozen, and `tests/golden/`,
  what the engine writes for real sources (460 entries: an exit code and a
  summary as written, every file by its line count and digest). The record
  was made again by the Python engine, entry by entry, before this change:
  all 460 were the same. The 13 recorders (`tests/gen_go_*_vectors.py`) are
  deleted, with their lines in `make regen` and `make drift`. `make golden`
  records `tests/golden/` again after a change that is meant.
  `byakugan-parse build --parsed` prints the events a source parses to, so
  that the stages can be chained against the build without Python.
- The behaviour tests run against the Go engine. `tests/engine.py` gives
  the engine's stages the names the tests have always used, over its
  binary, so each test kept its expectations and changed its import (46
  test files). So that a test can ask one stage for what it makes, the
  stage binary prints it: `resolve`, `native-ids --values`,
  `relationships --print`, `derive --stage`, `analytics --filter`,
  `sigma --catalogue` and `--in`. A test of a Python private was carried
  over case for case as a Go test, or restated on what the engine writes.
- The generators no longer import the Python engine either. The stored
  header and the relationship columns come from the projection contract, the
  relationship rules from `SSOT/model/relationships/`, the routes from the
  IR. The generators' own support code moved under `SSOT/utils/generator/`:
  the id recipe (`ids.py`), the IR map reader (`mappings/`), the spindle
  registry and its snapshot (`spindle.py`), and the L1-physical DDL
  renderer, split out of `l1physical.py` as `l1physical_ddl.py`
  (`python -m byakugan.l1physical_ddl --check`). The STIX contract check
  reads the Go engine's sources. Generated files are unchanged but for the
  comments that name their sources.
- `python -m byakugan.elastic.entries` prints the timeline entries of the
  `logs-car.*` data streams, one JSON object a line. It is the timeline's
  Elasticsearch source, moved out of the engine to the loader, and what the
  Go `timeline --elastic` reads. `BYAKUGAN_ES_PAGE_SIZE` sets its page size.
- The Elastic loader takes its API key and password from
  `BYAKUGAN_LOAD_ES_API_KEY` and `BYAKUGAN_LOAD_ES_PASSWORD` when no flag
  gives them, so the command that starts it never puts a secret on a
  command line.
- The Go engine can flag behaviour: `byakugan-parse analytics` compiles the
  pinned MITRE CAR analytics as `python -m byakugan.analytics` does (the same
  43 of 102 run) and scores the same hits over a tree, and
  `byakugan-parse sigma` compiles and runs Sigma rules with the report of
  `python -m byakugan.sigma`. Sigma rules are YAML, which the engine does not
  read: `SSOT/utils/import/detections_sigma/rules.py` reads a rules directory
  into JSON lines for it. Not what runs yet.
- The Go engine can converge a case: `byakugan-parse crosssource` writes the
  `crosssource.jsonl` `python -m byakugan.crosssource` writes, byte for byte,
  with the same summary. A case's L1-physical registry is read through a new
  binary of the registry's own module, `byakugan-l1physical`
  (`make -C go/l1physical build`), found by `$BYAKUGAN_L1PHYSICAL_BIN`,
  beside `byakugan-parse` or on `PATH`. Not what runs yet.
- The Go engine can check and order a written tree: `byakugan-parse verify`
  is the run-through `python -m byakugan.verify` does, with the same report
  and exit code, and `byakugan-parse timeline` writes the `timeline.jsonl`
  `python -m byakugan.timeline` writes, byte for byte, with the same summary
  and filters. The Elasticsearch source of the timeline stays with the
  Python loader; `--entries` takes entries made elsewhere. Neither is what
  runs yet.
- The Go engine can build: `byakugan-parse build` takes the arguments
  `python -m byakugan` takes and runs every stage in one process, a source
  in and its tree out (`--in`/`--out`), or every source under a processed
  tree (`--batch`). It writes the tree the Python pipeline writes, file for
  file and byte for byte, with `sources.yaml` and the relationship files,
  prints the same summary and exits with the same code. The pipeline still
  builds in Python. For a memory image the build runs `byakugan-anamnesis`,
  found by `$BYAKUGAN_ANAMNESIS_BIN`, beside `byakugan-parse` or on `PATH`.
  It has no `--stix`: the STIX export is Python. The manifests it writes
  reach Go as `go/internal/pipeline/source_manifests.json`
  (`python -m byakugan.gen_sources --write-go`).
- `go/anamnesis`, a Go port of the Anamnesis `car.db` reader
  (`load_anamnesis_car`), with its own command, `byakugan-anamnesis`. It is a
  sibling Go module because it needs SQLite, like `go/l1physical`; the engine
  module still has no dependencies. It returns the same events as the Python
  reader, which the pipeline still uses. It refuses a BLOB column and a
  missing file, where the Python reader would pass bytes on or create the
  file.
- `authentication` rows for the Security events a credential check leaves on
  the machine that performed it: Kerberos 4768 (TGT request), 4769 (service
  ticket) and 4771 (pre-authentication failed), and NTLM 4776
  (`evtx_kerberos_ntlm`). Status 0 is a success, any other Status a failure
  with the code as `decision_reason`. 4776 is validated on real goevtx rows;
  no Kerberos event is in any evidence on hand, so those three are tested on
  synthetic rows built from the documented schema.
- `service/metadata` and `driver/metadata` rows from the SYSTEM hive's
  Services key on the Plaso lane (`plaso_services`, `plaso_service_drivers`).
  A dead disk used to yield no service or driver object. They are state rows
  with no timestamp; the key's last-write time is kept in `native`.
- `service/modify` from System 7040, and `user_session` lock and unlock from
  Security 4800 and 4801.
- Maps for four gowindowlicker sub-tools whose output was routed to nothing:
  `gorb` (Recycle Bin, `file/delete`), `goappcompat` and `goamcache`
  (`process/create`, marked as inferred execution) and `gole` (shortcuts,
  `file` create, modify and read). gomft, gosbe and gowxt stay unmapped.
- `file.uid` on 4907, and `email.return_address` and `email.server_relay`
  from Zeek smtp.
- The `hex_str` marker: one rendering for a hex-typed field (see Fixed).
- R4: a BITS stop event is paired with the start event of the same transfer.
- Host-identity reconciliation in `byakugan.crosssource`: host-scoped join
  keys are scoped by host id, taken from the stamp gowindowlicker puts on
  each record (`Host.MachineID`, now kept in `native` together with `Origin`)
  or from the case's L1-physical registry (`--registry`, default the one in
  the case directory). `l1physical.reconcile_hosts` had no caller before.
- `byakugan.timeline` reports the timeline's real extent (`first`, `last`,
  `out_of_range`) and takes `--in-range-only`.
- `THIRD_PARTY_NOTICES.md`, and `model/ingest_wellknown_guids.py`, which
  builds `byakugan/wellknown_guid_nodes.json`.
- A root `Makefile`, the one entry point for proving a checkout: `make check`
  (every drift gate, the Go gate in both modules and pytest), `make regen`
  (every generated layer in dependency order), `make lint`, `make docs-lint`
  and `make ci`, which covers what CI's `all_green` gates and can run on a
  workstation. `go/Makefile` and `go/l1physical/Makefile` gain `conform`,
  `fmt-check`, `tidy-check`, `cross`, `ir-check` and `vuln`.
- CI is a thin caller of [BalrogsGate](https://github.com/Get-Sybers/BalrogsGate)
  v0.1.0 (`.github/workflows/ci.yml`, replacing `lint.yml`): the lint tier
  (every hook in `.github/.pre-commit-config.yaml` over every file — YAML, the
  Ansible controller manifest, workflows, editorconfig, secrets — a gitleaks
  scan of history, a comment budget and the PR-title check), the docs tier
  (Markdown, offline links, spelling), BalrogsGate's native Go gate over `go/`
  and `go/l1physical/`, and this repository's Python harness gate, all behind
  one `all_green` check. All CI configuration lives in `.github/`: the
  handbook's mandatory files (`.pre-commit-config.yaml`, `.yamllint`,
  `.markdownlint-cli2.yaml`, `lychee.toml`, `.gitleaks.toml`, `pinact.yaml`,
  `zizmor.yml`), `.golangci.yml`, `.ansible-lint`, `_typos.toml`,
  `.editorconfig-checker.json`, `SECURITY.md` and the `get_sybers.ci_deployment`
  manifest in `.github/ci-deployment/`; only `.editorconfig`, `.gitattributes`
  and `.gitignore`, which git and editors read from the root, stay there. Run
  the hooks with `prek run --config .github/.pre-commit-config.yaml`.
  Dependabot now also updates `go/l1physical`.
- The repository-level pieces of the get-sybers standard (DX_DFIR
  `docs/reference/build-and-test.md`): golangci-lint v2 over the Go engine
  (`.golangci.yml`, `make -C go lint`) in the `lint-and-test` workflow, with
  `all_green` as the one required status check; Dependabot (actions, the Go
  module and the Python inventory, weekly, grouped); `CODEOWNERS`, a security
  policy, a pull-request template, `.editorconfig` and `.gitattributes`.

### Changed

- **The shared Go model is a package of the engine's module.** A program that
  imports `github.com/Get-Sybers/Byakugan/go/carmodel` keeps that line, and
  requires `github.com/Get-Sybers/Byakugan/go` in its `go.mod` instead of the
  module the package used to be. The engine's module has no dependencies, so
  nothing else comes with it. There is one `car_model.json` and one parser of it.
- `byakugan-anamnesis` prints the rows of a `car.db` as they are stored, and no
  longer depends on the engine's module, so it cannot fall behind it. The engine
  makes the events. A new stage, `byakugan-parse anamnesis --in car.db`, prints
  them, as the reader did before. What a build writes does not change.
- Every relationship the engine can write is on one page,
  `docs/datamodel/Relationships.md`: its two ends, its verb, whether ATT&CK has it,
  and the facts it carries. What CAR and ATT&CK have is on another,
  `docs/authoritative-sources/Superset.md`. `python -m
  SSOT.utils.generator.relationship_pages` writes both. The schema now says what is
  at the ends of the seven edges that have a name (`SpecialEdge` in
  `SSOT/model/relationships/rules.yaml`) and which of ATT&CK's data elements an
  object is (`attack_elements`); both were tables in Python. The STIX schemas allow
  what they allowed before. Removed: `SSOT/model/superset/`, `declared.yml` and
  `derived.yml` in `SSOT/model/relationships/`, and
  `SSOT/utils/generator/snapshots.py`. The L1-physical DDL is written by
  `python -m SSOT.utils.generator.l1physical_ddl`.
- Which fields identify a row without an id of its own is written in one file,
  `SSOT/model/spindle/spindle.yml`. Half of it was in Go and half in notes, with
  three generated copies. The schema says what an entry is made of
  (`SSOT/model/spindle/registry.yaml`), and the build holds the file to it, makes
  every guid in it again, and writes what the engine embeds
  (`go/internal/authoring/identity.json`). No guid changes. Removed:
  `SSOT/model/spindle/identity.yml`, `record.yml` and `golden.yml`,
  `SSOT/model/schema/identity-rules.schema.json`, and two conformance rules that the
  build covers. `python -m SSOT.utils.generator.spindle` only checks now, that the
  registry and the maps fit together, and takes no option.
- `byakugan load` checks every row against its class in the schema: each column, of
  its kind, and no other (`elastic/loader/car_rows.schema.json`, generated). The
  check knew the header and the actions before. As before, a row that does not
  conform is loaded and counted (`nonconforming`), so a tree that an older engine
  built, with a process id as text, now says so. The schema says which columns of
  a relationship or a node have to have a value (an edge's two ends and its class,
  a node's id), and that an edge is `definitive`, `heuristic` or `inferred`. Removed:
  `SSOT/model/schema/wire/row.schema.json`, and the variable `BYAKUGAN_SCHEMA_DIR`,
  which nothing set.
- A parser is one entry in `SSOT/model/schema/profiles.yml`: its home, developer and
  versions, the files it writes and which maps read each, and the fields of its
  record. The home was a table in Python, and the files were 400 lines of Go. The
  engine's routing table and every case's `sources.yaml` are made from the list. All
  twelve sub-tools of gowindowlicker are in it, as of v0.3.1, and a map that reads a
  field which one of our own parsers does not write is an error.
- `sources.yaml` says more, and corrects two things. `prefetch_dump` and
  `esedump_srum` are from `goprefetch` and `goese`, whose home is
  `Get-Sybers/gowindowlicker`, not GoDFIR-toolz. The event-log, registry and jump-list
  maps also name `goevtx`, `gore` and `gojle`, which write the same records. The
  sentence that named a deleted Python package is reworded. No row changes.
- What evidence is and what a parser writes are two lists now,
  `SSOT/model/schema/classes.yml` and `profiles.yml`, held to the schema
  (`layers.yaml` beside them). A map that no class has, an action an object does not
  have, or a ForensicArtifacts definition that does not exist is an error. With the
  maps they give three pages in `docs/ingest-sources/`: what each kind of evidence
  shows, what each parser writes, and what the maps make of it. The rules on how far
  evidence goes are in `evidence_rules.yml`. Removed: the 110 generated files in
  `SSOT/model/schema/{classes,profiles,mappings}/`, the five JSON Schemas and the
  vocabulary that described them, `constants.yaml`, `conformance.json`, and the Go
  package `go/internal/conform`, which nothing used.
- The names of the accounts every Windows has are written in one file,
  `SSOT/model/spindle/accounts.yml`. The engine had them in Go, and three of them
  again in the relationship rules. Nothing it writes changes. The shared Go module
  gives the service accounts (`carmodel.ServiceAccounts`).
- The namespaces that ids are made under are written in one file,
  `SSOT/model/spindle/namespaces.yml`, where they were written out in six places.
  Their values are the same.
- The schema says what a relationship rule is made of
  (`SSOT/model/relationships/rules.yaml`), and the build holds the two rule files
  to it. It also fails on a rule that names an object, an action or a field the
  model does not have, and on an action that has no verb. The verbs are a closed
  list (`RelationshipVerb`), each of them ATT&CK's, and a relationship row and
  the generated Go and Python types have that list. The same command writes the
  engine's copies of the rules. Removed: `enrichment-rule.schema.json` and
  `enrichment/rules.yaml` under `SSOT/model/schema/`, which listed the rules a
  second time, and their conformance rule.
- A row that is linked to its process also takes the process's `uid`, where its
  object has one and the source gave none. Anamnesis inherits by this list
  already, and the shared Go module gives it (`carmodel.InheritedFromOwner`).
- The Go enrichment renders a row's native record once for its three
  identifier lifts, and runs each pattern only on text that could match it.
  The results are the same; enrichment of a large source takes about half
  the time.
- Go 1.27.5 is now the minimum, up from 1.27.1, in all three Go modules. CI
  installs the version `go.mod` names, and 1.27.1 carries standard-library
  advisories, one of which (GO-2026-7038, in `encoding/json`) failed the
  vulnerability scan. An image build needs a `golang:1.27` base at 1.27.5 or
  later.
- The Elastic runtime (`byakugan.elastic`) moved to `elastic/loader/`, and the
  generators and checks (`schema_gen`, `conform`, `gen_sources`,
  `sources_model`, `build_data_model`, `schemadata`) moved to
  `SSOT/utils/generator/`. Import names and commands are unchanged:
  `byakugan/elastic` and `byakugan/<name>.py` are links to the moved files, as
  `byakugan/_schema` already is to the schema directory.
- `model/` moved to `SSOT/model/`. Its scripts are now run from there
  (`python SSOT/model/generate.py`, `python SSOT/model/projection/validate.py`,
  `python SSOT/model/projection/render_elastic.py`); `make regen`,
  `make drift` and `make check` are unchanged. The submodules are at
  `SSOT/model/sources/car` and `SSOT/model/sources/forensicartifacts`. The
  published schema addresses (each schema's `$id` and the STIX extension's
  schema and documentation URLs) still name `main/model/` and are unchanged.
- The STIX checks moved to `SSOT/utils/stix_validator/`. The contract drift
  check is now run as `python SSOT/utils/stix_validator/validate.py`
  (`make drift` is unchanged). `byakugan/wirecheck.py` is a link to its new
  home, so `python -m byakugan.wirecheck` and the import are unchanged.
- The STIX export left `byakugan/`: `stix.py` and the `exchange/` package are
  in `SSOT/utils/stix_export/`. It stays Python and is not part of the Go
  port. `byakugan/stix.py` and `byakugan/exchange` are links to the new
  files, so the import names, the sub-tools and the built package are
  unchanged. The published address of the `dxdfir` extension schema still
  names `main/byakugan/exchange/extension/` and is unchanged.
- The hand-written rule files left `byakugan/` for the model tree:
  `relationships.yml` and `cascade_relationships.yml` are in
  `SSOT/model/relationships/`, `spindle.yml` in `SSOT/model/spindle/` and
  `car_source_schema.yaml` in `SSOT/model/sources/`. The OpenCTI import
  (`indicators.py`, `opencti.py`, `pattern-mapping.yml`,
  `cti.index-template.json`) is in `SSOT/utils/import/cti_stix/`. Each old
  path is a link to the new file, so the engine, the commands and the built
  package are unchanged.
- **A column of a stored row holds one kind of value, whatever the source
  wrote.** 40 fields were a number or a truth value from some sources and text
  from others: a Sysmon process id was `"100"`, and is now `100` like every other.
  An address is always text, a truth value from a memory image is `true` and not
  `1`, and the recipients of an email are always a list. The schema says which
  (a field's `range`), and the engine converts where it makes a row. A value that
  is not of its column's kind, `"N/A"` for a process id, leaves the column empty
  and is kept in `native.unconverted`. No `guid` changes, and neither does what
  Elasticsearch indexes: the loader converted these already.
- The schema's classes are generated as types: Go structs and constants in the
  shared module (`go/carmodel/types.go`), and Pydantic models
  (`elastic/loader/car_models.py`). Each takes every valid fixture and gives it
  back the same.
- `byakugan-parse gen-ir` refuses a map that names an object, an action or a
  field the schema does not have, and says which map. A test compared the maps
  with MITRE's pinned files before; the generators read the schema's model now.
- Everything Elasticsearch gets is generated from the schema by one command,
  `python -m SSOT.utils.generator.build`: the loader's projection, the 34
  templates and the Kibana space. The row of the relationship lookup index is a
  class of the schema (`SSOT/model/relationships/lookup.yaml`), and the recipe
  of a document's id is on the header's class. What is not about a column or a
  field is in one small hand-written file,
  `SSOT/model/projection/elasticsearch.yml`. The loader reads only the generated
  `car_projection.json` at run time. The templates' mappings, the documents and
  their ids are unchanged; a template's `_meta` now names the schema's version.
  Removed: `SSOT/model/projection/conventions.yml` and `rel_lookup.yml`, and the
  modules `SSOT.utils.generator.validate_elastic` and `render_elastic`, whose
  checks are rules of the build.
- The live Elasticsearch gate also loads the model's fixtures, and compares each
  stream's mapping on the cluster with the schema.
- `elastic/` has a folder for each Elastic product: `elastic/templates/` is
  `elastic/elasticsearch/templates/` and `elastic/dashboards/` is
  `elastic/kibana/dashboards/`. The files are unchanged. A `load --setup` that
  finds no template or no Kibana space in the tree now reports it as an error
  in place of a setup that applied nothing.
- CI also runs for pull requests into `SSOT` and pushes to it, the integration
  branch of the repository restructure.
- The workflows run with a read-only token that is never persisted in the
  checkout, and superseded runs of the same ref are cancelled.

### Fixed

- The addresses in a STIX bundle work again, and keep working. Both extension
  definitions named their schema and their documentation on the branch `main`,
  where three of the four files have since moved, so those addresses gave a 404.
  They name a release now (`v0.3.0`), whose files never move (contract v8,
  `SSOT/model/stix/changelog/v8.md`). No id changes; both definitions have a newer
  `modified`, so importing a case again updates them. A test holds every address to
  its file. A bundle written before keeps the addresses it has: export the case
  again.
- macOS logins that Plaso reads from `utmpx` are written as `l2t_utmpx`, not as the
  `l2t_utmp` of Linux. Their guids do not change. A file goes to a map by a name that
  is in its own, and the shorter of two such names had come first: the longest decides
  now.
- The least-privilege account `byakugan_loader` can load a new case. Its role
  needs `auto_configure`, because the first document of a case sets the constants
  of its stream. The stack creates the role, so DX_DFIR's deploy has the same
  change. The live gate starts a case as this account, and checks that it still
  cannot change or delete what is in it.
- `byakugan load` fails on a stream that was made without this contract's
  templates, stops writing to it, and says what to do. Elasticsearch had guessed
  the types of its fields, and such a load could end as `ok`.
- The edge from a logon to its session is written once when the session it opened
  is the one it was asked from, as when a service of the system starts another. It
  was written twice, the same both times.
- **Elasticsearch takes the rows it refused**: every Windows logon (4624 and
  4625), Zeek DNS queries, the processes of a memory image that have a SID, and
  its UDP sockets. It refuses a document that writes to a field alias, and the
  loader wrote to one for a field that shares its home with another, and for a
  value that its home cannot hold. The first is a field under its own name now;
  the second is kept at `car.unconverted.<field>`. The contract's version is 4.
  A case that is loaded already has to be loaded again: `elastic/README.md` says
  how.
- The loader counts a refused document once, and no longer reports `partial`
  because two rows of a tree are the same document.
- The Go regex adapter reads two more Python forms: `\uXXXX` and the repeat
  `{,n}`.
- The Go engine reads a number as Python's `int()` does in two more cases:
  a decimal digit of any script counts as the digit it is, and a base-10
  number of more than 4,300 digits is refused.
- The Go row reader takes a directory named like a tree file for a missing
  file, as the Python reader does, where it failed.
- `byakugan-parse` no longer dies on JSON nested millions of levels deep.
  The Go decoder had no limit on nesting, so a line of a few million opening
  brackets overflowed the stack and took the process down. It now refuses a
  document nested deeper than 9,998 levels, as CPython 3.13 does, with an
  error: a reader skips such a line as it skips any line it cannot decode.
- The Go JSON decoder reads a number too large for a float as infinity and one
  too small as `0.0`, as Python's `json.loads` does. It used to reject the
  line.
- `make -C go gen-ir` left the built engine embedding the old `ir.json`, so
  the next `ir-check` failed until a second build. It now rebuilds after
  writing the file.
- **A fake MAC mined out of a well-known GUID joined unrelated hosts.** A
  version-1-shaped GUID is usually a published constant (a COM CLSID, a GPO,
  the CatRoot subsystem GUID) whose node is the NIC of the vendor machine
  that minted it. `native_ids` returned that as a hardware MAC, `enrich`
  lifted it into `mac_address`, and `crosssource` joined every host that
  mentioned the GUID at the `definitive_native_id` tier. A node now counts
  only when the GUID is RFC-variant, its embedded time is one a host-minted
  id can carry, and the node is not one a well-known GUID bears. Literal MACs
  and a stored `mac_address` column are held to the same gate. Rebuild the
  stores to drop a bogus `mac_address` already written.
- **Sources with no host fused into one phantom host.** Two sources whose
  rows carry an empty `source_host` joined on the `heuristic_image` tier by
  binary name and on the `definitive_record` tier by any identity every
  install shares. The host-scoped tiers now need a host that names a machine.
- **A logon id or status code read differently on every lane.** EvtxECmd
  writes `0x3E7`, Plaso `0x00000000000003e7` and goevtx the decimal `999`.
  The rule that marks SYSTEM's per-boot session as a heuristic join, and the
  null-session rule, compare against `0x3e7` and `0x0`, so on the goevtx and
  Plaso lanes those joins were marked definitive. Logon ids, the Sysmon
  LogonId and the 4625 status codes are now folded to the shortest lower-case
  `0x` form. EvtxECmd rows change case only.
- The `model/sources/car` submodule points at upstream
  `https://github.com/mitre-attack/car` (the same pinned commit):
  `Get-Sybers/car` no longer exists, so every checkout with submodules, and
  with it CI, failed.
- Markdown across `docs/`, `go/`, `model/` and `rules/` passes markdownlint:
  table rows whose unescaped `|` dropped cells now escape it, wrapped lines
  that began with `+` no longer render as stray bullets, and code fences
  declare a language.
- The CAR build now reads the **flat lane layout** DX_DFIR's output flatten
  produces: `<lane>/<subtool>/<asset-id>.jsonl` — one file per (parser, evidence
  asset), named for the asset. Previously both source discovery
  (`_framework_sources`, `_evtx_sources`) and `route()` keyed on the old
  `<subtool>.jsonl` filename, so a file named for the asset matched nothing and
  no `car_*.jsonl` was written. `route()` now falls back to the `<subtool>/`
  parent directory, and `_framework_sources` yields one source per flat
  `<subtool>/<asset-id>.jsonl` file (the sub-tool set `_SUBTOOL_DIRS` derived
  from the `<tool>.jsonl` routes). The older nested
  `<subtool>/<item>/<subtool>.jsonl` tree still discovers unchanged.
- `tests/test_schema_wire.py` imported `from tests.test_stix import …`, but the
  suite runs with `pythonpath = ["tests"]` (every other helper import is
  top-level), so `tests` is not an importable package and collection of the
  WHOLE suite aborted with `ModuleNotFoundError` (pre-existing since #133).
  Switched to the top-level `from test_stix import …`; all 564 tests collect.
- The findings the new Go lint surfaced, none of which changes behaviour:
  `errors.As` for the `*strconv.NumError` check; the two `ir.json` writer
  calls explicitly discarded; a test local that shadowed the `max` builtin
  renamed; `d.i++`; a redundant nil check; comment spellings.

## [0.2.1] - 2026-10-03

The last release before this changelog was started; see the git history for
this and the earlier tags.

## [0.2.0] - 2026-10-03

## [0.1.0] - 2026-08-30

[Unreleased]: https://github.com/Get-Sybers/Byakugan/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Get-Sybers/Byakugan/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Get-Sybers/Byakugan/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Get-Sybers/Byakugan/releases/tag/v0.1.0
