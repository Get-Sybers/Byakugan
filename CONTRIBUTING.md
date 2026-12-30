# Contributing

## Setup

The object model is reconstructed live from the pinned **CAR submodule** (the
ATT&CK data-sources model is a vendored, frozen file — upstream is archived), so
initialise that submodule, then install and build:

```sh
git clone https://github.com/Get-Sybers/Byakugan
cd Byakugan
make setup          # the three steps below, in order
```

`make setup` runs:

```sh
git submodule update --init SSOT/model/sources/car    # the CAR model — the one submodule the engine reads
pip install -e '.[dev]'                        # loose install, from pyproject's extras
make -C go build                               # the Go parse engine — REQUIRED to run the pipeline
```

For the EXACT versions this repo is proven against (what CI ran on), install the
pinned inventory instead:

```sh
pip install -r requirements-dev.txt    # pulls in requirements.txt too
pip install -e .                       # the package itself, no extras
```

The model sources, and when each is read:

- `SSOT/model/sources/car` (submodule) — the MITRE CAR data model (the 13 CAR objects)
  and the CAR analytics. **Read at run time.**
- `SSOT/model/sources/attack-datasources/attack_data_sources_objects.yaml` (vendored,
  frozen; its pin rides in the file's own header) — the ATT&CK data-sources model
  (the superset objects + the relationship catalogue). **Read at run time.**
- `SSOT/model/sources/forensicartifacts` (submodule) — the ForensicArtifacts catalogue
  that seeds the Artefact Class layer. **Refresh-time only:** nothing reads it at
  run time, CI does not need it, and only
  `SSOT/utils/import/forensicartifacts.py` wants it checked out.

**Go >= 1.27.5 is a prerequisite.** The engine is Go (`go/`): `make build`
puts the `byakugan` command, the stage binary `byakugan-parse` and the two
SQLite readers in `go/bin/`. The tests run against those binaries, and build
them if Go is installed. Point `$BYAKUGAN_PARSE_BIN` at a stage binary to use
one from elsewhere. See [go/README.md](go/README.md).

**The Python that is left is tools**: the Elastic loader, the STIX export and
the generators. Each is a module named by its path
(`python -m SSOT.utils.generator.spindle`), and needs the repository's root
on the Python path: run it from the checkout, or after `pip install -e .`.
See [SSOT/utils/README.md](SSOT/utils/README.md).

A refresh of MITRE's files is a **submodule-pin bump** (or, for the vendored ATT&CK
file, a refresh with its header pin) followed by `make regen`. Nothing under
`SSOT/model/sources/` is edited by hand (see [docs/DataModel.md](docs/DataModel.md)).

## The Makefile

The root `Makefile` is the one entry point for building, regenerating and
proving the repository; `make` on its own lists the targets. The Go targets
live in `go/Makefile`, `go/l1physical/Makefile` and `go/anamnesis/Makefile`,
which the root calls.

| target | what it does | needs |
| --- | --- | --- |
| `make check` | `drift`, `conform` and the pytest suite — run it before every push | Python, Go |
| `make drift` | every drift gate and validator: `ir.json`, the IR's predicates, the spindle snapshot, `SSOT/model/`, `SSOT/model/schema/`, `elastic/` and `stix/`, the rules | Python, Go |
| `make conform` | the Go gate in both modules: gofmt, `go vet`, `go mod tidy -diff`, build, test, the arm64 build, and the engine's own drift check (`ir.json`) | Go |
| `make regen` | regenerate every generated layer in dependency order, then `drift` | Python, Go |
| `make test` | pytest, and `go vet` + `go test` in both modules | Python, Go |
| `make lint` | golangci-lint in both modules, then every prek hook (Markdown included) | golangci-lint, prek |
| `make docs-lint` | offline links and anchors, and Markdown spelling | lychee, typos |
| `make ci` | `check`, `lint` and `docs-lint` | all of the above |

`make ci` covers what CI's `all_green` gates and can run on a workstation.
Three CI checks have no target: the gitleaks scan of the whole history, the
comment budget and the PR-title check. `make -C go vuln` (and the same in
`go/l1physical` and `go/anamnesis`) runs govulncheck.

## Where things are authored

Every static declaration has ONE authoring home; everything else is generated
from it and drift-gated in CI (the README's "Repository layout" table says what
each directory is):

| you want to change | edit | then regenerate |
| --- | --- | --- |
| an object's field or action, a header column, a column of a relationship, an inferred node or a content node, or where any of them goes in Elasticsearch | the schema: `SSOT/model/car/objects/<object>.yaml`, `SSOT/model/car/header.yaml`, `SSOT/model/relationships/rows.yaml` ([how it is written](SSOT/model/README.md#the-schema)) | `python -m SSOT.utils.generator.build`, then `make regen` (→ the engine's model, the loader's projection, the `elastic/` templates) |
| what a layer of the model is for, or what it may refer to | `SSOT/model/layers.yaml`. A module names its layer (`in_subset`) | `make regen` (→ `docs/datamodel/Layers.md`) |
| how a value is written, whatever the source: a hash, an address, a registry key, the words of a closed set and what other tools call them | `SSOT/model/car/types.yaml`; the field names the type as its `range`. Add what sources write to `SSOT/fixtures/forms.yaml` | `make regen` (→ the engine, the loader, the STIX export and the bundles' schemas) |
| what the engine adds to a row's `native`: a note of a link it made, of what it folded, of what a guid was made from | `SSOT/model/car/native.yaml`. The engine has the name from what is generated, so a note is written there before the engine can write it | `make regen` (→ `go/internal/notes/`, the loader's check of a row, `docs/datamodel/Objects.md`) |
| a map (the object / action / props / guid of an artefact family), or one of its predicates. Its object, actions and props are the schema's: `gen-ir` refuses any other name, so a new field goes into `SSOT/model/car/objects/` first | `go/internal/authoring/maps_<family>.go`, `go/internal/predicates/predicates_<family>.go` | `make regen` |
| a row identity (the fields a disk-image row's guid is minted from) | `SSOT/model/spindle/spindle.yml` | as above (the build says what is wrong with an entry, and which guid its sample gets) |
| a relationship rule: what folds, what a row inherits, which rows are linked, an edge's verb | `SSOT/model/relationships/relationships.yml`, `cascade_relationships.yml` beside it | `python -m SSOT.utils.generator.build`, which says what is wrong with a rule, then `make regen` (→ `go/internal/rules/`, `docs/datamodel/`) |
| the name a row has for a well-known Windows account, or a way a source writes it | `SSOT/model/spindle/accounts.yml` | as above |
| the registry of a case's evidence (`L1-physical.db`): a column, the key, or what a record is stamped with | `SSOT/model/spindle/l1_physical.yaml`. The table of a case's file stays as it was made, so another table has the next `sqlite_version`, and breaks | `make regen` (→ `go/l1physical/`, `go/internal/registry/`, `docs/datamodel/`) |
| what a rule may say, the list of verbs, or what is at the ends of an edge that has a name | `SSOT/model/relationships/rules.yaml`, `vocabulary.yaml` beside it | `make regen` |
| what a kind of evidence is, what it shows and how surely, or how far that goes | `SSOT/model/schema/classes.yml`, `evidence_rules.yml` beside it | `python -m SSOT.utils.generator.build --check`, which says what is wrong with an entry, then `python -m SSOT.utils.generator.evidence_pages` (→ `docs/ingest-sources/`) |
| a parser: its home and versions, the files it writes and which maps read each, the fields of its record | `SSOT/model/schema/profiles.yml` | `make regen` (→ the engine's routing table, every case's `sources.yaml`, `docs/ingest-sources/`) |
| what Elasticsearch needs that is not about a column or a field: the constants on every document, the templates' settings | `SSOT/model/projection/elasticsearch.yml` (hand-written) | `python -m SSOT.utils.generator.build` (→ the loader's projection, `elastic/elasticsearch/`, `elastic/kibana/`) |
| where a field or a column goes in STIX, or what the rows of an object become there | the same schema files: `stix_path`, `stix_type` and the other `stix_` annotations. What a reference leads to, and the version of the contract, are in `SSOT/model/stix/conventions.yml` ([when to raise it](SSOT/model/stix/README.md#changing-it)) | `python -m SSOT.utils.generator.build` (→ `stix/`) |
| a detection rule | `rules/<id>.yml` (+ `PINNED_IDS` in `rules/validate.py`) | `python rules/validate.py` |

The generated files are committed and never edited by hand.
[`.gitattributes`](.gitattributes) lists them (`linguist-generated`). CI's job
**Generated files match the SSOT** makes every one of them again (`make drift`) for
each pull request, to documentation too, and fails if one is not the same. A new
generator goes into `make regen` and `make drift`, and what it writes onto that
list: `tests/test_generated_files.py` fails until it is there, and until a change
by hand to it is found.

## Dependencies

Every module Byakugan depends on is declared in one of five traced files, so an
upgrade is a diff in a known place rather than an archaeology exercise:

| file | what | upgrade |
| --- | --- | --- |
| [`requirements.txt`](requirements.txt) | runtime (`pyyaml` + `jsonschema` — everything else is the stdlib) | edit the range here **and** in `pyproject.toml` `[project] dependencies`, then `pip install -r requirements.txt` |
| [`requirements-dev.txt`](requirements-dev.txt) | the exact `pytest` / `yamale` / `yamllint` versions this repo is proven against (`pyproject`'s `dev` extra keeps the loose floors) | bump the pin, then `pip install -r requirements-dev.txt` |
| [`requirements-lock.txt`](requirements-lock.txt) | what CI and `make deps` install: both lists above and every package that comes along, each with its checksums | run the command at its top after a change to one of them |
| [`requirements-build.txt`](requirements-build.txt) | the setuptools that builds what has no wheel, so that pip fetches nothing for a build | run the command at its top |
| [`go/go.mod`](go/go.mod) | the parse engine — **stdlib-only**, no `require` block and no `go.sum` | bump the `go` directive (CI reads it), then `make -C go build test` |

After ANY dependency change, re-prove the repo:

```sh
make check
```

`tests/test_requirements_sync.py` keeps the files honest: it fails if
`requirements.txt` and `pyproject.toml` disagree on a package or a range, if the
dev pins drift from the `dev` extra or fall below its floors, if
`requirements-lock.txt` is behind one of them, or if the Go module
ever gains a third-party dependency.

## Everyday commands

```sh
go/bin/byakugan build --in <file-or-dir> --out <dir>   # run one source
go/bin/byakugan build --batch <processed_dir>          # every source
go/bin/byakugan timeline <car-dir>                     # the unified CAR timeline over a materialised tree
go/bin/byakugan verify <car-dir>                       # the CAR run-through over a materialised tree
go/bin/byakugan build|timeline|verify|car-vocab|load   # the env-driven sub-tools (BYAKUGAN_<SUBTOOL>_*)
go/bin/byakugan-parse                                  # the stages one at a time: its usage lists them
python -m SSOT.utils.generator.build_data_model --write out/    # export the models for inspection
make check                                          # every drift gate, the Go gate and pytest
make regen                                          # regenerate every generated layer, in order, then check for drift
make -C go build test                               # build the parse engine + go vet/test
go -C go test -run '^$' -fuzz '^FuzzOddValue$' -fuzztime 2m ./internal/pipeline   # look for evidence that breaks a build (go/README.md, Fuzz tests)
make -C go gen-ir                                   # re-serialise ir.json after a map / route / identity change, and rebuild
python -m SSOT.utils.generator.gen_sources --out DIR            # export the source manifests the maps imply (a reading copy; nothing is committed)
python -m SSOT.utils.generator.evidence_pages                   # regenerate docs/ingest-sources/
python -m SSOT.utils.generator.model_pages                      # regenerate docs/datamodel/: the layers, the rows, the annotations
python -m SSOT.utils.generator.relationship_pages               # regenerate the page of the relationships and docs/authoritative-sources/
pytest -q                                           # the suite (the CAR map tests drive the Go engine)
```

CI (`.github/workflows/ci.yml`) is a thin caller of
[BalrogsGate](https://github.com/Get-Sybers/BalrogsGate), pinned to an exact
release, and all CI configuration lives in `.github/`. On every event its lint
tier runs every hook in `.github/.pre-commit-config.yaml` (YAML, Ansible,
workflows, secrets, editorconfig),
scans every commit with gitleaks, holds each file and the repository to a
comment budget, and checks the PR title is a Conventional Commit; its docs tier
lints Markdown, offline links and spelling (`.github/_typos.toml`). The `generated`
job runs `make drift`: it makes every generated file again and compares, and holds
the hand-written lists to the maps. Then, unless only
documentation changed, its Go gate runs gofmt, `go vet`, `go mod tidy -diff`,
golangci-lint, build and test (on amd64 and arm64) and govulncheck for each of
`go/`, `go/l1physical/` and `go/anamnesis/`, and the `python` job runs `pytest`, with
the submodules checked
out. At the same time the `elastic` job starts a throwaway Elasticsearch + Kibana
with plain `docker run` and runs `scripts/e2e_elastic.py` against it. This repo ships
no stack or Dockerfile of its own; the container is GoDFIR-toolz's
`get-sybers/byakugan`.

**Nothing goes into `main` that CI has not passed.** `all_green` waits for every one
of these jobs, and GitHub refuses a merge until it has passed on a branch that is up
to date with `main`, whoever merges. That is the ruleset `protect main`, which exempts
nobody, and its file is `.github/rulesets/main.json`. The `rules` job fails when GitHub
does not hold to the file, so a change to it is applied on GitHub first and merged
second. GitHub does not show a workflow who is exempt from a ruleset, so that one line
is looked at by hand when the ruleset changes. `tests/test_ci_gate.py` holds `all_green`
to every job there is.

`make ci` runs the same checks locally, except for `rules` and `elastic` (see
**The Makefile**). Run the hooks alone with
`prek run --config .github/.pre-commit-config.yaml --all-files`, and install
them with `prek install --config .github/.pre-commit-config.yaml`.

## Code style — [module-best-practices](https://github.com/mattdesl/module-best-practices)

- **Small, focused, separate files** — one artefact family per file in
  `go/internal/authoring/` and `go/internal/predicates/`. Prefer another small
  file over a big one; the layout stays flat.
- **Don't duplicate** — the marker builders (`Const`, `First`, `EpochTS`,
  `Regex1`, `MapValue`, …) and the guid forms (`GuidFields`, `GuidSpindle`, …)
  live in `go/internal/authoring/authoring.go`; the one id recipe (namespaces +
  canonical JSON, shared by the STIX projection and the spindle row guid) in
  `SSOT/utils/generator/ids.py` and `go/internal/ids`. Import them rather than re-defining.
- **Data, not code** — the cascade rules (`relationships.yml`), the
  relationship-verb bridge (`cascade_relationships.yml`), both of the shape
  the schema gives them (`rules.yaml`), the row-identity registry
  (`spindle.yml`, of the shape in `registry.yaml`), the source
  manifests (`SSOT.utils.generator.sources_model`, built from the IR), and the evidence and
  the parsers (`SSOT/model/schema/`, of the shape in `evidence.yaml`) are
  data; the engine implements mechanics.
- **Honest mapping** — map a record only when it fits a canonical CAR
  object + action; nulls/duplicates are fine, near-misses are not (see
  [docs/CAR-Relations.md](docs/CAR-Relations.md)). Unvalidated inferences go in
  `docs/to-be-validated/`.
- Naming: `readers.py` = the memory-passthrough reader (the mapped-artefact
  readers are the Go engine); `sources_model.py` = the source-manifest
  builder (`gen_sources.py` only exports what it builds). Keep those distinct.

## Adding a map

1. Author the family in `go/internal/authoring/maps_<family>.go`
   (`register("<key>", Entry{...})` over the marker builders) and its gate
   functions in `go/internal/predicates/predicates_<family>.go`
   (`Register(name, fn)`), with replay vectors under
   `go/internal/predicates/testdata/predicate_vectors/<family>.json` (and
   `go/internal/markers/testdata/marker_vectors/<family>.json` when the family
   needs marker coverage `core.json` does not already give).
2. Say which files it reads: add it to the parser that writes them, in
   `SSOT/model/schema/profiles.yml`, with what is in the name of a file, the part of
   the tool that writes it, and the evidence that was read from. A map for event logs
   goes to `EvtxECmd`: those see every record, and take the ones of their channel and
   event id. A new parser is a new entry. The engine's routing table and every case's
   `sources.yaml` are made from this.
3. A disk-image (l2t/Plaso) map names its row identity: add the entry to
   `SSOT/model/spindle/spindle.yml` — `object`, `kind` (`record` | `entity`),
   `version: 1`, the ordered `identity` fields, `validated_against: [plaso]`,
   `stable_across`, and a `golden` sample with its guid (`python -m
   SSOT.utils.generator.build` refuses a wrong one and prints the right one) —
   and reference it from the map with `Guid: GuidSpindle("<entry>")`. Any other
   map's raw guid form must be one of the registry's `external` forms. **The P7
   rule:** a leaf that emits no timestamp (`Ts: nil` — a PE's compile stamp, an
   amcache Link Time) MUST name a time-free `kind: entity` entry; `python -m
   SSOT.utils.generator.spindle` refuses a Plaso leaf without an entry and a timed
   identity on an untimed leaf.
4. Name the map in the artefact class it reads, in `SSOT/model/schema/classes.yml`: a
   new kind of evidence is a new class there. `python -m SSOT.utils.generator.evidence_pages`
   refuses a map that no class or no parser has, and one that reads a field which one
   of our own parsers does not write.
5. Regenerate and commit the outputs: `make regen`. It runs the schema's build,
   `make -C go gen-ir` and what reads the maps, in that order, and then every
   drift gate.
6. Add a test under `tests/` (the map tests drive the engine through
   `tests/go_engine.py`); run `make check`.

## Changing a row identity (the change protocol)

An entry's identity fields, names, rendering or golden sample change **only
with a `version` bump** — the version is hashed into every guid as `_v`:

1. edit the entry in `SSOT/model/spindle/spindle.yml` and raise its `version`;
2. write the new guid beside its sample (`python -m SSOT.utils.generator.build`
   prints the one the recipe now yields, and refuses a guid that moved without
   its version);
3. `make regen`, and commit what it changes;
4. rebuild the stores (`--batch --force`) — every guid of that entry re-mints
   (a remint / audit tool is a follow-up). The id recipe itself (namespaces,
   canonical JSON) never changes under a version bump: that would move every
   guid at once and is a new spindle.

## Branch / release flow

- Work on a **feature branch**; open a **pull request to `main`**; CI must be
  green. Maintainers merge — open the PR and leave it.
- Follow **SemVer** for `version` in `pyproject.toml`, which is what
  `byakugan --version` prints. For the data model the check does the counting:
  `python -m SSOT.utils.generator.compat` lists what changed since the last release, and
  `make drift` fails when the version is too low for it. A pull request that breaks
  something raises the version itself ([the rules](SSOT/model/README.md#versions)).

A release, step by step:

1. In a pull request: raise `version` if that is not done yet, give the `[Unreleased]`
   section of `CHANGELOG.md` its number and date, and run `make regen` (the Elasticsearch
   templates name the release, and so do the schemas a STIX bundle is held to, the model in
   the Go module and each case's `sources.yaml`). If the schema of a STIX extension changed,
   its address, which is its `$id`, names this release too:
   `tests/test_published_addresses.py` compares it with the release it names, in a
   checkout that has the tags.
2. A maintainer merges it. Once CI has passed on `main`, it makes the tag `vX.Y.Z`
   and the GitHub release, with that section as its notes. The same commit gets
   `go/vX.Y.Z`, by which a Go program requires the engine's module for the package
   `go/carmodel`.
3. [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz/tree/main/byakugan)
   builds the image from the release (`BYAKUGAN_REF`), and Anamnesis raises its
   requirement.
4. When the section says that something breaks, a case that is loaded already is loaded
   again ([how](elastic/README.md#how-it-is-deployed), "After an upgrade").

### Upgrading LinkML

LinkML writes the Go and Python types and the row schema, and another version of it may
write them in another way. So it is pinned, and upgraded alone:

1. Raise `linkml` in `requirements-dev.txt` and in the `dev` extra of `pyproject.toml`,
   and install it (`pip install -r requirements-dev.txt`).
2. Run `make regen`. A generator that no longer writes what `row_types.py` relies on says so.
3. Read the diff of what is generated: `go/carmodel/types.go`,
   `elastic/loader/car_models.py` and `elastic/loader/car_rows.schema.json`. In a pull request
   that changes nothing else, all of it is LinkML's doing. A type that a program uses in
   another way is a breaking change, although the schema is the same: raise the version.
4. Run `make check`. The fixtures go through every type that is generated.
