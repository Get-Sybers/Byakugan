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

A model refresh is a **submodule-pin bump** (or, for the vendored ATT&CK file, a
refresh with its header pin) followed by `python -m SSOT.utils.generator.snapshots` — never a
hand edit of anything under `SSOT/model/` (see [docs/DataModel.md](docs/DataModel.md)).

## The Makefile

The root `Makefile` is the one entry point for building, regenerating and
proving the repository; `make` on its own lists the targets. The Go targets
live in `go/Makefile`, `go/l1physical/Makefile`, `go/anamnesis/Makefile` and
`go/carmodel/Makefile`, which the root calls.

| target | what it does | needs |
| --- | --- | --- |
| `make check` | `drift`, `conform` and the pytest suite — run it before every push | Python, Go |
| `make drift` | every drift gate and validator: `ir.json`, the IR's predicates, the L1 DDL, the spindle snapshot, `SSOT/model/`, `SSOT/model/schema/`, the projection and `elastic/`, the STIX contract, the rules | Python, Go |
| `make conform` | the Go gate in both modules: gofmt, `go vet`, `go mod tidy -diff`, build, test, the arm64 build, and each module's own drift check (`ir.json`; the L1 DDL) | Go, Python |
| `make regen` | regenerate every generated layer in dependency order, then `drift` | Python, Go |
| `make test` | pytest, and `go vet` + `go test` in both modules | Python, Go |
| `make lint` | golangci-lint in both modules, then every prek hook (Markdown included) | golangci-lint, prek |
| `make docs-lint` | offline links and anchors, and Markdown spelling | lychee, typos |
| `make ci` | `check`, `lint` and `docs-lint` | all of the above |

`make ci` covers what CI's `all_green` gates and can run on a workstation.
Three CI checks have no target: the gitleaks scan of the whole history, the
comment budget and the PR-title check. `make -C go vuln` (and the same in
`go/l1physical`, `go/anamnesis` and `go/carmodel`) runs govulncheck.

## Where things are authored

Every static declaration has ONE authoring home; everything else is generated
from it and drift-gated in CI (the README's "Repository layout" table says what
each directory is):

| you want to change | edit | then regenerate |
| --- | --- | --- |
| an object's field or action, a header column, a column of a relationship, an inferred node or a content node, or where any of them goes in Elasticsearch | the schema: `SSOT/model/car/objects/<object>.yaml`, `SSOT/model/car/header.yaml`, `SSOT/model/relationships/rows.yaml` ([how it is written](SSOT/model/README.md#the-schema)) | `python -m SSOT.utils.generator.build`, then `make regen` (→ the engine's model, the loader's projection, the `elastic/` templates) |
| a map (the object / action / props / guid of an artefact family), or one of its predicates. Its object, actions and props are the schema's: `gen-ir` refuses any other name, so a new field goes into `SSOT/model/car/objects/` first | `go/internal/authoring/maps_<family>.go`, `go/internal/predicates/predicates_<family>.go` | `make -C go gen-ir` → `python -m SSOT.utils.generator.schema_gen` |
| which file names route to which maps | `irRoutes` / `irEvtxMaps` in `go/internal/authoring/ir_sections.go` (the pipeline reads them back from the IR) | as above |
| a row identity (the fields a disk-image row's guid is minted from) | the `spindle` and `golden` sections of `go/internal/authoring/ir_sections.go` (+ the entry's note in `SSOT/model/spindle/spindle.yml`) | `make -C go gen-ir` → `python -m SSOT.utils.generator.snapshots` (→ `SSOT/model/spindle/`) → `python -m SSOT.utils.generator.schema_gen` |
| a relationship rule: what folds, what a row inherits, which rows are linked, an edge's verb | `SSOT/model/relationships/relationships.yml`, `cascade_relationships.yml` beside it | `python -m SSOT.utils.generator.build`, which says what is wrong with a rule, then `make regen` (→ `go/internal/rules/`, and the readable model beside the rules) |
| what a rule may say, or the list of verbs | `SSOT/model/relationships/rules.yaml`, `vocabulary.yaml` beside it | as above |
| the Artefact Class / Parser Profile seeds | `SSOT/model/schema/classes-seed.yaml`, `SSOT/model/schema/profiles-seed.yaml` | `python -m SSOT.utils.generator.schema_gen` |
| a source's provenance (tool, parser, URL, what it is derived from) | `DERIVATIONS` in `SSOT/utils/generator/sources_model.py` | nothing — the manifests are built from the maps on demand (every build writes its `sources.yaml`; `python -m SSOT.utils.generator.gen_sources --out DIR` exports the set for reading) |
| what Elasticsearch needs that is not about a column or a field: the constants on every document, the templates' settings | `SSOT/model/projection/elasticsearch.yml` (hand-written) | `python -m SSOT.utils.generator.build` (→ the loader's projection, `elastic/elasticsearch/`, `elastic/kibana/`) |
| the CAR → STIX projection | `SSOT/model/stix/*.yml` (hand-authored) | `python SSOT/utils/stix_validator/validate.py` |
| a detection rule | `rules/<id>.yml` (+ `PINNED_IDS` in `rules/validate.py`) | `python rules/validate.py` |

Generated — never hand-edited, always committed: `go/internal/ir/ir.json`,
`go/internal/rules/*.json`, `SSOT/model/superset/`,
`SSOT/model/relationships/declared.yml` and `derived.yml`,
`SSOT/model/spindle/` (but `spindle.yml`),
`SSOT/model/schema/{classes,mappings,profiles,vocab,wire}/`,
`SSOT/model/schema/conformance.json`, `SSOT/model/schema/constants.yaml`,
`elastic/elasticsearch/` and `elastic/kibana/`.

## Dependencies

Every module Byakugan depends on is declared in one of three traced files, so an
upgrade is a diff in a known place rather than an archaeology exercise:

| file | what | upgrade |
| --- | --- | --- |
| [`requirements.txt`](requirements.txt) | runtime (`pyyaml` + `jsonschema` — everything else is the stdlib) | edit the range here **and** in `pyproject.toml` `[project] dependencies`, then `pip install -r requirements.txt` |
| [`requirements-dev.txt`](requirements-dev.txt) | the exact `pytest` / `yamale` / `yamllint` versions this repo is proven against (`pyproject`'s `dev` extra keeps the loose floors) | bump the pin, then `pip install -r requirements-dev.txt` |
| [`go/go.mod`](go/go.mod) | the parse engine — **stdlib-only**, no `require` block and no `go.sum` | bump the `go` directive (CI reads it), then `make -C go build test` |

After ANY dependency change, re-prove the repo:

```sh
make check
```

`tests/test_requirements_sync.py` keeps the files honest: it fails if
`requirements.txt` and `pyproject.toml` disagree on a package or a range, if the
dev pins drift from the `dev` extra or fall below its floors, or if the Go module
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
make -C go gen-ir                                   # re-serialise ir.json after a map / route / identity change, and rebuild
python -m SSOT.utils.generator.gen_sources --out DIR            # export the source manifests the maps imply (a reading copy; nothing is committed)
python -m SSOT.utils.generator.schema_gen                       # regenerate SSOT/model/schema/{classes,mappings,profiles,vocab,wire}
python -m SSOT.utils.generator.snapshots                            # regenerate SSOT/model/{car,superset,relationships,spindle}
pytest -q                                           # the suite (the CAR map tests drive the Go engine)
```

The import package is `byakugan` — write all code against it.

CI (`.github/workflows/ci.yml`) is a thin caller of
[BalrogsGate](https://github.com/Get-Sybers/BalrogsGate), pinned to an exact
release, and all CI configuration lives in `.github/`. On every event its lint
tier runs every hook in `.github/.pre-commit-config.yaml` (YAML, Ansible,
workflows, secrets, editorconfig),
scans every commit with gitleaks, holds each file and the repository to a
comment budget, and checks the PR title is a Conventional Commit; its docs tier
lints Markdown, offline links and spelling (`.github/_typos.toml`). Then, unless only
documentation changed, its Go gate runs gofmt, `go vet`, `go mod tidy -diff`,
golangci-lint, build and test (on amd64 and arm64) and govulncheck for each of
`go/`, `go/l1physical/`, `go/anamnesis/` and `go/carmodel/`, and the `python` job runs `spindle --check` (the
identity registry, its snapshot and the golden vectors), `l1physical --check`,
`ir-check` (every IR predicate is ported) and `gen-ir --check` (ir.json is in
step with the authoring tables), then `pytest` — with the submodules checked
out. `all_green` is the one required check. `make ci` runs the same checks
locally (see **The Makefile**). Run the hooks alone with
`prek run --config .github/.pre-commit-config.yaml --all-files`, and install
them with `prek install --config .github/.pre-commit-config.yaml`. The
`elastic-e2e` workflow (path-filtered, or by hand) starts a throwaway
Elasticsearch + Kibana with plain `docker run` and runs
`scripts/e2e_elastic.py` against it — this repo ships no stack or Dockerfile
of its own; the container is GoDFIR-toolz's `get-sybers/byakugan`.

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
  the schema gives them (`rules.yaml`), the spindle
  row-identity registry (the IR's `spindle`/`golden` sections, with the notes
  in `spindle.yml`; snapshot `SSOT/model/spindle/`), the source
  manifests (`SSOT.utils.generator.sources_model`, built from the IR) and the schema layers (`SSOT/model/schema/`) are
  data; the engines implement mechanics.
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
2. Route it: `irRoutes` (or `irEvtxMaps`, for a content-routed EVTX family) in
   `go/internal/authoring/ir_sections.go` — `go/internal/pipeline` reads the table
   back from the IR.
3. A disk-image (l2t/Plaso) map names its row identity: add the entry to the
   `spindle` section of `ir_sections.go` — `object`, `kind` (`record` |
   `entity`), `scope: intrinsic`, `version: 1`, the ordered `identity` fields —
   pin its golden vector in the `golden` section (the sample's rendered key and
   the guid the recipe mints for it: `python -m SSOT.utils.generator.spindle --check`
   refuses a stale pin and prints the right one) and add its note to
   `SSOT/model/spindle/spindle.yml` (`validated_against: [plaso]`, `stable_across`);
   reference it from the map with `Guid: GuidSpindle("<entry>")`. Any other
   map's raw guid form must be one of the IR's `external` forms. **The P7 rule:** a leaf that emits
   no timestamp (`Ts: nil` — a PE's compile stamp, an amcache Link Time) MUST
   name a time-free `kind: entity` entry; `spindle --check` refuses a Plaso leaf
   without an entry and a timed identity on an untimed leaf.
4. Add the source's provenance (`DERIVATIONS` in `SSOT/utils/generator/sources_model.py`)
   and, for a new artefact class, its seed rows in
   `SSOT/model/schema/classes-seed.yaml` / `profiles-seed.yaml`.
5. Regenerate and commit the outputs: `make regen`. It runs the schema's build,
   `make -C go gen-ir`, `python -m SSOT.utils.generator.snapshots` and
   `python -m SSOT.utils.generator.schema_gen`, in that order —
   `schema_gen` reads the `SSOT/model/` snapshots `snapshots.py` writes — and then
   every drift gate.
6. Add a test under `tests/` (the map tests drive the engine through
   `tests/go_engine.py`); run `make check`.

## Changing a row identity (the change protocol)

An entry's identity fields, names, rendering or golden sample change **only
with a `version` bump** — the version is hashed into every guid as `_v`:

1. edit the entry in the `spindle` section of `go/internal/authoring/ir_sections.go`,
   bump its `version`, re-pin its golden vector in the `golden` section
   (`python -m SSOT.utils.generator.spindle --check` prints the guid the recipe now yields)
   and `make -C go gen-ir`;
2. `python -m SSOT.utils.generator.snapshots` — regenerates `SSOT/model/spindle/` (the golden vector
   moves with the version; the generator refuses a guid that moved without it);
3. commit the snapshot, `golden.yml` included, and the regenerated
   `SSOT/model/schema/mappings/`;
4. rebuild the stores (`--batch --force`) — every guid of that entry re-mints
   (a remint / audit tool is a follow-up). The id recipe itself (namespaces,
   canonical JSON) never changes under a version bump: that would move every
   guid at once and is a new spindle.

## Branch / release flow

- Work on a **feature branch**; open a **pull request to `main`**; CI must be
  green. Maintainers merge — open the PR and leave it.
- Follow **SemVer** for `version` in `pyproject.toml`. The
  [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz/tree/main/byakugan)
  image pins this repository by commit (`BYAKUGAN_REF`), so a release is a tag
  here plus a pin bump there.
