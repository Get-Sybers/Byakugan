# Restructure handover: what to do with `byakugan/`

Written 2026-12-24, at the end of the working session that reviewed `main`
and the first `SSOT` attempt and landed the first move. It is meant to be read
cold: by the owner, or by a new session that has none of that context.

## 1. Where things stand

Decisions the owner has made:

- **`SSOT` is the integration branch.** Every restructure pull request targets
  `SSOT`. `main` is left alone until the restructure is finished, and `SSOT`
  then replaces it.
- **The engine is to be ported to Go.** Python stays only for the Elastic
  database model, for importing STIX data, and for the generators.
- **The single source of truth is to be a LinkML schema**
  ([design doc](https://claude.ai/artifact/KjbFuuGCSRQT3wccXHkEmf)), organised
  by the layers on the
  [model canvas](https://claude.ai/artifact/WuRprwGiqkpAcK4LFwCkcU).
- **Folder names are lowercase** (`SSOT/model`, `SSOT/utils`), and generated
  files do not live under `SSOT/`.

Branches on 2026-12-24:

| branch | commit | what it is |
| --- | --- | --- |
| `main` | `e6ed2b6` | the working product, untouched |
| `SSOT` | `99bc066` | `main` plus pull request 145, nothing else |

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
    generator/        writes into elastic/, go/ and docs/ from the model
    stix_validator/
    import/           CTI STIX, Sigma detections, YARA detections
go/                   the engine, once ported, plus generated Go types
elastic/              elasticsearch/, kibana/, loader/ (logstash/ and beats/ when a generator can write them)
docs/                 architecture, datamodel, ingest-sources, authoritative-sources, research/
tests/
```

## 2. What is in `byakugan/`

On `main` the folder held 49 Python files and 18,154 lines, more than the
11,006 lines of Go. They fall into four groups:

| group | files | lines | destination | state |
| --- | --- | --- | --- | --- |
| Engine: finds and routes input, enriches rows, builds relationships, mints identities, timeline, verify, analytics, the command line | 23 | 7,925 | Go | not started |
| STIX and CTI: projects rows to STIX, exports, OpenCTI pull and push, bundle validation | 15 | 5,382 | split, see section 4 | not started |
| Generators and checks | 6 | 2,876 | `SSOT/utils/generator/` | moved |
| Elastic runtime | 5 | 1,971 | `elastic/loader/` | moved |

The engine files are `__init__`, `__main__`, `analytics`, `carmodel`, `cli`,
`crosssource`, `derive`, `enrich`, `ids`, `l1physical`, `mappings/` (three
files), `native_ids`, `normalize`, `pipeline`, `readers`, `sigma`, `spindle`,
`store`, `superset`, `timeline` and `verify`.

The STIX and CTI files are `stix.py`, `wirecheck.py` and the `exchange/`
package (thirteen files, including `cti/` and `opencti.py`).

The folder also holds hand-written data that belongs in the model, not in an
engine: `relationships.yml`, `cascade_relationships.yml`, `spindle.yml`,
`car_source_schema.yaml`, `exchange/cti/pattern-mapping.yml`,
`exchange/cti/cti.index-template.json` and
`exchange/extension/dxdfir-extension.schema.json`.

Go only parses today. A build runs like this:

1. `pipeline.py` (Python) finds the sources and routes each file.
2. `go/bin/byakugan-parse` (Go) turns raw records into unfinished CAR rows.
3. `enrich.py` links rows to their owning processes and sessions.
4. `superset.py` and `derive.py` build the relationships.
5. `store.py` writes `car_<object>.jsonl`.

Timeline, verify, the Elastic load and the STIX export are Python too.

## 3. What has moved, and how the links work

[Pull request 145](https://github.com/Get-Sybers/Byakugan/pull/145), merged
into `SSOT`:

| moved | from | to |
| --- | --- | --- |
| `projection`, `inverse_projection`, `load`, `_http` | `byakugan/elastic/` | `elastic/loader/` |
| `schema_gen`, `conform`, `gen_sources`, `sources_model`, `build_data_model`, `schemadata` | `byakugan/` | `SSOT/utils/generator/` |

The old paths are now links: `byakugan/elastic` points at `elastic/loader`,
and each `byakugan/<name>.py` points at `SSOT/utils/generator/<name>.py`. This
is the technique `byakugan/_schema` already used for `model/schema`.

The links are needed for three reasons, all checked:

- **The image runs from the source tree.** GoDFIR-toolz clones the whole
  repository into `/opt/byakugan`, sets `PYTHONPATH=/opt/byakugan`, installs
  nothing, and its Dockerfile imports `byakugan.cli`, `byakugan.pipeline`,
  `byakugan.timeline`, `byakugan.verify`, `byakugan.carmodel`,
  `byakugan.elastic.load`, `byakugan.elastic.projection`,
  `byakugan.elastic.inverse_projection`, `byakugan.exchange.cli` and
  `byakugan.exchange.behaviour` by name. Those names must keep working, or
  that Dockerfile must change in the same step.
- **The moved code and the engine import each other.** `carmodel` imports
  `build_data_model`; `pipeline` and `spindle` import `sources_model`;
  `elastic.load` imports `schemadata`; `wirecheck` imports `conform`. The
  generators import `spindle`, `pipeline`, `mappings`, `ids` and `stix` back.
- **A built wheel must stay the same.** It still has the same 251 files.

Rules while the links exist:

- Run the moved modules as `python -m byakugan.<name>`, never by file path.
  They use relative imports and find the repository root from the
  `byakugan/` side of the link.
- A checkout needs symbolic-link support (on Windows, Developer Mode or
  `core.symlinks=true`).
- A link can go once nothing imports the module under its `byakugan.` name
  and the module no longer imports the engine.

## 4. What is left, in a workable order

1. **Get CI running** (section 6). Until then only local checks protect
   `SSOT`.
2. **STIX validator.** `byakugan/wirecheck.py` and `model/stix/validate.py`
   go to `SSOT/utils/stix_validator/`. `wirecheck` can move with a link, the
   same way as the generators. `validate.py` is run by path, so its move
   changes the command in the `Makefile`, `CONTRIBUTING.md`, both
   requirements files and `tests/test_stix.py`.
3. **STIX import.** `exchange/cti/indicators.py` (489 lines) and
   `exchange/opencti.py` (387 lines) go to `SSOT/utils/import/`, with their
   two data files. They are not a clean cut: `indicators.py` imports
   `exchange.config`, `export`, `hits` and `objects`, and `opencti.py` is the
   one client for both pull and push. Decide first whether "import" means
   run-time ingestion per case (the code stays engine-side and only its
   lookup tables move into the model) or a refresh that commits model data.
   There is no YARA importer yet. `import` is a Python keyword, so the folder
   cannot be imported under that name.
4. **STIX export has no home yet.** `stix.py` (1,308 lines) and the rest of
   `exchange/` turn CAR rows into STIX. They import `enrich`, `derive`,
   `superset`, `analytics`, `ids`, `normalize` and `store`. Either they are
   ported to Go with the engine, or they become a Python tool that reads only
   the JSONL tree. That is an owner decision.
5. **Move `model/` to `SSOT/model/`** (section 7). The scripts under `model/`
   (`generate.py`, `projection/render_elastic.py`, the two `validate.py`, the
   two `ingest_*.py`) then go to `SSOT/utils/`, and `scripts/e2e_elastic.py`
   needs a home (`elastic/` or `SSOT/utils/`).
6. **Move the hand-written data out of `byakugan/`** into the model as each
   layer becomes the source (relationships, identity, source schema).
7. **Port the engine to Go** (section 5).
8. **Delete the links, then `byakugan/`.**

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
  in `model/schema/constants.yaml`). These are wire format.

A workable order, one pipeline stage at a time, each proven identical to the
Python it replaces before that Python is deleted:

1. `store` and `readers`: hold rows, write and read the JSONL tree, read an
   Anamnesis `car.db`.
2. `enrich`: the cascade (owner and parent links, the LUID join,
   inheritance, dedupe).
3. `superset` and `derive`: declared and derived relationships, inferred
   nodes.
4. `pipeline` and the `build` sub-tool: discovery, routing, batch mode.
5. `verify`, then `timeline`.
6. `crosssource`, `native_ids`, the read side of `l1physical`.
7. `analytics` and `sigma`.

The parse stage was ported this way: the Go code was proven byte-identical
to the Python path, the vectors were committed under
`go/internal/*/testdata/`, and only then was the Python deleted. The 640
tests in `tests/` drive the Go parser through `tests/go_engine.py`; the same
harness can compare a Go stage with its Python original.

The Go engine cannot import Python, so three things it gets from Python today
must come from generated files instead: the CAR object model (`carmodel`,
`build_data_model`), the rules in `relationships.yml` and
`cascade_relationships.yml`, and the schema directory (`schemadata`). That
is the point where the LinkML generator and the Go port meet.

The Go module path is `github.com/Get-Sybers/Byakugan/go`. Do not rename the
`go/` folder: 102 import lines use the path, and `go/l1physical` is a module
other tools share.

## 6. CI: why it does not run, and what fixes it

The main workflow, `.github/workflows/ci.yml`, has failed at startup on every
run since 19 December, on `main` and on every pull request. No job starts.
Only `elastic-e2e` runs, and it passes.

The cause: the workflow calls four reusable workflows as
`Get-Sybers/BalrogsGate/.github/workflows/reusable-*.yml@v0.1.0`, and
`.github/ci-deployment/requirements.yml` pins the same tag. BalrogsGate has
no tags at all. Its own README says every caller pins a reviewed, immutable
`vX.Y.Z` release tag, and Byakugan's `pinact.yaml` and `zizmor.yml` are
written around that rule.

Two changes are needed:

1. **In BalrogsGate: publish the `v0.1.0` release tag.** Its `main` is at
   commit `30d683b` ("read caller tool configuration from .github/"), which
   is what Byakugan's caller expects. The owner has to do this: a session
   that was given push access to BalrogsGate still had its tag push refused.
   Checked before trying: BalrogsGate has no tags, releases or rulesets; its
   own CI passed on the pull request that produced `30d683b`; the four
   reusable workflows accept the inputs Byakugan passes and ask only for
   `contents: read`. BalrogsGate's `docs/secure-release.md` says to enable
   Release immutability in its settings before the first release.
2. **In Byakugan: let the workflow run for `SSOT`.** Done in the pull request
   that added this brief (146): `ci.yml` used to trigger only for `main`, and
   now also triggers for pull requests into `SSOT` and pushes to it, as does
   the push list in `elastic-e2e.yml`. With that change a pull request into
   `SSOT` does start the workflow, which then fails on the missing tag.
   Remove `SSOT` from those lists when it replaces `main`.

Expect follow-up work once the workflow starts for the first time: its lint,
docs, Go and Python jobs have never run here. Checked locally on this tree:
`make check`, the hooks in `.github/.pre-commit-config.yaml` that apply to
the changed files, `golangci-lint` in both Go modules, the offline link
check and the spelling check all pass. Not checked: gitleaks, the comment
budget and the pull request title rule in BalrogsGate's lint tier.

A stopgap that avoids the tag is to pin the four `uses:` lines to
BalrogsGate's commit. It goes against BalrogsGate's caller rule, and
BalrogsGate is a SHA-256 repository, so whether GitHub resolves a 64-character
commit in `uses:` is untested.

## 7. Moving `model/` under `SSOT/`: the recipe that worked

This was done once on a scratch branch and passed every check and all 640
tests. It was not pushed, because the old `SSOT` branch it was built on was
discarded. The two helper scripts it used are kept in
`SSOT/utils/restructure/`. The steps, on top of `SSOT`:

1. `git mv model SSOT/model`, including the two submodules. `git mv` updates
   the paths in `.gitmodules`. Leave the submodule names alone: they are
   identifiers.
2. Scripts that are now one level deeper must look one level further up for
   the repository root: `generate.py`, `ingest_forensicartifacts.py`,
   `ingest_wellknown_guids.py`, `projection/render_elastic.py`,
   `projection/validate.py` and `stix/validate.py`.
3. Insert `"SSOT"` before `"model"` wherever a path is built from parts
   (`os.path.join(root, "model", ...)`, `root / "model" / ...`): 41 places in
   21 Python and Go files, including `go/internal/conform/conform_test.go`.
4. Rewrite the text references `model/<known folder>` to `SSOT/model/...` in
   code, config and living docs. Rewrite only a reference that starts a path.
5. **Do not touch the published addresses.** Leave every schema `$id`, the
   two `_GITHUB_RAW` constants, and `EVIDENCE_EXTENSION_SCHEMA_URL` and
   `EVIDENCE_EXTENSION_DOC_URL` in `byakugan/exchange/objects.py` (the first
   is one URL split over two string literals). Leave
   `model/schema/extensions/dxdfir-evidence.schema.json` byte-identical. These
   name `.../main/model/...` and are written into exported STIX bundles.
6. Point `byakugan/_schema` at `../SSOT/model/schema`.
7. Regenerate in the `Makefile` order: `make -C go gen-ir`, `generate.py`,
   `python -m byakugan.schema_gen`, `render_elastic.py`, then
   `python -m byakugan.conform --write-constants` and `--write-table`. Of 178
   generated files, 119 changed only by the path and one was re-wrapped.
8. Repair relative Markdown links, including the ones inside the moved
   READMEs, which need one more `../`. 27 links needed it.
9. Update `.github/_typos.toml`, `.github/lychee.toml`,
   `.github/.markdownlint-cli2.yaml`, `.github/.ansible-lint` and the paths
   in `.github/workflows/elastic-e2e.yml`.

Dated records (`docs/research/`, `docs/car-provenance/`, the STIX changelogs,
`go/DESIGN.md`, old `CHANGELOG.md` entries) keep the paths they were written
with.

When `SSOT` finally replaces `main`, the published addresses in step 5 stop
resolving. That needs a contract version bump or a stable address, decided
before the swap.

## 8. Findings to keep in mind

- **A check that cannot fail.** `make drift` runs
  `python model/generate.py --check`, but the script has no check mode: it
  rewrites its outputs and exits 0. Hand edits to the 18 files under
  `model/car/`, `model/superset/` and `model/relationships/` pass every
  check and the whole test suite. Give the script a real `--check`.
- **Truth flows from code into the schema today.** `constants.yaml` is
  generated from `ids.py`, the `x_car_*` list is collected by a regex over
  `stix.py`, and the mapping files are generated from about 4,400 lines of Go
  tables. LinkML needs the arrow reversed, one layer at a time.
- **The LinkML trial worked for the object layer.** Its scripts are in
  `SSOT/utils/generator/linkml_trial/`. The 13 CAR objects, the
  11-column header and the per-field ECS and STIX decisions fit in one
  2,412-line schema, or split as `model/car/objects/<object>.yaml`. JSON
  Schema, Pydantic, Go and SQL generated cleanly, and a 71-line emitter
  reproduced the mappings of all 13 Elastic object templates exactly.
- **Types are undecided.** MITRE's model has none. Of 300 real engine events,
  54 failed a typed schema: process IDs and ports arrive as strings, one
  boolean is mapped as a keyword, and `email.server_relay` is a list.
- **The plan's STIX emitter does not fit yet.** It makes one custom object
  per class with the `stix2` library. Byakugan maps one row to several
  standard objects and does not use `stix2`. The STIX homes in
  `model/stix/objects.yml` are prose and need a structured form first.
- **Documentation restates facts in many places.** The regeneration commands
  appear in about 15 documents and the repository layout in about 10. Three
  places still say the row header has eight columns; it has eleven.

## 9. Open decisions

- Does the STIX export get ported to Go with the engine, or stay as a Python
  tool that reads the JSONL tree?
- Is `import` run-time ingestion or a refresh that commits model data?
- Does the Elastic loader stay Python after the engine is ported?
- Are values kept loose, or normalised in the engine and typed in the schema?
- Are mappings still authored in Go, or moved to data that Go reads?
- Are Logstash and Beats real targets? Nothing in the repository configures
  either today.
- What replaces the published `.../main/model/...` addresses at the swap?

## How to prove a checkout

```bash
make setup
```

```bash
make check
```

`make check` runs every drift check, the Go checks in both modules and the
test suite. On `SSOT` at `99bc066` it passes with 640 tests.

To reproduce the image's import check, install only the two runtime
dependencies, then run from outside the checkout with the repository on
`PYTHONPATH`:

```bash
PYTHONPATH=/path/to/Byakugan python3 -c 'import byakugan.cli, byakugan.pipeline, byakugan.timeline, byakugan.verify, byakugan.carmodel, byakugan.elastic.load, byakugan.elastic.projection, byakugan.elastic.inverse_projection, byakugan.exchange.cli, byakugan.exchange.behaviour'
```
