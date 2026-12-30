# Byakugan

<p align="center">
  <img src="https://github.com/user-attachments/assets/2b524ed3-0bb0-48a1-a28e-a887b6124e8c" alt="Project Banner" width="85%">
</p>

**Turn raw DFIR evidence into one MITRE-aligned timeline — normalise every
artefact into MITRE CAR, relate the objects through proven relationships, and
flag adversary TTP behaviours — automatically.**

An analyst points it at what their forensic tooling already produces and gets
back a timeline that is **CAR-normalised** and **relationship-enriched**, with
the behaviours that MITRE's analytics find in it **flagged** — the complete,
faithful model of what happened, not just the events a single detection cares
about.

## What it does

- **Normalises** processor output — goevtx event logs, log2timeline (Plaso),
  Zeek, gore registry batches, goese SRUM,
  [anamnesis](https://github.com/Get-Sybers/Anamnesis) memory — into
  finished [MITRE CAR](https://car.mitre.org/) objects. Every record carrying a
  valid CAR object + canonical action is mapped; honest nulls, nothing faked.
- **Relates** those objects — owning process, parent, auth↔session (LUID),
  file→process, thread injection — as a granular relationship timeline, typed
  against the MITRE ATT&CK data-sources relationship vocabulary.
- **Flags TTPs**: MITRE's runnable CAR analytics are read over the rows
  (`go/internal/analytics`), and each match is an `indicator` and a `sighting`
  with its ATT&CK technique in the STIX bundle (`build --stix`). A match is
  not an entry of `timeline.jsonl`. Sigma rules can be read over a tree the
  same way (`byakugan-parse sigma`), and no command of `byakugan` does it yet.

## How it runs

The engine is **Go**. `make build` (prerequisite: **Go >= 1.27.5**) puts four
binaries in `go/bin/`:

- `byakugan`, the command you run;
- `byakugan-parse`, the same engine one stage at a time (for a test, or for
  looking at what one stage makes);
- `byakugan-anamnesis` and `byakugan-l1physical`, which the engine starts when
  a source is a memory image's `car.db` or a case has a registry. They are
  separate because they read SQLite, and the engine's own module uses the Go
  standard library only.

Two things are **Python** tools that the command starts with `python -m`:
the Elastic loader ([elastic/loader/](elastic/README.md)) and the STIX export
and exchange (`SSOT/utils/stix_export/`). The generators that write the
model's layers (`SSOT/utils/generator/`) are Python too, and `make regen` runs
them. Each is a module named by its path
(`python -m elastic.loader.load`), so it needs the repository's root on the
Python path: the working directory, `PYTHONPATH`, or `pip install -e .`. The
command looks for the interpreter in `$BYAKUGAN_PYTHON`, then `python3`, then
`python`.

See [go/README.md](go/README.md) for the engine and
[SSOT/utils/README.md](SSOT/utils/README.md) for the tools.

## Three ways to run it

Byakugan works as an individual component in three shapes:

- **Standalone.** The `get-sybers/byakugan` container image — built by
  [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz/tree/main/byakugan)
  from this repository at a pinned ref — is the standalone tool: one hardened
  image carrying the engine, its model and its Elastic config tree, driven by
  the `byakugan <sub-tool>` env contract that README documents. Point `build`
  at whatever your forensic tooling already produces (the Quickstart below is
  the same engine from a checkout) and `car_<object>.jsonl` +
  `car_relationships.jsonl` is a complete, self-contained result on its own;
  point `load` at any Elasticsearch + Kibana (push mode, `--setup`) and it
  installs the `logs-car.*` templates and the Byakugan Kibana space from its
  own [elastic/](elastic/README.md) tree first. Nothing Docker lives here:
  this repository is the engine, GoDFIR-toolz the image.
- **Fed by Anamnesis alone.** `anamnesis/<image>/car.db` — Anamnesis's own
  finished CAR — is a first-class input on its own, no other evidence
  required: passthrough, links preserved. The exact translation, and what the
  enrichment cascade does and does not do to it:
  [docs/Anamnesis-Interchange.md](docs/Anamnesis-Interchange.md).
- **Inside DX_DFIR.** The
  [GoDFIR-toolz](https://github.com/Get-Sybers/GoDFIR-toolz/tree/main/byakugan)
  image wraps this engine as one container in DX_DFIR's wider pipeline;
  DX_DFIR's own Ansible/compose own the orchestration, scheduling and its
  Elastic stack. Nothing here changes to be embedded — the same
  `byakugan <sub-tool>` env contract this README documents is exactly what
  DX_DFIR drives.

## Quickstart

```sh
make setup                                       # the CAR submodule, the Python packages and the Go engine (Go >= 1.27.5)
export PATH="$PWD/go/bin:$PATH"

byakugan build --in <file-or-dir> --out <dir>    # build: one source
byakugan build --batch <processed_dir>           # build: every source, isolated

byakugan timeline <car-dir>                      # timeline: from the local materialised JSONL tree
byakugan timeline <car-dir> --elastic <es-url> --namespace <ns>   # timeline: from logs-car.* instead

byakugan verify <car-dir>                        # verify: the CAR run-through (correctness gate)

byakugan load <car-dir>                          # load: bundle mode — offline _bulk NDJSON, no network
byakugan load <car-dir> --es-url <url> --es-user <u> --es-password <p>   # load: push mode — also POSTs it

byakugan car-vocab                               # the canonical car_action vocabulary, one JSON line
byakugan build|timeline|verify|car-vocab|load    # env-driven (BYAKUGAN_<SUBTOOL>_*): one JSON summary line
```

`byakugan <sub-tool>` with nothing else is the container entry point
(`go/internal/contract`): `build`, `timeline`, `verify` and `load` each read their
own `BYAKUGAN_<SUBTOOL>_INPUT_DIR` / `_OUT_DIR` / `_FORCE` / `_LOG_LEVEL`
block, print exactly one JSON summary line on stdout and exit by the uniform
table (0 ok, 1 nothing — or the verify gate failed, 2 config error, 3
partial); `car-vocab` takes no env block — it just prints the vocabulary and
exits. A sub-tool followed by arguments is instead the pass-through to that
stage's own command line, exactly as in the Quickstart above (`byakugan
timeline <car_dir> [flags]`, `byakugan load <car_dir> [flags]`, ...). `load`
and the STIX sub-tools are the Python tools: the command starts them.

`--batch` discovers the processed tree's sources by the files each tool
writes, at any depth under the tool-named leaf — DX_DFIR's
`processed/<tool>/[<collection>/]<host>/…`: `windowlicker/…/goevtx.jsonl`
(one event log; `windows_logs/`, and `*_EvtxECmd_Output.json` directories,
still read), `zeek/…/<capture>/`, `log2timeline/…/<host>/timeline.jsonl`
(beside the storage file; the older `jsonl/<source>/` folders and raw
`<image>.jsonl` containers too), every Go-tool item `…/<tool>/…/<item>/<tool>.jsonl`
under `windowlicker/`, `daemonhunter/` or the older `godfir-toolz/` (and
`godfir-toolz/<host>/` trees) and `anamnesis/…/<image>/car.db` (`memory/` too)
— one tree each, named after the path under the leaf, so two
collections never share a tree. `_`-prefixed staging (the image exports),
the engine's own leaves and `detections/` are never sources.

**Every stage is Go.** From a raw processor file to the finished tree — line
reading, raw-l2t container splitting, the format adapters, the marker
resolver, the spindle identity, enrichment, the store, the relationship
cascade and the derived pass — runs in one process (`byakugan build`). Each
stage was ported from the Python engine it replaced and held to it byte for
byte before that engine was deleted ([go/README.md](go/README.md)). The CAR→ECS
projection and loader, the STIX export, and the generators of the model's
layers stay Python.

## The materialised CAR tree

Byakugan is an **elastic engine**: for the duration of one source's build it
holds that source's finished CAR events and relationship edges **in memory**
(`store.Store`, `superset.Store`) and writes only the
**materialised CAR tree** — `car_<object>.jsonl` (13 CAR objects),
`sources.yaml` (which maps the rows came through) and
`car_relationships.jsonl` (the granular relationship-instance timeline,
always written, even empty, and written last: the build's done-marker), plus
`car_inferred.jsonl` and `car_content.jsonl` with `--derive`. That JSONL tree is
**the interchange every consumer reads**: downstream ingestion,
`go/internal/timeline`, `go/internal/verify`, `go/internal/crosssource`, `SSOT.utils.stix_export.stix`,
`SSOT.utils.stix_export.exchange` and `elastic.loader.load` all read it, never the in-memory stores behind it.
The engine has no SQLite of its own. Two SQLite files are handed to it, and a
module of its own reads each: an Anamnesis `car.db`, which is Anamnesis's own
output format (`go/anamnesis`), and the registry of a case's evidence,
`.L1-physical.db` (`go/l1physical`).

`byakugan load` projects that same materialised tree, through the CAR→ECS
projection contract (`SSOT/model/projection/`), into `logs-car.*` Elasticsearch
data streams — the **served, queryable tier**: bundle mode renders the
`_bulk` NDJSON offline (the air-gap path); push mode also POSTs it, to
DX_DFIR's integrated stack or any other Elasticsearch — `--setup` first
installs the contract's rendered [elastic/](elastic/README.md) tree there
(the `logs-car.*` component/index templates and, with a Kibana URL, the
**Byakugan Kibana space** with its CAR timeline). `byakugan timeline
--elastic` reads that served tier back into the exact same `timeline.jsonl`
shape a local JSONL-backed run produces.

**The STIX/CTI exchange is the engine's too** (`SSOT.utils.stix_export.exchange`, sub-tools
`stix-export` / `stix-behaviour` / `cti-pull` / `cti-sightings`): detections
out as STIX 2.1 sightings + indicators with the projection's bundles merged
through, the detection lanes joined to CAR entities as behaviour sightings
over spindle-keyed observations, and OpenCTI as the wire in both directions —
[docs/STIX-Exchange.md](docs/STIX-Exchange.md).

## Repository layout

What each top-level directory is, and whether anything runs from it:

| path | what | status |
| --- | --- | --- |
| `SSOT/` | the single source of truth: `model/` (below) and `utils/`, the Python tools around it — `generator/`, the code that generates and checks the model, `stix_validator/`, the check of a STIX bundle, `stix_export/`, the CAR→STIX projection and the STIX/CTI exchange, and `import/`, the OpenCTI indicator import and the Sigma rule reader. Each tool is a module named by its path ([SSOT/utils/README.md](SSOT/utils/README.md)) | **live** — `make regen`, `make drift` |
| `go/` | the engine: the `byakugan` command and its stages (`go/internal/`), the two SQLite readers (`go/anamnesis`, `go/l1physical`), the data model as a Go package that other repositories import (`go/carmodel`), and the map tables, authored in Go (`go/internal/authoring/maps_<family>.go`) and serialised to the embedded `go/internal/ir/ir.json` | **live** — what the image runs, and the single source of truth for every map and predicate; `make build`, `make -C go test` |
| `SSOT/model/` | the model. **Its source is a LinkML schema** (`byakugan.yaml`, `car/header.yaml`, `car/types.yaml`, `car/objects/<object>.yaml`): the row header and the 13 objects, with their fields, their actions, how a value is written and where each field goes in Elasticsearch and in STIX. What the engine embeds, and what the Elastic loader and the STIX export project by, is generated from it (`python -m SSOT.utils.generator.build`). Beside it, data that is held to a schema of its own: the relationship rules (`relationships/`), the identity registry (`spindle/`), and the artefact classes and parser profiles (`schema/`). `stix/` describes what a STIX bundle holds, and `schema/vendor/` is OASIS's own schemas, copied. `sources/` has the upstream inputs: the pinned CAR submodule, the vendored ATT&CK data-sources file and the ForensicArtifacts submodule. Beside them are what is made from an upstream at a refresh and committed: `forensicartifacts.index.json`, the index that `SSOT/utils/import/forensicartifacts.py` writes and the build holds the artefact classes to, with `car_source_schema.yaml`, the schema of that upstream's entries; and `wellknown_guid_nodes.json`, the well-known GUIDs. The engine reads none of `sources/` at run time | **live** — what is generated from it is drift-gated in CI |
| `elastic/` | Byakugan's Elastic config tree, **generated from the schema** in the shape of DX_DFIR's own `elastic/`, a folder for each Elastic product: `elasticsearch/templates/` (component templates `logs-car@<model>`, index templates `logs-car-<stream>`) and `kibana/dashboards/byakugan/` — the Byakugan Kibana space (`space.json`) with its data view and CAR timeline. Beside them, hand-written: `loader/`, the Python that projects CAR rows to ECS and loads them (`python -m elastic.loader.load`) | **live** — `byakugan load` runs `loader/`, and `--setup` applies the tree to whatever Elasticsearch + Kibana it is pointed at; CI proves it against a live cluster |
| `stix/` | what STIX gets, **generated from the schema**: the projection that the STIX export works by, and the schemas that a bundle is held to ([stix/README.md](stix/README.md)) | **live** — `SSOT/utils/stix_export` and `SSOT/utils/stix_validator` read it |
| `rules/` | the Elastic detection rules-as-code | **live** — baked into the image at `/rules`; `rules/validate.py` gates the pinned set |
| `scripts/` | `e2e_elastic.py`, the live-Elasticsearch gate, which CI's job `elastic` runs | **live (CI)** |
| `tests/` | the pytest suite; the CAR map tests drive the Go engine through `tests/go_engine.py` | **live** |
| `docs/` | the documentation (table below); `research/` (the research record); `standards/` (vendored STIX 2.1 spec text); `to-be-validated/` (quarantined mapping specs the engine never runs) | reference |

The generated files are never edited by hand. [`.gitattributes`](.gitattributes)
lists them, and CI makes all of them again from `SSOT/` for every pull request
(`make drift`) and fails if one is not the same.

## Documentation

| doc | what |
| --- | --- |
| [docs/Architecture.md](docs/Architecture.md) | principles, the materialised tree and the in-memory engine, why the served store is Elasticsearch, components |
| [docs/DataModel.md](docs/DataModel.md) | the 13 objects, the relationships and the stored header, and where MITRE's CAR and ATT&CK come in |
| [docs/datamodel/Layers.md](docs/datamodel/Layers.md) | the model's seven layers, generated: what each is for, what there is in it, and where it is written |
| [docs/datamodel/Objects.md](docs/datamodel/Objects.md) | every row the engine writes, generated: each column, what it says, in which form, and where it goes in Elasticsearch and in STIX |
| [docs/datamodel/Relationships.md](docs/datamodel/Relationships.md) | every relationship the engine can write, generated: its two ends, its verb, whether ATT&CK has it, and the facts it carries |
| [docs/datamodel/Annotations.md](docs/datamodel/Annotations.md) | every annotation the schema may carry, generated |
| [docs/datamodel/Evidence-Registry.md](docs/datamodel/Evidence-Registry.md) | the table of a case's evidence registry, generated |
| [docs/Spindle-Identity.md](docs/Spindle-Identity.md) | how a row's `guid` is made: the identity of each object, the namespaces, and what an id may not be made of |
| [docs/authoritative-sources/Superset.md](docs/authoritative-sources/Superset.md) | what the two upstream models have, generated: the 38 objects of CAR and ATT&CK, and ATT&CK's 243 relationships |
| [docs/CAR-Pipeline.md](docs/CAR-Pipeline.md) | how the pipeline works end to end |
| [docs/CAR-Relations.md](docs/CAR-Relations.md) | per-object rules and the enrichment-cascade reasoning |
| [docs/Anamnesis-Interchange.md](docs/Anamnesis-Interchange.md) | the Anamnesis car.db contract: schema, the translation, what the second enrich pass does (and does not) do to it |
| [docs/ingest-sources/](docs/ingest-sources/Artefact-Classes.md) | what goes in, a page for each of the first three layers, generated: [what each kind of evidence is and shows](docs/ingest-sources/Artefact-Classes.md), [what each parser writes](docs/ingest-sources/Parser-Profiles.md), and [what the maps make of it](docs/ingest-sources/Model-Mapping.md) |
| [docs/CAR-Extraction-Rules.md](docs/CAR-Extraction-Rules.md) | the four extraction principles every CAR object is built by |
| [docs/CAR-CrossSource.md](docs/CAR-CrossSource.md) | the cross-source aggregate stage (`go/internal/crosssource`): the analysis behind it, the four join tiers and what is still open |
| [docs/L1-Physical-Registry.md](docs/L1-Physical-Registry.md) | the artefact spindle-identity registry (`L1-physical.db`): the per-asset host→disk→volume→image object, host-identity reconciliation, and the Go module with its reader (`byakugan-l1physical`) |
| [docs/STIX-Exchange.md](docs/STIX-Exchange.md) | the STIX 2.1 / OpenCTI exchange: what a hit becomes, ids and versioning, the property extension, the CTI round-trip |
| [docs/ForensicArtifacts-Ingest.md](docs/ForensicArtifacts-Ingest.md) | the refresh-time ForensicArtifacts ingest: the index contract and the refresh procedure |
| [rules/README.md](rules/README.md) | the Elastic detection rules-as-code: the pinned set, the tagged-evidence-line contract, the car-detections lookup contract and the cti indicator-match rule — baked into the image at `/rules` |
| [SSOT/model/projection/README.md](SSOT/model/projection/README.md) | how a CAR row lands in Elasticsearch: the decisions behind each ECS home, the rules the loader follows, and what holds them |
| [elastic/README.md](elastic/README.md) | the rendered Elastic config tree: the `logs-car.*` templates and the Byakugan Kibana space, how `byakugan load --setup` installs them into any stack, and how DX_DFIR's stack receives them |
| [docs/car-provenance/](docs/car-provenance/README.md) | the property-provenance catalogue, a record of September 2026 with the audits made after it: every CAR field → every artefact that can supply it, and why a field is null |
| [docs/research/cross-source-linkage/](docs/research/cross-source-linkage/README.md) | the research arc — resolving entities across sources and lining detections up against them |

## Contributing

Setup (the submodule, the packages and the engine), commands, code style, and the branch/release
flow are in [CONTRIBUTING.md](CONTRIBUTING.md). `make check` proves a checkout:
every drift gate, the Go gate and the test suite; `make` lists the targets.

Dependencies are traced in seven files, each carrying its own upgrade path:
[`requirements.txt`](requirements.txt) (runtime — the same list as
`pyproject.toml`, held to it by a test), [`requirements-dev.txt`](requirements-dev.txt)
(the exact test/lint versions the repo is proven against),
[`requirements-lock.txt`](requirements-lock.txt) (both of them with every package
that comes along and its checksums, which is what CI installs),
[`requirements-build.txt`](requirements-build.txt) (what builds this package,
with checksums), [`go/go.mod`](go/go.mod) for the engine, which is stdlib-only,
and [`go/anamnesis/go.mod`](go/anamnesis/go.mod) and
[`go/l1physical/go.mod`](go/l1physical/go.mod) for the two SQLite readers,
which have the one third-party Go module.
