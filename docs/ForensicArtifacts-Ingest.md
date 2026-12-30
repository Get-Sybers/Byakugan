# Ingest pipeline: ForensicArtifacts

**Code:** `SSOT/utils/import/forensicartifacts.py` ·
**Source:** `SSOT/model/sources/forensicartifacts/` (submodule) ·
**Output:** `SSOT/model/sources/forensicartifacts.index.json` (committed, canonical)

## What it ingests

The community [ForensicArtifacts/artifacts](https://github.com/ForensicArtifacts/artifacts)
catalogue: 732 declarative artifact definitions (the as-data format consumed
by GRR, Velociraptor and Plaso) in `artifacts/data/*.yaml`. The artefact
classes, the model's [first layer](datamodel/Layers.md#artefact-class-1), cite
its definitions.

ForensicArtifacts says where evidence **is** (collection paths, registry keys,
WMI queries). An artefact class says what evidence **shows**. So the catalogue
gives names, systems and groups, and says nothing of fields.

## The refresh-time pattern

The submodule is read only when the index is refreshed. The engine and the
tests never read it. CI checks it out with the CAR submodule, reads nothing of
it, and does not run `--check`. The committed index is what counts.

```text
bump pin        git -C SSOT/model/sources/forensicartifacts fetch && git -C SSOT/model/sources/forensicartifacts checkout <new>
regenerate      python SSOT/utils/import/forensicartifacts.py
review          the index.json diff is the reviewable surface of the upstream change
gate            python SSOT/utils/import/forensicartifacts.py --check
```

`--check` regenerates in memory and byte-compares against the committed
index. The index embeds the submodule commit under `generated_from`, so a
pin bump without regeneration fails the check. It needs the submodule, so it is
no part of `make drift`: run it with a refresh.

## Index contract

Top level: `generated_from {repo, commit, tool}`, `artifact_count`,
`artifacts[]` sorted by name. Per artifact:

| field | meaning |
| --- | --- |
| `name` | upstream definition name (CamelCase grammar) |
| `file` | source file within `artifacts/data/` |
| `summary` | first line of the upstream `doc` |
| `source_types` | sorted unique source types (`FILE`, `REGISTRY_KEY`, `REGISTRY_VALUE`, `ARTIFACT_GROUP`, `PATH`, `WMI`, `COMMAND`) |
| `supported_os` | top-level scope, else the union of per-source scopes (`Windows`, `Linux`, `Darwin`, `ESXi`) |
| `aliases` | historical names, when upstream declares them (omitted otherwise) |
| `members` | expanded `ARTIFACT_GROUP` member names (omitted for leaf artifacts) |

Rendering is deterministic (sorted keys, indent 1, trailing newline) so the
byte-exact check and review diffs stay meaningful.

## Downstream

A class names the definitions that are the same evidence, or a larger thing the
evidence is in (`fa` in `SSOT/model/schema/classes.yml`). The build fails for a name
that this index does not have. A class needs more than a definition here: a parser of
ours that reads it, or something that collects it.
