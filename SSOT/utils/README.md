# `SSOT/utils/` — the code that generates and checks the model

`SSOT/` is where the single source of truth for Byakugan's model is being
assembled. This folder holds the tools that work on it.

## `generator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `schema_gen.py` | writes the generated files under `SSOT/model/schema/` | `python -m byakugan.schema_gen` (`--check` verifies without writing) |
| `conform.py` | the conformance rules over `SSOT/model/schema/` and the files generated from it | `python -m byakugan.conform --strict` |
| `gen_sources.py` | exports the per-source manifests for reading | `python -m byakugan.gen_sources --out DIR` |
| `sources_model.py` | builds the per-source manifests from the maps, and holds `DERIVATIONS`, the hand-written provenance of each source | imported |
| `build_data_model.py` | rebuilds the CAR model and the CAR + ATT&CK superset from `SSOT/model/sources/` | imported by the engine on every run; `python -m byakugan.build_data_model --write DIR` exports it |
| `schemadata.py` | finds the `SSOT/model/schema/` directory at run time | imported |

`generator/linkml_trial/` is a trial of the LinkML schema that is to replace
these generators; see its README.

## `restructure/`

Two one-off helpers for moving `model/` under `SSOT/`. Delete the folder once
that move is done.

## Why the commands still say `byakugan`

These modules import the Python engine (`byakugan.spindle`, `byakugan.pipeline`
and others), and the rest of the package imports four of them back. So each one is still
a module of the `byakugan` package: `byakugan/<name>.py` is a link to the file
here, the same way `byakugan/_schema` is a link to `SSOT/model/schema`. Imports,
commands and the built package are unchanged.

Run them with `python -m byakugan.<name>`, not by file path: they use relative
imports and find the repository root from the `byakugan/` side of the link.

The links go when the engine is ported to Go and these modules stop importing
it.
