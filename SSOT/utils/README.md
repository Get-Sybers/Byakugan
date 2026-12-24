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

## `stix_validator/`

| file | what it does | how it is used |
| --- | --- | --- |
| `validate.py` | checks that the CAR to STIX contract in `SSOT/model/stix/` still matches the CAR objects and the rules the engine declares | `python SSOT/utils/stix_validator/validate.py` (part of `make drift`) |
| `wirecheck.py` | validates a produced STIX bundle against the wire schemas in `SSOT/model/schema/wire/` and tallies every violation | `python -m byakugan.wirecheck bundle.json` (`--strict` exits 1 on findings); imported by `conform` |

`validate.py` stands alone and is run by path. `wirecheck.py` imports
`conform`, so it is still a module of the `byakugan` package, through a link.

## Why the commands still say `byakugan`

The generator modules import the Python engine (`byakugan.spindle`,
`byakugan.pipeline` and others), and the rest of the package imports four of
them back; `wirecheck` and `conform` import each other. So each one is still
a module of the `byakugan` package: `byakugan/<name>.py` is a link to the file
here, the same way `byakugan/_schema` is a link to `SSOT/model/schema`. Imports,
commands and the built package are unchanged.

Run them with `python -m byakugan.<name>`, not by file path: they use relative
imports and find the repository root from the `byakugan/` side of the link.

The links go when the engine is ported to Go and these modules stop importing
it.
