# Go-native map authoring — status

Tracked under DX_DFIR #188 (all-Go migration, initiative 1). Goal: **remove the
Python map-authoring layer** so byakugan is authored *and* run in Go. The
runtime has been 100% Go since the parse engine landed (`go/internal/…`: the
marker resolver, 98 predicates, the identity mint, the adapters, the splitter);
this page records where the *authoring* side stands.

## Done

- **Authoring is Go.** The map tables live in `go/internal/authoring/maps_<family>.go`,
  the predicates in `go/internal/predicates/predicates_<family>.go`, the marker
  kinds and the adapters in `go/internal/authoring/ir_sections.go`. Which maps read
  a file is data, in the list of parsers (`SSOT/model/schema/profiles.yml`), and so
  is what identifies a row (`SSOT/model/spindle/spindle.yml`); the schema's build
  gives the authoring package both as JSON. `byakugan-parse gen-ir`
  serialises them to the embedded `go/internal/ir/ir.json`; `gen-ir --check`
  and `ir-check` gate drift and completeness in CI.
- **Python reads the IR.** `SSOT/utils/generator/mappings/` is `_from_ir.py`
  (decodes `MAPPINGS`, the routing table and the EVTX family from `ir.json`
  for the generators: `sources_model`, `spindle`, `sigma_fields`). Nothing on
  the Python side runs a map, and the routes and the EVTX family are read
  from the IR's `routes` / `evtx_maps` — the Python literals are gone.
- **The identity registry is the model's.** The identity rules (entries,
  positional fallback, external forms, golden samples) have one home,
  `SSOT/model/spindle/spindle.yml`. The schema's build writes the `spindle` and
  `golden` sections of the IR from it (`go/internal/authoring/identity.json`), and
  makes every pinned guid again as a guard. The `canon_user` section comes from
  `accounts.yml` beside it.
- **Retired:** `byakugan/export_ir.py` (replaced by `gen-ir`); `tests/parity/`
  and `tests/reference_plumbing.py` (the CAR tests drive the Go engine directly
  through `tests/go_engine.py`); `scripts/bench-parse.py` (it drove the deleted
  Python path) and `scripts/gen_ir_sections.py` (a one-time bootstrap); and the
  22 per-family `SSOT/utils/generator/mappings/*.py` modules that mirrored the Go
  predicates — nothing consumed them once the parity harness went.

## Still Python — what remains, and why

| what | where | status |
| --- | --- | --- |
| the source manifests | `SSOT/utils/generator/sources_model.py`, from the maps and the list of parsers (`gen_sources.py` exports what it builds) | provenance the IR does not carry. Nothing is committed: every build writes its own `sources.yaml`. |
| the marker DSL constructors + value normalisers | `go/internal/normalize` | the introspection substrate for `sources_model`, `spindle` and `sigma`; the resolver that runs the markers is `go/internal/markers`. |
| the generators and gates of the model | `SSOT/utils/generator/`; `SSOT/utils/stix_validator/` | Python owns the schema side by decision (the Go engine stays stdlib-only). |

What remains in Python is by decision: provenance the IR has no reason to
carry, and the schema side.

## Rulings on items carried over from the port

- **SRUM `_SID` → `uid` on network usage, `sid` on application usage** (both
  `maps_plaso_srum.go` and `maps_esedump_srum.go`) is the CAR model's split,
  not a port inconsistency: the network rows are `flow` events, and CAR's
  `flow` has no `sid` column — its `uid` is "User ID or SID of the
  flow-handling entity"; the application rows are `process` events, and CAR's
  `process` has both, with `sid` as "the Windows security identifier of the
  user token". The enrich cascade canonicalises accounts from `sid` or `uid`
  alike. Kept, and recorded in both maps.
