# L1-physical — the artefact spindle-identity registry

The **physical half of Layer 1** (`L1-physical.db`): a SQLite registry whose
schema byakugan **owns** and both engines (godaemonhunter, gowindowlicker) and
DX consume. One row per artefact/asset records that asset's **evidence spindle**
— host → disk → volume → image — captured at mount/collection time (the gomount
manifest + `gohost` / the SOFTWARE-hive MachineGuid). It is the authoritative
source for the **asset-id** that names the flat output
(`<subtool>/<asset-id>.jsonl`) and for the physical-identity fields **stamped on
every record**, superseding the fragile per-lane host string that
[CAR-CrossSource.md](CAR-CrossSource.md) calls the master blocker ("host
identity is fragmented across lanes") and `evidence-spine`
[FM-2](research/evidence-spine.md) ("outputs are keyed by a host *string*, so
cases collide — silent contamination").

Scope is the **artefact spindle only** — the *physical* identity. It is not a
CAR object (see [DataModel.md](DataModel.md)); it is a registry *beside* the CAR
model that names output and fills identity onto the records of an asset. The
uid/gid/network enrichment is the *other* half of Layer 1 and stays per-item
JSONL, out of scope here. Tracked as
[#136](https://github.com/Get-Sybers/Byakugan/issues/136), which is open: what
this document describes is its step 1 and is built here, and the steps after it
are in the repositories that use the module.

> **Two spindles, one word.** [Spindle-Identity.md](Spindle-Identity.md) is the
> **row-identity** spindle — the deterministic guid *minted from a record's own
> stable-identity fields*. This document is the **evidence** spindle — the
> physical provenance of the *artefact* a record came from, recorded
> authoritatively at intake rather than mined back out of `native` text. They
> describe the same physical world from opposite ends and never collide: one
> identifies a row, the other identifies the disk the row was parsed from.

## The object — one row per artefact/asset

One table, `spindle`, keyed per-asset. **Its columns are written in the data model**,
[`l1_physical.yaml`](../SSOT/model/spindle/l1_physical.yaml), and
[Evidence-Registry.md](datamodel/Evidence-Registry.md) lists them, with what each
says and where its value is from. What the Go module has of the table is generated
from there, and `make drift` fails when it differs.

The key is `(case_id, asset_id)`. A second registration of the same asset
**upserts** — the identity fields and `updated_at` refresh, `registered_at`
stays — because an artefact's physical identity is the same whoever parses it, so
both engines register into **one** per-case store rather than one each.

**Stored as-is.** The registry is a faithful record: it never canonicalises at
write time. Reconciliation is done at read time (see **Host-identity
reconciliation**).

**Not the CAR row's `device_serial`.** A CAR event row already carries
`volume_guid`, `device_serial` and `mac_address` columns
([DataModel.md](DataModel.md#the-stored-header), `go/internal/nativeids`), but
`device_serial` there is the *USB* iSerialNumber mined from artefact text — a
different thing from this registry's `disk_serial`, which is the *evidence
disk's* serial from the gomount manifest. The names `volume_guid` and
`image_sha256` do line up with the physical world byakugan already converges on.

### The asset-id — the flat leaf, by precedence

`asset_id` is the first non-blank of, in order:

```text
disk_serial  >  volume_guid  >  image_sha256  >  cleaned(name)
```

— exactly the leaf that names the flat output. The cleaned-name rung is the
fallback when no stable physical id was captured: a filesystem-safe basename
(`CleanName`). A blank value — `""`, whitespace, `-` or dots alone — never
wins a rung. A disk says its own serial number and can say anything, so a slash, a
backslash or a control character of an id is a `_`. `AssetID()` is the authoritative
computation of this key; the registry is therefore the one place that decides
what the flat leaf *is*.

## The spindle hierarchy — host → disk → volume → image

The row carries the evidence-spine ownership chain
([research/evidence-spine.md](research/evidence-spine.md) §4) in its leaf-most,
per-asset form:

```text
host   (host_id, host_label)            // the machine the evidence came from
  └─ disk    (disk_serial)              // + image_sha256 identifies the acquisition
       └─ volume  (volume_guid)         // the logical container
            └─ artefact  (name)         // the parsed item, within the case
```

The `asset_id` precedence walks this chain from the most-specific stable
identifier down to the name fallback. Where `evidence-spine` proposes the full
CASE/UCO ownership *graph* for the raw-evidence layer, this registry is the
concrete, shipped first step of it, scoped to the artefact spindle and stored as
a per-case SQLite table — the authoritative record `evidence-spine` §1 says the
intake layer should keep so the spindle identity is *known*, not reverse-engineered
downstream.

### Case scope

**One db per case** — the db file *is* the asserted investigation scope. A
`case_id` rides on every row so an analysis-layer reader can union several
per-case registries without mixing scopes; cross-case correlation lives there,
never by putting two cases in one file. This is
the scope of [the ids of a case](../SSOT/model/stix/README.md#ids), which
host identities are made under, and
[CAR-CrossSource.md](CAR-CrossSource.md) **join A**: shared scope is *asserted*
(the case), never inferred from coincidental key overlap.

## Host-identity reconciliation (at read time)

The master blocker ([CAR-CrossSource.md](CAR-CrossSource.md) §1) is that the
*same* physical host renders under many `source_host` strings across lanes
(`WIN-1M3263ACE5D`, `DESKTOP-PM6C56D`, `LONEWOLF`, empty…), so nothing joins it.
`host_id` is the fix: a **stable OS-native id** both engines write identically
for the same machine. The fragmented human names are kept in `host_label` for
reference, never as a key.

Byakugan **reconciles at read time** — `ReconcileHosts`
(`go/internal/crosssource`) groups a case's
assets by `host_id` and collects their labels and their *canonical* volume GUIDs
and serials, reusing `go/internal/nativeids` (`Canonical` / `AsSerial`) — the
canonicalisation byakugan already owns, not a second copy. The rules:

- **As-is in, canonical out.** Rows are stored raw; canonicalisation happens
  only when they are reconciled.
- **No cross-OS unification in v1.** A MachineGuid and a
  `machine-id` are stored and reconciled as the opaque values they are.
- **Empty host is un-joinable.** Rows with no `host_id` group under `""` and are
  never fused — CAR-CrossSource's refusal to invent a join from an empty or
  coincidental host.

The STIX export does not read the registry: it still makes a host's identity
from the case and the row's `source_host`. Making it from `(case, host_id)` is
not built.

**Where it is read today.** The cross-source stage
(`go/internal/crosssource`, [CAR-CrossSource.md](CAR-CrossSource.md)) calls
`ReconcileHosts` over the registry in the case directory (or `--registry`)
and scopes its host-scoped join keys by `host_id`: the id a parser stamped on
the record, else the id registered for the source's evidence asset (a
flat-lane source is named `<lane>_<subtool>_<asset-id>`), else the one id the
row's `source_host` label is listed under. Nothing else reads it yet: the
per-source build does not stamp `host_id` onto CAR rows, and no CAR header
column carries it.

## Relationship to the wider model

- **To the spindle standard** ([Spindle-Identity.md](Spindle-Identity.md)) — the
  evidence spindle (this) records physical provenance at intake; the row-identity
  spindle mints a row's guid from its own fields. This registry is where the
  physical identity the row standard *scopes by* (`source_host`, and the
  cross-source equality key) is made stable and authoritative.
- **To CAR cross-source linkage** ([CAR-CrossSource.md](CAR-CrossSource.md)) —
  the registry is the authoritative source of the physical join keys
  (`volume_guid`, serials, host) that the cross-source stage otherwise *mines*
  from `native` after the fact; it removes FM-2's filename collision structurally
  (rows, not files).
- **To the evidence-spine graph** ([research/evidence-spine.md](research/evidence-spine.md))
  — this is the DB form of the spine's host→disk→volume→image ownership, scoped
  to the artefact and shipped first; the broader CASE/UCO graph stays the design
  horizon.
- **To the CAR object model** ([DataModel.md](DataModel.md),
  [CAR-Relations.md](CAR-Relations.md)) — not a CAR object. `Stamp` puts its
  physical-identity fields on the records of the asset, **beside** their own
  values and fill-only: the authoritative form of what a parser's Origin stamp
  does from the manifest. Nothing in this repository calls it, and no CAR row
  gets those fields from the registry yet (see "Where it is read today").

## Access surfaces

**The file.** `.L1-physical.db` — the logical `L1-physical.db`, dot-prefixed as
DX_DFIR's own collection registry (`.registry.db`) is, one per case. The
engine's discovery never takes it as a source: it takes a file by the name its
tool writes. Opened with WAL + `busy_timeout` because the
lanes are separate, possibly-overlapping processes, on the pure-Go
`modernc.org/sqlite` driver (no cgo — FROM-scratch safe), `?mode=ro` to read and
foreign keys on to write, as DX_DFIR opens its `.registry.db`.

**The Go shared module** — [`../go/l1physical`](../go/l1physical), import path
`github.com/Get-Sybers/Byakugan/go/l1physical`. What makes the table (`schema.sql`) and the type of a row (`spindle.go`) are
generated from the data model, and the module carries the mechanics:

| call | what |
| --- | --- |
| `Open(path)` / `OpenRead(path)` | open-or-create read-write / existing read-only |
| `Register(Spindle)` | per-asset upsert, keyed `(case_id, asset_id)` |
| `Lookup(caseID, assetID)` / `Get(Spindle)` | read one row |
| `Rows(caseID)` | read every row of a case, which is what `byakugan-l1physical spindles` prints |
| `Stamp(rec, Spindle)` | fill-only stamp of `host_id`/`disk_serial`/`volume_guid`/`image_sha256` |
| `AssetID` / `CleanName` | the flat-leaf key and its name-rung cleaner |
| `Path(caseDir)` / `FileName` | the dot-prefixed per-case path |

It is its **own** Go module (own `go.mod`/`go.sum`) so pulling the SQLite
dependency never touches the deliberately stdlib-only engine at `go/`;
consumers (DX, both engines) import it directly.

**The read path.** `byakugan-l1physical` opens the registry read-only, and the
cross-source stage starts it when a case has one. It is a module of its own because
it reads SQLite, and the engine's module uses the Go standard library only. The
engine has the names of the file and of its columns from the data model, too
(`go/internal/registry`).

## Scope & boundary

- **Physical-identity role only**: `gohost` `host.id` + the gomount
  disk/volume/image. The uid/gid/network enrichment stays per-item JSONL.
- **Forward-only** schema (`PRAGMA user_version`); no backfiller — re-process. A table
  that is not the one of the last release needs the next version, and CI says so
  ([the rules](../SSOT/model/README.md#versions)).
- What uses the module is in other repositories and is not built yet: DX_DFIR's
  convergence of its collection registry, the registration by godaemonhunter and
  gowindowlicker, and gopinfo's hook. That is the rest of
  [#136](https://github.com/Get-Sybers/Byakugan/issues/136). See
  [Architecture.md](Architecture.md) for where this sits in the engine.
