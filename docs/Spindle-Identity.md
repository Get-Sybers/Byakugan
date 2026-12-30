# Spindle — the row-identity registry

A row of a disk image comes without an id: no sensor gave it one. The engine
makes its guid from what the record says about itself, so that two tools that
read the same record of the same image give it the same guid. *Which* fields
those are is a rule, and the rules are data:
[`SSOT/model/spindle/spindle.yml`](../SSOT/model/spindle/spindle.yml), the
row-identity registry. It is written by hand and is the only place that says so.

- **The schema says what an entry is made of**
  (`SSOT/model/spindle/registry.yaml`, LinkML).
- **The build holds the registry to it** and to the CAR model, makes every guid
  in it again, and writes what the engine embeds
  (`python -m SSOT.utils.generator.build`,
  `go/internal/authoring/identity.json`).
- **A map names its entry** (`Guid: GuidSpindle("<name>")` in
  `go/internal/authoring/maps_*.go`) and never spells the fields itself.
  `python -m SSOT.utils.generator.spindle` holds the maps and the registry
  together: an entry reads what its map emits, for the object that map makes,
  and none is unused.

The engine's part is `go/internal/spindle` and `go/internal/ids`.

## The recipe

`SSOT/utils/generator/ids.py`, and the same in `go/internal/ids`. It is the way
STIX 2.1 (section 2.9) makes an id from content:

```text
guid = uuid5(SPINDLE_NS, canonical_json({"_obj": <car_object>, "_v": <version>,
                                         <name>: <value>, ...}))
```

The identity key is the CAR object, the entry's identity-key **version**
and the record's own stable-identity fields keyed **by name**: the names
give domain separation (a `file_reference` and a `usn` with the same value
never collide, nor do two objects); the version re-mints every guid of an
entry when what identifies its rows changes; values contribute in their
string rendering. The source, parser and artefact name are **never** in
the key — that is what must stay invariant so two tools parsing the same
image mint the same guid for the same record. The identity names (+
version) are therefore the cross-tool contract: a second tool's map over
the same artefact reuses the entry. What a real multi-tool corpus must
still confirm is `docs/to-be-validated/spindle_identity.yml`.

The namespaces are written once, in
[`SSOT/model/spindle/namespaces.yml`](../SSOT/model/spindle/namespaces.yml):
`SPINDLE_NS` and the project's `CAR_NS` above it, the one STIX gives, and those of
the catalogue and of the exchange. Every id that was ever written depends on one,
so none of them changes. The build makes each from its parent and its seed, and
fails when the result is not what is written.

## Identity value sources

Sources are paths on the **normalized** event: a CAR field of the object
(its canonical value — the prefix-stripped path, the cleaned URL), the
row's `timestamp`, the `owning_pid` enrich input, or `native.<key>` (a
kept/extracted native) — the same path convention `relationships.yml`
`derived` uses. An entry is named by its map key, or `<map>/<variant>` where one
map's variants are different artefacts.

Per entry: the `object`, the `kind`, the `version`, the ordered `identity`
(`<name>: <source>`), what it is `validated_against` (the tools whose maps were
shown to render a byte-identical key on a real record — `[plaso]` until a second
tool's map exists: cross-run within the tool is what is validated today), what it
is `stable_across` (in words), and the `golden` sample.

The kind says what it means when two rows have the same guid. A `record` key is a
number the system gave the record: the rows are the same record. An `entity` key
is what the record says of a thing: the rows are about the same thing.

The event time is part of the identity wherever one entity has several
same-action events (a prefetch's eight last-run times, a key's successive
snapshots, an `$MFT` entry's `$SI` and `$FN` times): distinct events never
collapse, true duplicates (the same record parsed twice) do. A row that
asserts **no** event (its map gives no time, `Ts: nil` — a PE's compile stamp,
an amcache Link Time) is an *entity* record: the artefact's entity key with no time, so
rows differing only in native stamps share it (`kind: entity`).

A row whose identity is not complete, because a component is blank, gets its
place in its source instead (`positional`: `SourceImage` and `RecordId`). That is
the same in every run over the source, and says nothing about another one.

## What a minted row carries

It is a row like any other, with three more keys in `native`. They are notes of
the engine, and the schema has them with all its others
([Objects.md](datamodel/Objects.md#what-the-engine-adds-to-native)):

| key | what it is |
| --- | --- |
| `spindle_key` | the identity key: `_obj`, `_v`, then the names of the entry in their order, every value as text |
| `spindle_scope` | `intrinsic`, or `positional` when the identity was not complete |
| `spindle_ref` | the raw `SourceImage` and `RecordId` the row came from, on every minted row, outside the key |

So a guid can be made again from the row itself: it is
`ids.guid_of(native.spindle_key)`. The object and the version in the key are the
row's object and the entry's version. The host is not part of the guid: whoever
compares rows does it per host. Nor is the action: the events of one entity share
its guid, and the fold tells them apart by the action (`dedupe.key` in
`relationships.yml`). `tests/spindle_rows.py` holds the rows of real builds to all
of this.

## Ids that a sensor or a tool gave

A Sysmon `ProcessGuid`, a Zeek `uid`, a log's own record number: the engine takes
such an id as it is, and never wraps it. The registry declares each form
(`external`), with a sample. Every guid of a map that does not come from the
registry has exactly one of them, so no mapped row is without a guid. A form with
`carried_by` comes in with a producer's rows, a memory image's from Anamnesis, and
no map here makes it.

## Equality across sources

Two rows of two sources are the same row only when the case, the host, the
object and the guid are exactly equal, and then only when both are `intrinsic`
with the same `_v`. A `positional` row is never held to be the same as another. An
id a sensor or a tool gave is compared as it is. The case is the directory the
cross-source stage is given (`byakugan-parse crosssource <case-dir>`): every
source's tree under it. The engine's rule is
`EquatableAcrossSources` in `go/internal/spindle`.

## Golden samples

Every entry has one row, and the guid it gets (`golden`): the identity values as
they stand on the normalized event, from a real record where there is one
(`source: real`), or made up in its shape (`source: synthetic`). The guid is
written down, and not worked out: the build makes it again and fails when it
differs, and the Go tests replay every sample from the IR. The recipe has a
vector of its own, one input and its canonical JSON, with the namespaces.

## Changing an entry: the change protocol

What identifies the rows of an entry changes **only** with its `version`, because
stores hold rows with the guid it gives today:

1. Edit the entry in `spindle.yml` and raise its `version`.
2. Write the new guid beside its sample. `python -m SSOT.utils.generator.build`
   says which one the recipe gives now.
3. `make regen`, and commit what it changes.
4. Rebuild the stores (`--batch --force`): every guid of that entry is a new one.

The build refuses a guid that changes while its version does not, against the
engine's copy, and any change of the recipe or of a namespace, which would change
every guid at once.
