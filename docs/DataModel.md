# Data model

Byakugan's model is 13 objects, the relationships between them, and the small
header that every row has. It is written once, as a LinkML schema and the data
beside it ([SSOT/model/README.md](../SSOT/model/README.md)), and what the
engine, the loader and the tools use is generated from that. It began as two of
MITRE's models, CAR and ATT&CK's data sources, which are pinned under
`SSOT/model/sources/` and never edited.

It has seven layers, from what a kind of evidence is to what identifies a row, and
[one page](datamodel/Layers.md) shows them all, with what is in each.

## The 13 objects

They are the objects of MITRE's CAR: `authentication, driver, email, file, flow,
http, module, process, registry, service, socket, thread, user_session`. Each is
a module of the schema, `SSOT/model/car/objects/<object>.yaml`. The **fields** are
CAR's: they are the columns of a row, and of every line of `car_<object>.jsonl`.
The actions are those of CAR and of ATT&CK together.
[Every field of every object](datamodel/Objects.md) is on one page, with where it goes
in Elasticsearch and in STIX.

## Superset: CAR and ATT&CK's data sources

CAR has no principal, host or volume object, and no relationships.
[ATT&CK's data sources](https://github.com/mitre-attack/attack-datasources) have
both, so `build_data_model.build_superset()` puts the two together, from the
pinned files (ATT&CK's is a copy,
`SSOT/model/sources/attack-datasources/attack_data_sources_objects.yaml`:
upstream is archived, and the commit is in the file's own header):

- the 13 CAR objects, kept as they are, the only source of fields, **plus**
- the objects only ATT&CK has (`user_account`, `group`, `volume`, ...), whose
  **actions come from ATT&CK's data components**. They have no fields.

**Never a replace, always a superset**: ATT&CK's data sources describe an object
by its relationships to *other objects* and give it no fields, so replacing CAR
would lose the columns of every row.

All 38 objects and ATT&CK's 243 relationships are on
[one page](authoritative-sources/Superset.md).

## Relationships

ATT&CK models an object as a graph: each data component has
`source → relationship → target` edges between data elements, which are mostly
objects. Byakugan's own relationships (owning process, parent, a logon and its
session by LUID, a file and the process that ran it by image path, thread
injection) take their verbs from there. `cascade_relationships.yml` has the verb
of each edge, the verbs are a closed list in the schema, and a test holds that
list to ATT&CK's.

[Every relationship the engine can write](datamodel/Relationships.md) is on one
page, with its verb, the facts it carries, and whether ATT&CK has it between the
same two things. The relationships of a case are written to
`car_relationships.jsonl`, in order of time (see [Architecture.md](Architecture.md)).

## Regenerating and inspecting

`python -m SSOT.utils.generator.build` writes what the engine and the loader use,
and `make regen` runs every generator, the pages among them. To export MITRE's
models for a look:

```sh
git submodule update --init SSOT/model/sources/car
python -m SSOT.utils.generator.build_data_model --write out/
```

A refresh of MITRE's files is a **submodule-pin bump** (CAR) or a new copy with
its commit in the header (ATT&CK's data sources), then `make regen`. If it
changes an object, a field or an action, `tests/test_schema.py` fails until the
schema takes the change.

## One kind of value for each column

MITRE's model gives its fields no types, and sources differ: a Sysmon record has
a process id as `"100"`, a Security record as `"0x64"`, a memory image as `100`.
The schema gives each field one kind of value, its `range`: text unless it says
otherwise, a whole number (signed, 64 bits), a truth value, or a list of texts.
The engine converts every value to it where it makes a row, whatever the source
(`go/internal/kinds`), so whoever reads a row meets one kind. An address is text:
a kernel's does not fit in a signed 64-bit number.

A value that is not of the kind however it is read, such as `"N/A"` for a
process id, leaves its column empty and is kept as it was in
`native.unconverted`, by column. A row's identity is made before the conversion,
from what the source wrote, so no `guid` depends on it.

Sources differ in how they write a text too. Sysmon has a hash in capital letters and
Plaso in small ones, Plaso writes `HKEY_LOCAL_MACHINE` and Sysmon `HKLM`, RECmd
`RegSz` where others write `REG_SZ`. A field whose values have one form names it as its
`range`, and the engine writes them so in the same step. The forms are in one place,
[`SSOT/model/car/types.yaml`](../SSOT/model/car/types.yaml): hashes, addresses, SIDs,
logon ids, MAC addresses, volume ids and device serials, registry keys, hives and value
types, names in the DNS, protocols, address families, file extensions, integrity levels
and the direction of a flow. The Elastic loader, the STIX export and the import of
indicators go by the same file.

## The stored header

The stored header (`SSOT/model/car/header.yaml`, from which the engine's is
generated) is deliberately minimal
and MITRE-faithful: event metadata (`timestamp`, `car_action`), the row
identity (`guid` — also the MITRE process guid), enrichment confidence
(`link_confidence`) and provenance — everything else is a MITRE field of
the object. Two rules keep it honest:

- **No phantom/duplicate columns.** `parent_guid` is a MITRE field of
  `process` only, so it flows as a process column and never appears as a
  null column on other objects; `parent_pid`/`owning_pid` are not MITRE
  fields — they are transient enrichment inputs read off the in-memory
  event, and the canonical parent/owner pid already lives in the object's
  own `ppid`/`pid`.
- **Non-MITRE additions earn a header column only as cross-source join
  keys the model lacks**, nullable, filled by enrich from the in-memory
  `_native` blob before it is serialised into the `native` column:
  - `owning_guid` — the definitive link from a spoke to its owning process;
  - `volume_guid` (B1) — the globally-unique volume identity
    (`\\?\Volume{GUID}`), the strongest cross-source key on a disk image
    (USN ↔ evtx ↔ registry ↔ mount table ↔ cloud-sync);
  - `mac_address` (B3) — a hardware MAC, literal or recovered from the
    node of a version-1 (time+MAC) GUID, a device-linkage join key;
  - `device_serial` (B3) — the USB iSerialNumber from a USBSTOR
    device-instance path, the physical-device key tying USBSTOR ↔
    setupapi ↔ DeviceClasses ↔ MountedDevices ↔ EMDMgmt to one stick.
