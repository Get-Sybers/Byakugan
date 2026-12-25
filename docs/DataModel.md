# Data model

Two models and a relationship catalogue, all reconstructed **live from the
pinned sources** — the CAR submodule and the vendored ATT&CK data-sources file —
never hand-edited copies, so nothing can drift from upstream.

## CAR — 13 objects

The canonical MITRE CAR model: `authentication, driver, email, file, flow, http,
module, process, registry, service, socket, thread, user_session`. Reconstructed
by `carmodel.load()` from `SSOT/model/sources/car/data_model/*.yaml` (the pinned
[mitre-attack/car](https://github.com/mitre-attack/car) fork). CAR is the source
of **scalar fields** — the row shape of every object `store.CarStore` holds
(and every `car_<object>.jsonl` line materialises).

## Superset — CAR + ATT&CK data-sources

CAR has no principal/host/volume object and no relationship model. The
[ATT&CK data-sources](https://github.com/mitre-attack/attack-datasources) model
supplies them, so `build_data_model.build_superset()` merges the two (from the
vendored, frozen `SSOT/model/sources/attack-datasources/attack_data_sources_objects.yaml`
— upstream is archived, and the pin rides in the file's own header):

- the 13 CAR objects (kept verbatim — the only source of scalar fields), **plus**
- the ATT&CK data-source objects CAR lacks (`user_account`, `group`, `volume`,
  `logon_session`→`user_session`, …), whose **actions come from ATT&CK data
  components** (scalar fields are added as events are mapped to them).

**Never a replace, always a superset** — ATT&CK data-sources carry no scalar
fields (they describe an object as relationships to *other objects*), so replacing
CAR would lose the object model's own columns.

## Relationships — the cascade vocabulary

ATT&CK models an object as a graph: each data component carries
`source → relationship → target` edges between data elements (mostly object
references). `build_superset()` emits this catalogue (~243 edge-types) — the
proven-relationship vocabulary. The cascade's own edges (owning-process, parent,
auth↔session by LUID, file→process by image path, thread injection) are typed
instances of it: `cascade_relationships.yml` maps each cascade edge to a verb, and
a test enforces every verb exists in the reconstructed ATT&CK catalogue. The
relationship *instances* land in `SupersetStore.relationships`, exported as
`car_relationships.jsonl` — a timestamped timeline (see
[Architecture.md](Architecture.md)).

## Regenerating / inspecting

The objects, their fields and actions, and the row header are written in the
schema (`SSOT/model/byakugan.yaml`), and what the engine and the loader use is
generated from it (`python -m SSOT.utils.generator.build`). The superset and
the readable relationship model under `SSOT/model/` are still snapshots
generated from the pinned sources (`python -m SSOT.utils.generator.snapshots`), never
hand-edited. To export the upstream models for inspection:

```sh
git submodule update --init SSOT/model/sources/car
python -m SSOT.utils.generator.build_data_model --write out/
```

A refresh of the upstream model is a **submodule-pin bump** (CAR) or a refresh
of the vendored file with its header pin (ATT&CK data sources), then
`python -m SSOT.utils.generator.snapshots`. If the bump changes an object, a field or an
action, `tests/test_schema.py` fails until the schema takes the change.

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
