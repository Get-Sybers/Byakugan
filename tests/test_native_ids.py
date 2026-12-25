r"""B1: the volume GUID lifted to a first-class join key.

The cross-source value hunt found the CAR guid columns hold only minted
synthetic ids, so the strongest real key on a disk image — the globally-unique
`\\?\Volume{GUID}` that ties USN ↔ evtx ↔ registry ↔ mount table ↔ cloud-sync —
survived only as text in `native`. `native_ids.volume_guids` is the one shared
extractor; `enrich` lifts it into the queryable `volume_guid` column.
"""
import json
import re

import pytest

from engine import carmodel, enrich, native_ids, store, write_events


def test_volume_guids_extracts_case_folds_dedupes():
    nat = {"path": r"\\?\Volume{09931F21-7FAF-44A9-81D8-1E73C14B9EAF}\x",
           "also": r"\??\Volume{09931f21-7faf-44a9-81d8-1e73c14b9eaf}"}
    # same volume in two cases -> one folded value
    assert native_ids.volume_guids(nat) == ["09931f21-7faf-44a9-81d8-1e73c14b9eaf"]


def test_volume_guids_accepts_str_dict_none():
    s = r"stuff \\?\Volume{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee} end"
    assert native_ids.volume_guids(s) == ["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"]
    assert native_ids.volume_guids(None) == []
    assert native_ids.volume_guids({}) == []


def test_volume_guids_ignores_bare_com_guids():
    # a bare {8-4-4-4-12} with no Volume{ token is COM/CLSID noise, never a key
    assert native_ids.volume_guids({"clsid": "f750e6c3-38ee-11d1-85e5-00c04fc295ee"}) == []


# --- MAC (B3) --------------------------------------------------------------- #

def test_mac_from_v1_guid_decodes_the_node():
    # real LoneWolf DLT / volume v1 GUIDs -> the originating NIC MAC (last 6 bytes)
    assert native_ids.mac_from_v1_guid("5c2307d9-3369-11e2-be70-001cc42df40b") \
        == "00:1c:c4:2d:f4:0b"
    assert native_ids.mac_from_v1_guid("{3869c27a-31b8-11e8-9b12-ecf4bb487fed}") \
        == "ec:f4:bb:48:7f:ed"


def test_mac_from_v1_guid_rejects_non_v1_and_synthetic_nodes():
    # a v4 (random) GUID is not a time+MAC GUID -> no node MAC
    assert native_ids.mac_from_v1_guid("f750e6c3-38ee-41d1-85e5-00c04fc295ee") is None
    # the OLE family and the RFC synthetic placeholder node are not MACs
    assert native_ids.mac_from_v1_guid("00000000-0000-11d0-c000-000000000046") is None
    assert native_ids.mac_from_v1_guid("5c2307d9-3369-11e2-be70-806e6f6e6963") is None
    # a node with the multicast/I-G bit set is an RFC-random id, not a NIC MAC
    assert native_ids.mac_from_v1_guid("5c2307d9-3369-11e2-be70-010000000000") is None
    assert native_ids.mac_from_v1_guid(None) is None


# F1 (docs/research/guid-sources.md): published constants are v1-shaped GUIDs
# whose node is a vendor machine's NIC, identical on every Windows install.
# Each is the UNMODIFIED GUID as it appears in evidence.
WELL_KNOWN_V1 = {
    "CatRoot subsystem (118k rows on LoneWolf)": "f750e6c3-38ee-11d1-85e5-00c04fc295ee",
    "My Computer CLSID": "{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
    "Default Domain Policy GPO": "{31B2F340-016D-11D2-945F-00C04FB984F9}",
    "ActiveX Cache Folder": "{88C6C381-2E85-11D0-94DE-444553540000}",
    "disk device interface class": "{53f56307-b6bf-11d0-94f2-00a0c91efb8b}",
}


@pytest.mark.parametrize("guid", WELL_KNOWN_V1.values(), ids=WELL_KNOWN_V1.keys())
def test_wellknown_v1_guid_yields_no_mac(guid):
    assert native_ids.mac_from_v1_guid(guid) is None
    assert native_ids.mac_addresses({"key_path": rf"HKLM\Software\Classes\CLSID\{guid}"}) == []


def test_v1_guid_time_decodes_the_embedded_clock():
    # 1998-06-11T20:46:04Z, the decode guid-sources.md validated by hand
    assert int(native_ids.v1_guid_time("31B2F340-016D-11D2-945F-00C04FB984F9")) == 897597964
    # the LoneWolf droid was minted 2012-11-20T23:23:58Z
    assert int(native_ids.v1_guid_time("5c2307d9-3369-11e2-be70-001cc42df40b")) == 1353453838
    for not_v1 in (None, "", "374de290-123f-4565-9164-39c4925e467b"):
        assert native_ids.v1_guid_time(not_v1) is None


def test_mac_from_v1_guid_needs_a_host_minted_time():
    node = "001cc42df40b"                       # a real NIC, absent from the well-known set
    assert node not in native_ids.wellknown_nodes()
    assert native_ids.mac_from_v1_guid(f"5c2307d9-3369-11e2-be70-{node}") == "00:1c:c4:2d:f4:0b"
    # 1997: before any Windows subsystem minted host-unique v1 ids
    assert native_ids.mac_from_v1_guid(f"f750e6c3-38ee-11d1-85e5-{node}") is None
    # a pre-standard GUID that only looks like v1 decodes to the year 1676
    assert native_ids.mac_from_v1_guid(f"20d04fe0-3aea-1069-a2d8-{node}") is None
    # a clock centuries ahead of the evidence
    assert native_ids.mac_from_v1_guid(f"5c2307d9-3369-1fff-be70-{node}") is None


def test_mac_from_v1_guid_needs_the_rfc_variant():
    # the fourth group opens with 8/9/a/b in an RFC 4122 GUID; anything else
    # lays its bytes out differently, so its tail is not a node
    assert native_ids.mac_from_v1_guid("5c2307d9-3369-11e2-be70-001cc42df40b") is not None
    for lead in "0347cdef":
        assert native_ids.mac_from_v1_guid(f"5c2307d9-3369-11e2-{lead}e70-001cc42df40b") is None


def test_literal_macs_are_held_to_the_same_gate():
    nat = {"null": "00:00:00:00:00:00", "broadcast": "ff:ff:ff:ff:ff:ff",
           "multicast": "01:00:5e:00:00:fb",
           "dial_up_adapter": "44-45-53-54-00-00",       # the node 64 well-known GUIDs bear
           "nic": "5C:8F:E0:2A:1C:68"}
    assert native_ids.mac_addresses(nat) == ["5c:8f:e0:2a:1c:68"]


def test_wellknown_node_set_is_a_pinned_generated_dataset():
    with open(native_ids._NODES_PATH, encoding="utf-8") as fh:
        doc = json.load(fh)
    assert doc["format"] == 1
    nodes = doc["nodes"]
    assert nodes == sorted(set(nodes)) and nodes
    assert all(re.fullmatch(r"[0-9a-f]{12}", n) for n in nodes)
    assert native_ids.wellknown_nodes() == frozenset(nodes)
    for src in doc["generated_from"]:
        assert re.fullmatch(r"[0-9a-f]{40}", src["commit"]) and src["licence"] == "MIT"
    assert doc["v1_guids"] <= doc["guids"]


def test_mac_addresses_gathers_literal_and_embedded():
    nat = {"gateway": "5C:8F:E0:2A:1C:68",                       # literal, upper, folds
           "droid": "5c2307d9-3369-11e2-be70-001cc42df40b",      # v1-GUID embedded
           "dup": "5c-8f-e0-2a-1c-68"}                           # same gw, hyphen form
    assert native_ids.mac_addresses(nat) == ["5c:8f:e0:2a:1c:68", "00:1c:c4:2d:f4:0b"]


def test_as_mac_validates_and_folds():
    assert native_ids.as_mac("00-1C-C4-2D-F4-0B") == "00:1c:c4:2d:f4:0b"
    for bad in (None, "", "00:1c:c4", "not-a-mac", "001cc42df40b"):
        assert native_ids.as_mac(bad) is None
    # well formed, but no hardware MAC: a store built before the F1 gate can
    # hold these in its mac_address column
    for bogus in ("08:00:2b:30:30:9d", "00:c0:4f:b9:84:f9", "ff:ff:ff:ff:ff:ff"):
        assert native_ids.as_mac(bogus) is None


def test_canonical_validates_and_folds():
    assert native_ids.canonical("09931F21-7FAF-44A9-81D8-1E73C14B9EAF") \
        == "09931f21-7faf-44a9-81d8-1e73c14b9eaf"
    assert native_ids.canonical("{09931f21-7faf-44a9-81d8-1e73c14b9eaf}") \
        == "09931f21-7faf-44a9-81d8-1e73c14b9eaf"
    # not a canonical GUID -> None (must not become a join key)
    for bad in (None, "", "not-a-guid", r"\\?\Volume{09931f21-7faf-44a9-81d8-1e73c14b9eaf}",
                "09931f21-7faf-44a9-81d8"):
        assert native_ids.canonical(bad) is None


def test_enrich_lifts_volume_guid_into_the_column():
    ev = {"car_object": "registry", "car_action": "value_edit", "guid": "r-1",
          "source_host": "PM6C56D", "timestamp": "2026-01-01T00:00:00Z",
          "_native": {"key_path": r"...\MountPoints2",
                      "data": r"\??\Volume{09931F21-7FAF-44A9-81D8-1E73C14B9EAF}"}}
    (out,) = enrich.enrich([ev])
    assert out["volume_guid"] == "09931f21-7faf-44a9-81d8-1e73c14b9eaf"  # folded into the column


def test_enrich_lifts_mac_from_a_v1_guid_into_the_column():
    ev = {"car_object": "file", "car_action": "create", "guid": "f-1",
          "source_host": "PM6C56D", "timestamp": "2026-01-01T00:00:00Z",
          "_native": {"data_type": "windows:lnk:link",
                      "droid_file_id": "5c2307d9-3369-11e2-be70-001cc42df40b"}}
    (out,) = enrich.enrich([ev])
    assert out["mac_address"] == "00:1c:c4:2d:f4:0b"   # decoded from the DLT droid node


def test_enrich_lifts_no_mac_from_a_wellknown_guid():
    ev = {"car_object": "registry", "car_action": "key_edit", "guid": "r-1",
          "source_host": "PM6C56D", "timestamp": "2026-01-01T00:00:00Z",
          "_native": {"key_path": r"HKLM\Software\Classes\CLSID"
                                  r"\{20D04FE0-3AEA-1069-A2D8-08002B30309D}"}}
    (out,) = enrich.enrich([ev])
    assert out.get("mac_address") is None


# --- USB device serial (B3) ------------------------------------------------- #

def test_device_serials_extracts_from_real_usbstor_shapes():
    # the three renderings the SAME SanDisk serial takes on real LoneWolf data:
    # a registry key path (\), a setupapi/WPDBUSENUM device-instance id (#), and
    # an Amcache InventoryDevicePnp key (/, lower-case). All fold to one UPPER
    # serial in first-seen order, de-duped.
    nat = {"key_path": r"...\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Extreme&Rev_0001\AA010215170355310594&0",
           "setupapi": r"_??_USBSTOR#Disk&Ven_SanDisk&Prod_Extreme&Rev_0001#AA010215170355310594&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}",
           "amcache": r"\Root\InventoryDevicePnp\usbstor/disk&ven_sandisk&prod_extreme&rev_0001/aa010215170355310594&0"}
    assert native_ids.device_serials(nat) == ["AA010215170355310594"]


def test_device_serials_accepts_str_and_gathers_two_units_in_order():
    s = (r"USBSTOR\Disk&Ven_SanDisk&Prod_Extreme&Rev_0001\AA010215170355310594&0 then "
         r"USBSTOR#Disk&Ven_SanDisk&Prod_Extreme&Rev_0001#AA010603160707470215&0#{x}")
    assert native_ids.device_serials(s) == ["AA010215170355310594", "AA010603160707470215"]
    assert native_ids.device_serials(None) == []
    assert native_ids.device_serials({}) == []


def test_device_serials_is_precision_gated():
    # a raw usb/vid_/pid_ PnP path has no Ven_ descriptor and no &0 suffix
    assert native_ids.device_serials(
        {"k": r"\Root\InventoryDevicePnp\usb/vid_0781&pid_5580/aa010215170355310594"}) == []
    # a Windows-MINTED instance id (embedded &, ends &0&0 — no hardware serial)
    assert native_ids.device_serials(
        {"k": r"USBSTOR\Disk&Ven_Generic&Prod_Flash&Rev_1.00\7&1e8dc766&0&0"}) == []
    # a bare alphanumeric string out of any USBSTOR context is never a serial
    assert native_ids.device_serials({"k": "AA010215170355310594"}) == []


def test_as_serial_validates_and_folds():
    assert native_ids.as_serial("aa010215170355310594") == "AA010215170355310594"
    assert native_ids.as_serial("AA010215170355310594") == "AA010215170355310594"
    # anything carrying a separator (a stray path, a GUID, a MAC) is rejected —
    # it must not be trusted as a device join key
    for bad in (None, "", "abc",
                r"USBSTOR\Disk&Ven_SanDisk&Prod_Extreme&Rev_0001\AA010215170355310594&0",
                "09931f21-7faf-44a9-81d8-1e73c14b9eaf", "00:1c:c4:2d:f4:0b"):
        assert native_ids.as_serial(bad) is None


def test_enrich_lifts_device_serial_into_the_column():
    ev = {"car_object": "registry", "car_action": "value_edit", "guid": "r-1",
          "source_host": "PM6C56D", "timestamp": "2026-01-01T00:00:00Z",
          "_native": {"key_path": r"...\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Extreme&Rev_0001"
                                  r"\AA010215170355310594&0"}}
    (out,) = enrich.enrich([ev])
    assert out["device_serial"] == "AA010215170355310594"   # lifted into the column


def _stored_columns(root) -> dict[str, list[str]]:
    """The columns of a row of each object, as the engine's store writes one."""
    rows = [{"car_object": obj, "car_action": carmodel.actions(obj)[0], "guid": f"{obj}-1"}
            for obj in carmodel.objects()]
    write_events(str(root), rows)
    return {obj: list(store.read_object_jsonl(str(root), obj)[0]) for obj in carmodel.objects()}


def test_device_serial_is_a_stored_column_on_every_object(tmp_path):
    for obj, columns in _stored_columns(tmp_path).items():
        assert "device_serial" in columns, obj


def test_volume_guid_is_a_stored_column_on_every_object(tmp_path):
    # the non-MITRE header addition must be a real column on all 13 objects
    stored = _stored_columns(tmp_path)
    assert len(stored) == 13
    for obj, columns in stored.items():
        assert "volume_guid" in columns, obj
