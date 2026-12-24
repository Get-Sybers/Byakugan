"""Record the Go native-identifier extractor's parity vectors from the Python one.

    python tests/gen_go_nativeids_vectors.py          # write the vectors
    python tests/gen_go_nativeids_vectors.py --check  # exit 1 if they have drifted

go/internal/nativeids is the Go port of byakugan/native_ids.py. The vectors
this writes (go/internal/nativeids/testdata/nativeids_vectors.json) hold, for
each call, what the Python function returns. `go test` replays them, and
tests/test_go_nativeids.py holds them in step with the Python module for as
long as it exists.

A version-1 GUID's embedded time decides whether its node is read as a MAC,
against the current time. Every GUID here is years away from that boundary, so
the vectors do not depend on the day they are recorded.
"""
from __future__ import annotations

import json
import os
import sys

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import native_ids  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "nativeids", "testdata", "nativeids_vectors.json")

_GREGORIAN = 12219292800
_Y1995, _Y2012, _Y2200 = 788918400, 1325376000, 7258118400
_VOL_A = "09931f21-0000-4000-8000-0123456789ab"
_VOL_B = "ABCDEF01-2345-6789-ABCD-EF0123456789"


def v1(unix: int, node: str, variant: str = "8") -> str:
    """A version-1 GUID that embeds the time `unix` and the node `node`."""
    ticks = (unix + _GREGORIAN) * 10_000_000
    h = f"{ticks:015x}"
    return f"{h[7:15]}-{h[3:7]}-1{h[0:3]}-{variant}0b4-{node}"


def _wellknown_node() -> str:
    return sorted(native_ids.wellknown_nodes())[0]


def _usb(sep: str, serial: str, tail: str = "&0", descriptor: str = "Disk&Ven_SanDisk&Prod_Extreme&Rev_0001") -> str:
    return f"USBSTOR{sep}{descriptor}{sep}{serial}{tail}"


def _calls() -> list[tuple[str, object]]:
    host = v1(_Y2012, "001122334455")
    known = _wellknown_node()
    return [
        # volume GUIDs: only inside a Volume{...} token
        ("volume_guids", {"path": f"\\\\?\\Volume{{{_VOL_A}}}\\Users", "other": f"\\\\?\\Volume{{{_VOL_B}}}\\"}),
        ("volume_guids", {"a": f"volume{{{_VOL_B}}}", "b": f"VOLUME{{{_VOL_B.lower()}}}", "c": f"Volume{{{_VOL_A}}}"}),
        ("volume_guids", f"raw text \\\\?\\Volume{{{_VOL_A}}}\\ and Volume{{{_VOL_A.upper()}}}"),
        ("volume_guids", {"clsid": "{" + _VOL_A + "}", "bare": _VOL_A, "short": "Volume{09931f21-0000}"}),
        ("volume_guids", [f"Volume{{{_VOL_A}}}", {"deep": [f"Volume{{{_VOL_B}}}"]}]),
        ("volume_guids", None),
        ("volume_guids", {}),
        ("volume_guids", 42),
        ("volume_guids", ""),
        # canonical: a stored volume_guid is checked before it is a join key
        ("canonical", _VOL_A), ("canonical", "{" + _VOL_B + "}"), ("canonical", f"  {_VOL_B}\n"),
        ("canonical", "{" + _VOL_A), ("canonical", _VOL_A + "}"), ("canonical", f"Volume{{{_VOL_A}}}"),
        ("canonical", _VOL_A[:-1]), ("canonical", _VOL_A + "0"), ("canonical", ""), ("canonical", None),
        ("canonical", 12345), ("canonical", f"{_VOL_A}\n{_VOL_A}"),
        # MAC addresses: literals first, then host-minted version-1 GUID nodes
        ("mac_addresses", {"gw": "00:11:22:33:44:55", "nic": "AA-BB-CC-DD-EE-F0", "mixed": "02:11-22:33-44:5a"}),
        ("mac_addresses", {"group": "01:00:5e:00:00:01", "null": "00:00:00:00:00:00", "odd": "0f:11:22:33:44:55"}),
        ("mac_addresses", "seven pairs 00:11:22:33:44:55:66 and glued a00:11:22:33:44:55 and 00:11:22:33:44:55z"),
        ("mac_addresses", {"same": ["00:11:22:33:44:55", "00-11-22-33-44-55", "00:11:22:33:44:55"]}),
        ("mac_addresses", {"droid": host, "literal": "0a:0b:0c:0d:0e:0f"}),
        ("mac_addresses", {"old": v1(_Y1995, "001122334455"), "future": v1(_Y2200, "001122334455")}),
        ("mac_addresses", {"multicast": v1(_Y2012, "011122334455"), "ole": v1(_Y2012, "000000000046")}),
        ("mac_addresses", {"wellknown": v1(_Y2012, known), "literal": ":".join(known[i:i + 2] for i in range(0, 12, 2))}),
        ("mac_addresses", {"v4": "0a0b0c0d-1111-4111-8111-001122334455", "ncs": v1(_Y2012, "001122334455", "7")}),
        ("mac_addresses", {"upper": host.upper(), "braced": "{" + v1(_Y2012, "0a1b2c3d4e5f", "b") + "}"}),
        ("mac_addresses", f"{host} {host} 00:11:22:33:44:55"),
        ("mac_addresses", None), ("mac_addresses", {}), ("mac_addresses", "no mac here"),
        # the time a version-1 GUID embeds
        ("v1_guid_time", host), ("v1_guid_time", v1(_Y1995, "001122334455")),
        ("v1_guid_time", v1(_Y2200, "0a1b2c3d4e5f")), ("v1_guid_time", "  " + host + "\n"),
        ("v1_guid_time", "0a0b0c0d-1111-4111-8111-001122334455"), ("v1_guid_time", "not a guid"),
        ("v1_guid_time", None), ("v1_guid_time", 7), ("v1_guid_time", "ffffffff-ffff-1fff-8000-000000000000"),
        ("v1_guid_time", "00000000-0000-1000-8000-000000000000"),
        ("mac_from_v1_guid", host), ("mac_from_v1_guid", host.upper()),
        ("mac_from_v1_guid", v1(_Y1995, "001122334455")), ("mac_from_v1_guid", v1(_Y2200, "001122334455")),
        ("mac_from_v1_guid", v1(_Y2012, "011122334455")), ("mac_from_v1_guid", v1(_Y2012, known)),
        ("mac_from_v1_guid", "00:11:22:33:44:55"), ("mac_from_v1_guid", None), ("mac_from_v1_guid", ""),
        # as_mac: a stored mac_address is checked before it is a join key
        ("as_mac", "00:11:22:33:44:55"), ("as_mac", "AA-BB-CC-DD-EE-F0"), ("as_mac", " 0A:0b:0C:0d:0E:0f "),
        ("as_mac", "01:00:5e:00:00:01"), ("as_mac", "00:00:00:00:00:00"), ("as_mac", "00:11:22:33:44:5"),
        ("as_mac", "00:11:22:33:44:55:66"), ("as_mac", "001122334455"), ("as_mac", "00.11.22.33.44.55"),
        ("as_mac", ":".join(known[i:i + 2] for i in range(0, 12, 2))), ("as_mac", None), ("as_mac", ""),
        ("as_mac", 1122334455),
        # USB device serials: the USBSTOR instance id, three renderings
        ("device_serials", {"key": _usb("\\", "AA010215170355310594")}),
        ("device_serials", {"setupapi": "_??_" + _usb("#", "AA010603160707470215") + "#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"}),
        ("device_serials", {"amcache": _usb("/", "aa010215170355310594").lower()}),
        ("device_serials", _usb("\\", "AA0102", tail="&0") + " then " + _usb("\\", "bb0304") + " then " + _usb("#", "aa0102")),
        ("device_serials", {"minted": _usb("\\", "7&1e8dc766", tail="&0&0"), "tail": _usb("\\", "AB12", tail="&01")}),
        ("device_serials", {"short": _usb("\\", "AB1"), "no_ven": "USBSTOR\\Disk&Prod_Extreme\\AA0102&0",
                            "usb": "usb/vid_0781&pid_5581/AA0102&0", "no_suffix": _usb("\\", "AA0102", tail="")}),
        ("device_serials", {"retry": "USBSTOR\\Disk&Ven_A\\AAAA&0&0 USBSTOR#Disk&Ven_B#CCCC&0"}),
        ("device_serials", {"ends": _usb("\\", "DDDD") + "#", "amp": _usb("\\", "EEEE") + "&"}),
        ("device_serials", {"many_seps": "USBSTOR\\\\##Disk&ven_x&Prod_y//FFFF1&0"}),
        ("device_serials", None), ("device_serials", {}), ("device_serials", "USBSTOR"),
        # as_serial: a stored device_serial is checked before it is a join key
        ("as_serial", "aa0102"), ("as_serial", " AB12 "), ("as_serial", "abc"), ("as_serial", "AB-12"),
        ("as_serial", "AA0102&0"), ("as_serial", _usb("\\", "AA0102")), ("as_serial", None), ("as_serial", ""),
        ("as_serial", 123456), ("as_serial", "abcd"),
    ]


def build() -> dict:
    """Every call with what the Python module returns for it."""
    doc: dict = {"generated_by": "python tests/gen_go_nativeids_vectors.py",
                 "v1_time_floor": native_ids.V1_TIME_FLOOR, "v1_time_skew": native_ids.V1_TIME_SKEW,
                 "wellknown_nodes": len(native_ids.wellknown_nodes()), "calls": []}
    for fn, arg in _calls():
        doc["calls"].append({"fn": fn, "arg": arg, "want": json.dumps(getattr(native_ids, fn)(arg))})
    return doc


def render() -> str:
    return json.dumps(build(), indent=1) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    text = render()
    if "--check" in argv:
        try:
            with open(VECTORS, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != text:
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/native_ids.py: "
                  "run python tests/gen_go_nativeids_vectors.py")
            return 1
        print("go nativeids vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
