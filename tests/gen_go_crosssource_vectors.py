"""Record the Go crosssource package's parity vectors from the Python stage.

    python tests/gen_go_crosssource_vectors.py          # write the vectors
    python tests/gen_go_crosssource_vectors.py --check  # exit 1 if they have drifted

go/internal/crosssource is the Go port of byakugan/crosssource.py, with the
read side of byakugan/l1physical.py and spindle.equatable_across_sources.
The vectors this writes (go/internal/crosssource/testdata/crosssource_vectors.json)
hold what the Python modules answer for:

- whole cases, written as the store writes them, with and without a registry:
  the convergences, line for line, and the summary, or the kind of error;
- which rows may be equated across sources;
- how a registry's rows are reconciled into machines, and which machine a row
  is scoped to.

`go test` replays them, and tests/test_go_crosssource.py holds them in step
with the Python modules for as long as they exist.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
for _p in (_REPO, os.path.dirname(os.path.abspath(__file__))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from byakugan import crosssource, ids, l1physical, spindle, store  # noqa: E402
from port_trees import jsonl, write_tree  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "crosssource", "testdata", "crosssource_vectors.json")

MACHINE = "8b9b9f31-6016-4b10-83ef-324b62a37898"
OTHER = "11111111-2222-4333-8444-555555555555"
VOLUME = "09931f21-7faf-44a9-81d8-1e73c14b9eaf"
# a version-1 GUID minted in 2015 on the NIC 00:1b:21:3c:9d:f8
DROID = "5f3ce2b0-9d4a-11e5-8c1b-001b213c9df8"
TS = "2026-01-01T00:00:00Z"


def proc(guid, host="WIN10", **kw) -> dict:
    return {"car_object": "process", "car_action": "create", "guid": guid, "source_host": host, "timestamp": TS, **kw}


def row(obj, action, guid, host, native=None, **kw) -> dict:
    return {"car_object": obj, "car_action": action, "guid": guid, "source_host": host, "timestamp": TS,
            "_native": native or {}, **kw}


def packaged_file(host, **kw) -> dict:
    """A row minted from its own content: the identity every install of one
    package shares, the same path with the same packaged time."""
    key = {"_obj": "file", "_v": 1, "file_path": "/usr/bin/ls", "event_time": "2019-02-28T15:30:31+00:00"}
    return {"car_object": "file", "car_action": "modify", "guid": ids.guid_of(key), "source_host": host,
            "timestamp": key["event_time"], "file_path": key["file_path"], "source_artefact": "l2t_filestat",
            "_native": {"spindle_key": key, "spindle_scope": "intrinsic"}, **kw}


def stored(sources: dict[str, list[dict]]) -> list[dict]:
    """The sources as trees the store writes, as entries."""
    entries = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, events in sources.items():
            d = os.path.join(tmp, name)
            os.makedirs(d)
            st = store.CarStore()
            st.insert_events(events)
            st.export_jsonl(d)
        for cur, _dirs, files in sorted(os.walk(tmp)):
            for f in sorted(files):
                with open(os.path.join(cur, f), encoding="utf-8", newline="") as fh:
                    entries.append({"file": os.path.relpath(os.path.join(cur, f), tmp), "text": fh.read()})
    return entries


def lines(path: str, *rows) -> dict:
    """Rows written as given, for shapes the store does not write."""
    return {"file": path, "text": jsonl(*rows)}


def lanes() -> dict[str, list[dict]]:
    """One machine, as three lanes name it."""
    return {"windowlicker_goevtx_WD-WX41A": [proc("log-1", host="WIN-1M3263ACE5D", exe="cmd.exe")],
            "l2t_DESKTOP-PM6C56D": [proc("pf-1", host="DESKTOP-PM6C56D", exe="CMD.EXE")],
            "godfir_toolz_lonewolf": [proc("srum-1", host="LONEWOLF", exe="cmd.exe")]}


def reg(asset_id, host_id=None, host_label=None, **kw) -> dict:
    return {"case_id": "lonewolf", "asset_id": asset_id, "host_id": host_id, "host_label": host_label,
            "disk_serial": None, "volume_guid": None, "image_sha256": None, "name": None,
            "registered_at": "2026-10-21T00:00:00Z", "updated_at": "2026-10-21T00:00:00Z", **kw}


def write_registry(path: str, rows: list[dict]) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(l1physical.render_ddl())
    names = [name for name, _decl, _purpose in l1physical.COLUMNS]
    for r in rows:
        conn.execute(f"INSERT INTO spindle ({', '.join(names)}) VALUES ({', '.join(':' + n for n in names)})", r)  # noqa: S608
    conn.commit()
    conn.close()


def _cases() -> list[tuple[str, list[dict], list[dict] | None]]:
    ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    usb = r"USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer\4C530001230302117183&0"
    pe = {"car_object": "file", "car_action": "create", "guid": "pe-1", "source_host": "", "timestamp": TS,
          "file_path": r"C:\x\evil.dll", "sha256_hash": "AA11", "md5_hash": "m1"}
    return [
        ("one binary in a log, in memory and on disk: a lead, with who gave each property",
         stored({"evtx": [proc("log-1", image_path=ps, exe=ps, command_line="powershell -enc SQBFAFgA",
                               sha256_hash="ABC123", user="WIN10\\jdh")],
                 "memory": [proc("mem-1", exe="powershell.exe", command_line="powershell -enc SQBFAFgA", pid=4242)],
                 "disk": [proc("pf-1", exe="POWERSHELL.EXE", command_line="powershell  -enc  other", pid="4242")]}), None),
        ("the same bytes, whatever object they came in on",
         stored({"disk": [pe], "log": [row("module", "load", "m-1", "HOST-A", sha256_hash="aa11", image_path=r"C:\y\evil.dll"),
                                       row("driver", "load", "d-1", "HOST-B", {"sha256_hash": "AA11"})],
                 "mem": [proc("p-1", host="HOST-C", sha1_hash="s1", md5_hash="M1"), proc("p-2", host="HOST-C", md5_hash="M1")],
                 "amcache": [{**pe, "guid": "pe-2", "sha256_hash": None, "sha1_hash": "S1"},
                             row("service", "create", "svc", "HOST-A", sha256_hash="AA11")]}), None),
        ("a volume, a NIC and a USB stick found in the native records",
         stored({"registry": [row("registry", "value_edit", "r-1", "PM6C56D", {"data": rf"\??\Volume{{{VOLUME}}}"}),
                              row("registry", "value_edit", "r-2", "PM6C56D", {"k": usb}),
                              row("registry", "value_edit", "r-3", "PM6C56D", {"gw": "00-1B-21-3C-9D-F8"})],
                 "usn": [row("file", "create", "f-1", "PM6C56D", {"path": rf"\\?\Volume{{{VOLUME.upper()}}}\x"}),
                         row("file", "create", "f-2", "OTHER", {"droid": "{" + DROID + "}"}),
                         row("file", "create", "f-3", "OTHER", {"k": usb.replace("USBSTOR\\", "USBSTOR#").lower()})],
                 "columns": [row("file", "create", "c-1", "", volume_guid="{" + VOLUME.upper() + "}"),
                             row("file", "create", "c-2", "", mac_address="00:1b:21:3c:9d:f8"),
                             row("file", "create", "c-3", "", device_serial="4c530001230302117183"),
                             row("file", "create", "c-4", "", volume_guid="not a guid", mac_address="00:00:00:00:00:00",
                                 device_serial="has spaces")]}), None),
        ("identities that are noise, and one source alone",
         stored({"a": [row("registry", "key_edit", "a-1", "HOST-A", {"key": r"CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}"}),
                       row("registry", "key_edit", "a-2", "HOST-A", {"key": r"CLSID\{0002DF01-0000-0000-C000-000000000046}"}),
                       row("file", "create", "a-3", "HOST-A", {"v": rf"Volume{{{VOLUME}}}"}),
                       row("file", "create", "a-4", "HOST-A", {"v": rf"Volume{{{VOLUME}}}"})],
                 "b": [row("registry", "key_edit", "b-1", "HOST-B", {"key": r"CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\x"}),
                       row("registry", "key_edit", "b-2", "HOST-B", {"key": r"CLSID\{0002DF01-0000-0000-C000-000000000046}"})]}), None),
        ("a lead never crosses machines, and a host that names none joins nothing",
         stored({"a": [proc("a-1", host="HOST-A", exe="cmd.exe"), proc("a-2", host="", exe="tool.exe"),
                       proc("a-3", host="-", exe="tool.exe"), proc("a-4", host="localhost", exe="tool.exe"),
                       proc("a-5", host="HOST-C", exe="C:/dir/"), proc("a-6", host="HOST-C", image_path="", exe="x.exe")],
                 "b": [proc("b-1", host="HOST-B", exe="cmd.exe"), proc("b-2", host=None, exe="tool.exe"),
                       proc("b-3", host="  ", exe="tool.exe"), proc("b-4", host="LOCALHOST.localdomain", exe="tool.exe"),
                       proc("b-5", host="HOST-C", exe="D:\\other\\"), proc("b-6", host="host-c", exe="X.EXE"),
                       proc("b-7", host="HOST-C", image_path="/bin/x.exe")]}), None),
        ("the same record parsed by two tools, on a machine that is named",
         stored({"plaso": [packaged_file("WEB01"), packaged_file("")], "second-tool": [packaged_file("WEB01"), packaged_file("-")],
                 "third": [packaged_file("WEB02"), packaged_file("WEB01", guid="another")],
                 "sensor": [row("flow", "start", "CxT1", "WEB01"), row("flow", "start", "CxT2", "WEB01"), row("flow", "start", "", "WEB01")],
                 "sensor-again": [row("flow", "start", "CxT1", "WEB01"), row("flow", "start", "CxT2", "web01"),
                                  row("flow", "start", None, "WEB01")]}), None),
        ("one group joined at two tiers is kept at the stronger",
         stored({"a": [proc("p", host="H", exe="x.exe", sha256_hash="F00D")], "b": [proc("p", host="H", exe="X.EXE", sha256_hash="f00d")],
                 "c": [proc("q", host="H", exe="x.exe")]}), None),
        ("sources that disagree keep every value",
         stored({"a": [proc("p", host="H", exe="x.exe", pid=1, user="alice", ppid="7")],
                 "b": [proc("p", host="H", exe="x.exe", pid="1", user="bob", ppid=7)],
                 "c": [proc("p", host="H", exe="x.exe", pid=2, user="alice", command_line="x.exe /s")],
                 "d": [proc("p", host="H", exe="x.exe", pid=2, user="carol", command_line="x.exe /s")]}), None),
        ("three names of one machine, and no registry", stored(lanes()), None),
        ("the registry reconciles the names of one machine", stored(lanes()),
         [reg("WD-WX41A", MACHINE, "WIN-1M3263ACE5D"), reg("vol-1", MACHINE, "DESKTOP-PM6C56D"), reg("hive-1", MACHINE, "lonewolf")]),
        ("a source is tied to its machine by the asset it is named after",
         stored({"windowlicker_goamcache_WD-WX41A": [proc("am-1", host="", exe="tool.exe")],
                 "windowlicker_goappcompat_WD-WX41A": [proc("shim-1", host="", exe="tool.exe")],
                 "windowlicker_goamcache_OTHER-DISK": [proc("am-2", host="", exe="tool.exe")],
                 "WX41A": [proc("am-3", host="", exe="tool.exe")], "goamcache_X_WD-WX41A": [proc("am-4", host="", exe="tool.exe")]}),
         [reg("WD-WX41A", MACHINE), reg("OTHER-DISK", OTHER), reg("WX41A", "third-machine"), reg("X_WD-WX41A", "fourth-machine")]),
        ("the stamp a parser put on the record needs no registry",
         stored({"a": [{**proc("a-1", host="WIN-1M3263ACE5D", exe="cmd.exe"), "_native": {"Host": {"MachineID": MACHINE.upper()}}}],
                 "b": [{**proc("b-1", host="", exe="cmd.exe"), "_native": {"Host": {"MachineID": f"  {MACHINE} "}}}],
                 "c": [{**proc("c-1", host="X", exe="cmd.exe"), "_native": {"Host": {"MachineID": ""}}}],
                 "d": [{**proc("d-1", host="X", exe="cmd.exe"), "_native": {"Host": "not a record"}}]}), None),
        ("a name two machines share names neither",
         stored({"s1": [proc("x", host="DESKTOP-ABC", exe="cmd.exe")], "s2": [proc("y", host="desktop-abc", exe="cmd.exe")]}),
         [reg("disk-1", "aaaa", "DESKTOP-ABC"), reg("disk-2", "bbbb", "DESKTOP-ABC")]),
        ("registry rows with no host id reconcile nothing", stored(lanes()),
         [reg("WD-WX41A", None, "WIN-1M3263ACE5D"), reg("vol-1", "", "DESKTOP-PM6C56D"), reg("x", "  ", "LONEWOLF")]),
        ("a case that is one source", stored({"only": [proc("p", exe="x.exe")]})[:0] + [
            {"file": "car_process.jsonl", "text": jsonl(proc("p", exe="x.exe"), proc("q", exe="x.exe"))}], None),
        ("sources at several depths, and two of the same name",
         [{"file": f"{d}/car_process.jsonl", "text": jsonl(proc(g, host="H", exe="x.exe", n=d))}
          for d, g in (("a/src", "p-1"), ("b/src", "p-2"), ("b/deep/er/other", "p-3"), (".hidden/h", "p-4"))], None),
        ("rows in shapes the store does not write",
         [lines("a/car_process.jsonl", {"guid": "no car_object", "source_host": "H", "exe": "x.exe"},
                {"car_object": "file", "guid": "another object's row", "source_host": "H", "sha256_hash": "AB"},
                {"car_object": "process", "guid": "p", "source_host": 7, "exe": "y.exe", "native": "text"},
                {"car_object": "process", "guid": "nan", "source_host": "H", "exe": "z.exe", "native": {"spindle_key": [1]}}),
          lines("b/car_process.jsonl", {"guid": "b-1", "source_host": "H", "exe": "X.EXE", "_source": "mine", "_row_index": 99},
                {"car_object": "process", "guid": "p", "source_host": 7.0, "exe": "Y.EXE"},
                {"car_object": "process", "guid": "q", "source_host": True, "exe": "Y.EXE"}),
          lines("b/car_file.jsonl", {"guid": "f", "source_host": "", "sha256_hash": "ab", "native": {"md5_hash": "zz"}}),
          {"file": "c/car_process.jsonl", "text": "\nnot json\n[1]\n" + jsonl({"guid": "c-1", "source_host": "h", "exe": "x.exe"})},
          {"dir": "empty"}, {"file": "notes/readme.txt", "text": "not a tree"}], None),
        ("nothing to converge", [{"dir": "empty"}], None),
    ]


def _error_cases() -> list[tuple[str, list[dict]]]:
    two = lambda a, b: [lines("a/car_process.jsonl", a), lines("b/car_process.jsonl", b)]   # noqa: E731
    return [
        ("an object that is a list", two({"car_object": ["process"], "guid": "p", "source_host": "H"}, proc("q"))),
        ("an object that is a record", two({"car_object": {"a": 1}, "guid": "p", "source_host": ""}, proc("q"))),
        ("a host that is a list", two({"guid": "p", "source_host": ["H"], "exe": "x.exe"}, proc("q", exe="x.exe"))),
        ("objects of unlike kinds in one group",
         two({"car_object": "file", "guid": "p", "source_host": "", "native": {"v": f"Volume{{{VOLUME}}}"}},
             {"car_object": 5, "guid": "q", "source_host": "", "native": {"v": f"Volume{{{VOLUME}}}"}})),
        ("a file that is not UTF-8", [{"file": "a/car_process.jsonl", "hex": b'{"guid": "\xff"}\n'.hex()}]),
    ]


def _equatable_rows() -> list[dict]:
    rows = [packaged_file("H"), packaged_file("H", guid=None), packaged_file("H", guid=""), packaged_file("H", guid=0),
            {"guid": "g"}, {"guid": "g", "_native": {}}, {"guid": "g", "native": {"x": 1}}, {"guid": "g", "_native": "text"},
            {"guid": "g", "_native": {"spindle_scope": "positional"}}, {"guid": "g", "_native": {"spindle_scope": "intrinsic"}},
            {"guid": "g", "_native": {"spindle_key": "text", "spindle_scope": "intrinsic"}},
            {"guid": "g", "_native": {}, "native": {"spindle_scope": "positional"}},
            {"guid": "g", "native": {"spindle_scope": "positional"}}]
    for name, e in spindle.identities().items():
        names = [f for f, _s, _m in spindle.identity_fields(e)]
        key = {"_obj": e["object"], "_v": e["version"], **{n: "x" for n in names}}
        base = {"car_object": e["object"], "guid": "g", "source_artefact": name.split("/")[0],
                "_native": {"spindle_key": key, "spindle_scope": e.get("scope", "intrinsic")}}
        rows.append(base)
        if name in ("l2t_filestat", "plaso_exec_winreg/amcache", "evtx_sysmon_process"):
            edits = [{"source_artefact": name}, {"source_artefact": name + "x"}, {"source_artefact": None}, {"car_object": "nothing"},
                     {"car_object": None}]
            keys = [{**key, "_v": e["version"] + 1}, {**key, "_v": float(e["version"])}, {**key, "_v": str(e["version"])},
                    {**key, "_v": None}, {k: v for k, v in key.items() if k != "_v"}, {**key, "extra": 1},
                    {k: v for k, v in key.items() if k != names[0]}, {k: v for k, v in key.items() if k != "_obj"},
                    {**key, "_obj": "other"}]
            rows += [{**base, **edit} for edit in edits]
            rows += [{**base, "_native": {"spindle_key": k, "spindle_scope": "intrinsic"}} for k in keys]
            rows += [{**base, "_native": {"spindle_key": key, "spindle_scope": s}} for s in ("positional", "Intrinsic", None, 1)]
            rows.append({**base, "_native": {"spindle_key": key}})
            rows.append({k: v for k, v in base.items() if k != "_native"} | {"native": base["_native"]})
    return rows


def _host_cases() -> list[dict]:
    registries = [
        [],
        [reg("WD-1", MACHINE, "WIN-A"), reg("vol-1", MACHINE.upper(), "win-a"), reg("hive", f" {MACHINE} ", " WIN-A "),
         reg("d2", OTHER, "-"), reg("d3", OTHER, ""), reg("d4", OTHER, None), reg("d5", None, "NOBODY"), reg("d6", "", "NOBODY-2"),
         reg("d7", OTHER, "Shared"), reg("d8", MACHINE, "SHARED"), reg("WD-1", "later-case", "LATE", case_id="zzz")],
        [reg("a", MACHINE, "H", volume_guid="{" + VOLUME.upper() + "}", disk_serial="wd-wx41a"),
         reg("b", MACHINE, "H", volume_guid=VOLUME, disk_serial="WD WX41A"), reg("c", MACHINE, "H", volume_guid="nope", disk_serial="S3R1AL"),
         reg("d", OTHER, "MiXeD-Case"), reg("e", "third", "caf\u00c9")],
    ]
    probes = [proc("p"), proc("p", host="WIN-A"), proc("p", host="win-a "), proc("p", host="shared"), proc("p", host="NOBODY"),
              proc("p", host=""), proc("p", host=None), proc("p", host="-"), proc("p", host="LocalHost"), proc("p", host=5),
              proc("p", host="H"), proc("p", host="mixed-CASE"), proc("p", host="CAF\u00e9"), proc("p", host="cafe"),
              {**proc("p", host="WIN-A"), "native": {"Host": {"MachineID": " ABC-def "}}},
              {**proc("p", host="WIN-A"), "native": {"Host": {"MachineID": 0}}},
              {**proc("p", host="WIN-A"), "native": {"Host": {"MachineID": 12}}},
              {**proc("p", host="WIN-A"), "native": {"Host": ["MachineID"]}},
              {**proc("p", host="X"), "_source": "WD-1"}, {**proc("p", host="X"), "_source": "lane_tool_WD-1"},
              {**proc("p", host="X"), "_source": "lane_toolWD-1"}, {**proc("p", host="X"), "_source": "lane_d2_hive"},
              {**proc("p", host="WIN-A"), "_source": "lane_d5"}, {**proc("p", host=""), "_source": None},
              {**proc("p", host="X"), "_source": "x_a"}, {**proc("p", host="X"), "_source": "f"}]
    out = []
    for rows in registries:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, l1physical.DB_FILE_NAME)
            write_registry(path, rows)
            conn = l1physical.connect(path)
            try:
                as_stored = l1physical.spindles(conn)
                groups = l1physical.reconcile_hosts(conn)
            finally:
                conn.close()
        scope = crosssource.HostScope(groups)
        out.append({"rows": as_stored,
                    "groups": [{"host_id": g["host_id"], "assets": g["assets"], "labels": sorted(g["labels"]),
                                "volume_guids": sorted(g["volume_guids"]), "disk_serials": sorted(g["disk_serials"])}
                               for g in groups.values()],
                    "scope": [{"row": r, "want": scope.of({"native": {}, **r})} for r in probes]})
    return out


def _converge(entries: list[dict], registry: list[dict] | None) -> tuple[list[dict], list[dict] | None]:
    with tempfile.TemporaryDirectory() as tmp:
        case = os.path.join(tmp, "case")
        os.makedirs(case)
        write_tree(case, entries)
        as_stored = None
        if registry is not None:
            write_registry(os.path.join(case, l1physical.DB_FILE_NAME), registry)
            conn = l1physical.connect(os.path.join(case, l1physical.DB_FILE_NAME))
            try:
                as_stored = l1physical.spindles(conn)
            finally:
                conn.close()
        return crosssource.converge(case), as_stored


def build() -> dict:
    """Every case with what the Python modules answer for it."""
    doc: dict = {"generated_by": "python tests/gen_go_crosssource_vectors.py", "cases": [], "error_cases": [],
                 "equatable": [{"row": r, "want": spindle.equatable_across_sources(r)} for r in _equatable_rows()],
                 "hosts": _host_cases()}
    for name, entries, registry in _cases():
        converged, as_stored = _converge(entries, registry)
        doc["cases"].append({"name": name, "entries": entries, "registry": as_stored,
                             "lines": [json.dumps(c, default=str) for c in converged],
                             "summary": crosssource.summary(converged)})
    for name, entries in _error_cases():
        try:
            _converge(entries, None)
        except Exception as exc:                                       # noqa: BLE001 - the kind is the vector
            doc["error_cases"].append({"name": name, "entries": entries, "raises": type(exc).__name__})
        else:
            raise AssertionError(f"{name}: the Python stage did not raise")
    return doc


def render() -> str:
    return json.dumps(build(), indent=1, ensure_ascii=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    rendered = render()
    if "--check" in argv:
        try:
            with open(VECTORS, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != rendered:
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/crosssource.py: "
                  "run python tests/gen_go_crosssource_vectors.py")
            return 1
        print("go crosssource vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
