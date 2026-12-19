"""Tests for the gowindowlicker maps: gorb, goappcompat, goamcache and gole.

Every input record is what the tool itself writes: `gowindowlicker <tool>` was
run over the test artefact its own repository carries, and the record copied
here. The test artefacts are built by the tools' fixture generators, except
the shortcut, which is the real `.lnk` the golnk library ships. Only the
source paths are rewritten, to the shape a mounted image gives them.
"""
import json
import os

from byakugan import pipeline
from go_engine import go_events, go_normalize

_RB = {"SourceName": "/input/_Recycle.Bin/S-1-5-21-1-2-3-1001/_IQ3K5N7.docx", "FileType": "$I",
       "FileName": "C:\\Users\\analyst\\Documents\\quarterly-report.docx", "FileSize": 48213,
       "DeletedOn": "2024-03-01T12:00:00Z"}

_SHIM = {"ControlSet": 1, "CacheEntryPosition": 1,
         "Path": "SYSVOL\\Users\\analyst\\Downloads\\tool.exe",
         "LastModifiedTimeUTC": "2024-03-01T12:00:00Z",
         "SourceFile": "/input/Windows/System32/config/SYSTEM"}

_AMCACHE = {"FileKeyLastWriteTimestamp": "2024-03-01T12:00:00Z",
            "ProgramId": "0006a4b1e4d5f6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1",
            "SHA1": "3f786850e387550fdab836ed7e6dc881de23001b",
            "FullPath": "c:\\windows\\system32\\notepad.exe", "Name": "notepad.exe",
            "FileExtension": ".exe", "Publisher": "microsoft corporation",
            "Version": "10.0.19041.1", "BinaryType": "pe64_amd64", "Size": 201216}

_LNK = {"SourceFile": "/input/Users/IEUser/Desktop/sample.lnk",
        "SourceModified": "2018-10-26T15:02:11Z", "SourceAccessed": "2018-10-26T15:02:11Z",
        "TargetCreated": "2018-10-26T14:58:40.1516068Z",
        "TargetModified": "2018-10-26T14:58:40.1516068Z",
        "TargetAccessed": "2018-10-17T04:30:32Z", "FileSize": 67665152,
        "RelativePath": "..\\..\\..\\..\\..\\..\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
        "WorkingDirectory": "C:\\Users\\IEUser\\AppData\\Local\\Programs\\Microsoft VS Code",
        "LocalPath": "C:\\Users\\Parsia\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
        "HeaderFlags": "HasLinkInfo, HasLinkTargetIDList, HasRelativePath, HasWorkingDir, IsUnicode",
        "FileAttributes": "FILE_ATTRIBUTE_ARCHIVE"}


def test_gorb_record_is_a_file_deletion():
    ev = go_normalize("gorb", _RB)
    assert ev["car_object"] == "file" and ev["car_action"] == "delete"
    assert ev["timestamp"] == "2024-03-01T12:00:00Z"
    assert ev["file_path"] == "C:\\Users\\analyst\\Documents\\quarterly-report.docx"
    assert ev["file_name"] == "quarterly-report.docx" and ev["extension"] == "docx"
    assert ev["user"] == "analyst"                           # from the deleted file's own path
    assert ev["uid"] == "S-1-5-21-1-2-3-1001"                # the bin is named for its owner
    assert ev["guid"] == "file-" + _RB["SourceName"]
    assert ev["_native"]["FileSize"] == 48213
    # a raw mount keeps the "$"; the owner is read the same way
    raw = dict(_RB, SourceName="/mnt/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IQ3K5N7.docx")
    assert go_normalize("gorb", raw)["uid"] == "S-1-5-21-1-2-3-1001"
    assert go_normalize("gorb", dict(_RB, FileType="$R")) is None


def test_goappcompat_entry_is_inferred_execution():
    ev = go_normalize("goappcompat", _SHIM)
    assert ev["car_object"] == "process" and ev["car_action"] == "create"
    assert ev["image_path"] == "SYSVOL\\Users\\analyst\\Downloads\\tool.exe"   # as recorded
    assert ev["exe"] == "tool.exe"
    assert ev["guid"] == "process-/input/Windows/System32/config/SYSTEM-1-1"
    # the stamp is the cached file's mtime and the row says so, as the Plaso map does
    assert ev["timestamp"] == "2024-03-01T12:00:00Z"
    assert ev["_native"]["execution_inferred"] is True
    assert ev["_native"]["time_meaning"] == "file mtime, not run time"
    assert ev.get("pid") is None and ev.get("user") is None


def test_goamcache_entry_carries_the_program_sha1():
    ev = go_normalize("goamcache", _AMCACHE)
    assert ev["car_object"] == "process" and ev["car_action"] == "create"
    assert ev["image_path"] == "c:\\windows\\system32\\notepad.exe" and ev["exe"] == "notepad.exe"
    assert ev["sha1_hash"] == "3f786850e387550fdab836ed7e6dc881de23001b"
    assert ev["_native"]["execution_inferred"] is True
    assert ev["_native"]["time_meaning"] == "amcache key write time, not run time"
    assert ev["_native"]["Publisher"] == "microsoft corporation"
    assert ev["guid"] == "process-c:\\windows\\system32\\notepad.exe-2024-03-01T12:00:00Z"
    assert go_normalize("goamcache", {"Name": "x.exe", "Size": 1}) is None


def test_gole_shortcut_yields_one_event_per_target_time():
    events = go_events(["gole_create", "gole_modify", "gole_read"], _LNK)
    assert [(e["car_object"], e["car_action"]) for e in events] == \
        [("file", "create"), ("file", "modify"), ("file", "read")]
    create, _modify, read = events
    assert create["timestamp"] == "2018-10-26T14:58:40.1516068Z"
    assert read["timestamp"] == "2018-10-17T04:30:32Z"
    for ev in events:
        assert ev["file_name"] == "Code.exe" and ev["extension"] == "exe"
        assert ev["file_path"].startswith("C:\\Users\\Parsia\\")
        assert ev["user"] == "IEUser"                        # whose shortcut it is
        assert ev["guid"] == "file-/input/Users/IEUser/Desktop/sample.lnk"
        assert ev["_native"]["WorkingDirectory"].endswith("Microsoft VS Code")


def test_gole_unset_target_time_is_no_event():
    unset = dict(_LNK, TargetAccessed="1601-01-01T00:00:00Z")
    actions = [e["car_action"] for e in go_events(["gole_create", "gole_modify", "gole_read"], unset)]
    assert actions == ["create", "modify"]
    no_target = {k: v for k, v in _LNK.items() if k != "LocalPath"}
    assert go_events(["gole_create", "gole_modify", "gole_read"], no_target) == []


def test_the_go_tool_files_route_to_their_maps():
    assert pipeline.route("/out/windowlicker/gorb/item/gorb.jsonl") == ["gorb"]
    assert pipeline.route("/out/windowlicker/goappcompat/DISK01.jsonl") == ["goappcompat"]
    assert pipeline.route("/out/windowlicker/goamcache/DISK01.jsonl") == ["goamcache"]
    assert pipeline.route("/out/windowlicker/gole/DISK01.jsonl") == \
        ["gole_create", "gole_modify", "gole_read"]
    # recognised and still deliberately unmapped
    for tool in ("gomft", "gosbe", "gowxt"):
        assert pipeline.route(f"/out/windowlicker/{tool}/DISK01.jsonl") == []


def test_a_flat_lane_tree_builds_end_to_end(tmp_path):
    lane = tmp_path / "processed" / "windowlicker"
    for tool, rec in (("gorb", _RB), ("goappcompat", _SHIM), ("goamcache", _AMCACHE), ("gole", _LNK)):
        (lane / tool).mkdir(parents=True)
        (lane / tool / "DISK01.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    results = pipeline.run_batch(str(tmp_path / "processed"), str(tmp_path / "car"))
    assert all("error" not in r for r in results), results
    built = {r["source"]: r["objects"] for r in results}
    assert built["windowlicker_gorb_DISK01"] == {"file": 1}
    assert built["windowlicker_goappcompat_DISK01"] == {"process": 1}
    assert built["windowlicker_goamcache_DISK01"] == {"process": 1}
    assert built["windowlicker_gole_DISK01"] == {"file": 3}
    assert os.path.isfile(tmp_path / "car" / "windowlicker_gole_DISK01" / "car_file.jsonl")
