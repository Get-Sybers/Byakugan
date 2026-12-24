"""Record the Go derived pass's parity vectors from the Python one.

    python tests/gen_go_derive_vectors.py          # write the vectors
    python tests/gen_go_derive_vectors.py --check  # exit 1 if they have drifted

go/internal/derive is the Go port of byakugan/derive.py. The vectors this
writes (go/internal/derive/testdata/derive_vectors.json) hold, for each list
of enriched events, what each part of the pass returns (the links, the actor
edges, the inferred nodes and their edges, the content nodes and their
references) and what the whole pass counts and writes on top of the declared
edges. `go test` replays them, and tests/test_go_derive.py holds them in step
with the Python module for as long as it exists.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import derive, superset  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "derive", "testdata", "derive_vectors.json")
_FILES = ("car_relationships.jsonl", "car_inferred.jsonl", "car_content.jsonl")

A, B, C = "a" * 64, "b" * 64, "c" * 64
SHA1, MD5 = "d" * 40, "e" * 32
ALICE, BOB = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
AZURE = "S-1-12-1-11-22-33-44"


def _t(second: int) -> str:
    return f"2024-05-01T10:00:{second:02d}Z"


def ev(obj, guid, action="create", second: int | None = 0, host="H", **fields) -> dict:
    out = {"car_object": obj, "car_action": action, "source_host": host, "guid": guid}
    if second is not None:
        out["timestamp"] = _t(second)
    out.update(fields)
    return out


def _content_cases() -> list[dict]:
    many = [ev("file", f"F{i}", second=i % 60, sha256_hash=C, file_path=f"C:\\copy{i}.bin") for i in range(70)]
    return [
        {"name": "a hash is one node however many rows carry it",
         "events": [ev("file", "F1", second=5, sha256_hash=A, file_path="C:\\a.exe", file_name="a.exe"),
                    ev("process", "P1", second=2, sha256_hash=A.upper(), image_path="C:\\a.exe", signer="Example"),
                    ev("module", "M1", "load", second=9, sha256_hash=f"  {A}\n", module_path="C:\\a.exe"),
                    ev("file", "F2", second=None, sha256_hash=A, file_path="C:\\a.exe"),
                    ev("file", None, second=1, sha256_hash=A, file_path="C:\\no-guid.exe"),
                    ev("file", "F3", second=3, sha256_hash=B, sha1_hash=SHA1, md5_hash=MD5.upper(), file_name=""),
                    ev("file", "F4", sha256_hash="not a hash", sha1_hash=SHA1 + "0", md5_hash=""),
                    ev("file", "F5", sha256_hash=None, md5_hash=MD5),
                    ev("file", "F6", sha256_hash=SHA1), ev("file", "F7", sha1_hash=int("1" * 40))]},
        {"name": "a node keeps at most 64 values of a property", "events": many},
        {"name": "a real account is a node; a well-known one is not",
         "events": [ev("process", "P1", second=4, sid=ALICE, user="CORP\\alice", hostname="WS01"),
                    ev("user_session", "S1", "login", second=1, uid=ALICE, user="alice"),
                    ev("file", "F1", second=7, owner_uid=ALICE, uid=BOB, user="CORP\\alice"),
                    ev("authentication", "A1", "success", second=2, uid=BOB, target_uid=AZURE, hostname="DC01"),
                    ev("process", "P2", sid="S-1-5-18", user="SYSTEM"), ev("process", "P3", sid="s-1-5-21-1-2-3-9"),
                    ev("process", "P4", sid=f" {BOB} "), ev("process", "P5", sid="S-1-5-21-1-2-3"),
                    ev("process", "P6", sid="S-1-5-21-1-2-3-1001-9"), ev("process", "P7", sid=ALICE + "\n"),
                    ev("process", "P8", sid=15)]},
        {"name": "values that are present but not text, and times that are numbers",
         "events": [ev("file", "F1", second=None, timestamp=5, sha256_hash=A, file_path=0, file_name=False),
                    ev("file", "F2", second=None, timestamp=2.5, sha256_hash=A, file_path=0.0, file_name=["a", "b"]),
                    ev("file", "F3", second=None, timestamp=True, sha256_hash=A, file_path="0", signer={"cn": "x"}),
                    ev("file", "F4", second=None, timestamp=0, sha256_hash=A, file_path=1)]},
        {"name": "no content at all", "events": [ev("file", "F1"), ev("process", "P1"), ev("flow", "C1", "flow")]},
    ]


def _link_cases() -> list[dict]:
    return [
        {"name": "a process and the file of the same bytes",
         "events": [ev("process", "P1", second=3, sha256_hash=A, image_path="C:\\a.exe"),
                    ev("file", "F1", second=1, sha256_hash=A.upper(), file_path="C:\\a.exe"),
                    ev("process", "P2", second=None, sha1_hash=SHA1), ev("file", "F2", second=8, sha1_hash=SHA1),
                    ev("process", "P3", md5_hash=MD5), ev("file", "F3", md5_hash=MD5, host="OTHER"),
                    ev("process", "P4", sha256_hash=B), ev("file", "P4", sha256_hash=B),
                    ev("process", None, sha256_hash=C), ev("file", "F5", sha256_hash=C)]},
        {"name": "several files of the same bytes: the path decides, or nothing does",
         "events": [ev("process", "P1", sha256_hash=A, image_path="C:\\Tools\\A.EXE"),
                    ev("file", "F1", sha256_hash=A, file_path="c:\\tools\\a.exe"),
                    ev("file", "F2", sha256_hash=A, file_path="C:\\copy.exe"),
                    ev("process", "P2", sha256_hash=B, image_path="C:\\b.exe"),
                    ev("file", "F3", sha256_hash=B, file_path="C:\\x.exe"),
                    ev("file", "F4", sha256_hash=B, file_path="C:\\y.exe"),
                    ev("process", "P3", sha256_hash=C), ev("file", "F5", sha256_hash=C, file_path=None),
                    ev("file", "F6", sha256_hash=C, file_path=""),
                    ev("process", "P4", sha1_hash=SHA1, image_path="C:\\twice.exe"),
                    ev("file", "F7", sha1_hash=SHA1, file_path="C:\\twice.exe"),
                    ev("file", "F8", sha1_hash=SHA1, file_path="C:\\TWICE.exe")]},
        {"name": "a stronger hash links a pair once; a weaker one adds nothing",
         "events": [ev("process", "P1", sha256_hash=A, sha1_hash=SHA1, md5_hash=MD5),
                    ev("file", "F1", sha256_hash=A, sha1_hash=SHA1, md5_hash=MD5),
                    ev("process", "P2", sha256_hash=B, md5_hash=MD5), ev("file", "F2", sha1_hash=SHA1, md5_hash=MD5)]},
        {"name": "an http row and the files it carried",
         "events": [ev("http", "H1", "get", second=4, _native={"resp_fuids": ["Fa", "Fb", "", None, "Fmissing"]}),
                    ev("file", "Fa", second=5), ev("file", "Fb", second=None),
                    ev("http", "H2", "get", _native={"resp_fuids": "Fc"}), ev("file", "Fc"),
                    ev("http", "H3", "get", _native={"resp_fuids": '["Fd", "Fe"]'}), ev("file", "Fd"),
                    ev("file", "Fe", host="OTHER"),
                    ev("http", "H4", "get", _native={"resp_fuids": []}), ev("http", "H5", "get", _native={}),
                    ev("http", "H6", "get"), ev("http", "Ff", "get", _native={"resp_fuids": ["Ff"]}),
                    ev("file", "Ff"), ev("http", "H7", "get", _native={"resp_fuids": [7, 7.0, True]}),
                    ev("file", 7), ev("file", "7"), ev("file", "True")]},
        {"name": "a list written as text, and text that only looks like one",
         "events": [ev("http", f"H{i}", "get", _native={"resp_fuids": text}) for i, text in enumerate([
                        '["F1"]', '[ "F1" , "F2" ]', '["F1"] ', '["F1",]', '[F1]', "[", "[]", '["F1"]["F2"]',
                        "['F1']", '[null, "", "F2", 0, false]', '[["F1"]]', '[{"a": "F1"}]', '[NaN]', '[1e400]',
                        '[Infinity, -Infinity]', '[01]', '[.5]', '[+1]', '[1.]', '[0x10]', '[-]', '[1\t,\n2\r]',
                        '[1,\x0b2]', '["tab\there"]', '["\\u00e9", "\\ud83d\\ude00", "\\ud800"]', '[1.0, 1, 10, 1e1]',
                        '[true]', '[1] x', ' ["F1"]', '["a" "b"]', '[1 2]', '["\\x41"]', '["F1"\n]'])]
                   + [ev("file", g) for g in ("F1", "F2", 0, 1, 10, 1.0, True, "1", "[F1]", "[", "['F1']", " [\"F1\"]",
                                              "\u00e9", "\U0001f600", "tab\there", "A")]},
        {"name": "nothing to link",
         "events": [ev("process", "P1", sha256_hash=A), ev("file", "F1", sha256_hash=B), ev("http", "H1", "get")]},
    ]


def _actor_cases() -> list[dict]:
    return [
        {"name": "the account that created a process or opened a session",
         "events": [ev("process", "P1", second=1, sid=ALICE), ev("process", "P2", second=2, sid="S-1-5-18", uid=BOB),
                    ev("process", "P3", second=3, sid=f" {ALICE.lower().replace('s-', 'S-')} ", uid=BOB),
                    ev("process", "P4", "terminate", sid=ALICE), ev("process", None, sid=ALICE),
                    ev("process", "P5", sid="", uid=None), ev("process", "P6", sid=AZURE),
                    ev("user_session", "S1", "login", second=4, uid=ALICE, sid=BOB),
                    ev("user_session", "S2", "logout", uid=ALICE), ev("user_session", "S3", "login", sid=ALICE),
                    ev("file", "F1", sid=ALICE, uid=ALICE)]},
        {"name": "who tried to authenticate as whom",
         "events": [ev("authentication", "A1", "success", second=1, uid=ALICE, target_uid=BOB),
                    ev("authentication", "A2", "failure", second=2, uid=ALICE, target_uid=BOB),
                    ev("authentication", "A3", "success", uid=ALICE, target_uid=ALICE),
                    ev("authentication", "A4", "success", uid=ALICE, target_uid=f" {ALICE} "),
                    ev("authentication", "A5", "success", uid=ALICE), ev("authentication", "A6", "success", target_uid=BOB),
                    ev("authentication", "A7", "success", uid=ALICE, target_uid="S-1-5-18"),
                    ev("authentication", "A8", "success", uid="S-1-5-18", target_uid=BOB),
                    ev("authentication", None, "success", uid=ALICE, target_uid=BOB),
                    ev("authentication", "A9", None, second=None, uid=BOB, target_uid=AZURE, host=None)]},
    ]


def _reconstruct_cases() -> list[dict]:
    def spoke(obj, guid, action="create", second=0, **fields):
        return ev(obj, guid, action, second, **fields)
    return [
        {"name": "an owner no record shows",
         "events": [spoke("file", "F1", second=5, owning_guid_native="{P-9}", owning_pid=900, image_path="C:\\gone.exe"),
                    spoke("module", "M1", "load", second=2, owning_guid_native="{P-9}", owning_pid="900"),
                    spoke("registry", "R1", "value_edit", second=8, owning_guid_native="{P-9}", owning_pid=901,
                          image_path="C:\\other.exe"),
                    spoke("flow", "C1", "start", second=None, owning_guid_native="{P-9}", owning_pid=901),
                    spoke("file", "F2", "unheard_of", owning_guid_native="{P-8}", host="OTHER"),
                    spoke("file", "F3", owning_guid_native="{P-7}", owning_guid="{P-7}"),
                    spoke("file", "F4", owning_guid_native=""), spoke("file", "F5", owning_guid_native=None),
                    spoke("file", None, owning_guid_native="{P-6}"), spoke("file", "{P-5}", owning_guid_native="{P-5}"),
                    spoke("process", "P1", "terminate", owning_guid_native="{P-4}"),
                    spoke("file", "F6", owning_guid_native="{P-1}"), spoke("process", "{P-1}", "access"),
                    spoke("file", "F7", owning_guid_native=17), spoke("file", "F8", owning_guid_native=17.0),
                    spoke("thread", "T1", owning_guid_native="{P-9}", owning_guid="")]},
        {"name": "an owner known only by its place in memory",
         "events": [spoke("module", "M1", "load", second=1, owning_offset=2 ** 47 + 255, owning_pid=4),
                    spoke("module", "M2", "load", second=2, owning_offset=str(2 ** 47 + 255), owning_pid=4),
                    spoke("module", "M3", "load", owning_offset="0xdead"), spoke("module", "M4", "load", owning_offset=255.9),
                    spoke("module", "M5", "load", owning_offset=-255), spoke("module", "M6", "load", owning_offset=True),
                    spoke("module", "M7", "load", owning_offset=" 16 "), spoke("module", "M8", "load", owning_offset="1_6"),
                    spoke("module", "M9", "load", owning_offset=[16]), spoke("module", "M10", "load", owning_offset=float("nan")),
                    spoke("module", "M11", "load", owning_offset=0), spoke("module", "proc-10", "load", owning_offset=16),
                    spoke("module", "M12", "load", owning_offset=16, owning_guid="proc-10"),
                    spoke("module", "M13", "load", owning_offset=32), spoke("process", "proc-20", "terminate"),
                    spoke("module", "M14", "load", owning_offset=48, owning_guid_native="{P-9}", owning_pid=7)]},
        {"name": "a parent no record shows",
         "events": [ev("process", "C1", second=3, ppid=4, parent_image_path="C:\\Windows\\explorer.exe",
                       parent_exe="explorer.exe", parent_command_line="explorer.exe",
                       _native={"ParentProcessGuid": "{P-0}"}),
                    ev("process", "C2", second=1, ppid=4, parent_exe="EXPLORER.EXE", _native={"ParentProcessGuid": "{P-0}"}),
                    ev("process", "C3", parent_guid="{P-0}", _native={"ParentProcessGuid": "{P-0}"}),
                    ev("process", "C4", "terminate", _native={"ParentProcessGuid": "{P-0}"}),
                    ev("process", "C5", _native={"ParentProcessGuid": ""}), ev("process", "C6", _native=None),
                    ev("process", "C7"), ev("process", "{P-2}", _native={"ParentProcessGuid": "{P-2}"}),
                    ev("process", "C8", _native={"ParentProcessGuid": "C1"}),
                    ev("file", "F1", _native={"ParentProcessGuid": "{P-0}"})]},
        {"name": "a process injected into that no record shows",
         "events": [ev("thread", "T1", "remote_create", second=2, owning_guid="P1", tgt_pid=77,
                       _native={"TargetProcessGuid": "{P-9}"}),
                    ev("thread", "T2", "remote_create", second=6, owning_guid="P2", tgt_pid=78,
                       _native={"TargetProcessGuid": "{P-9}"}),
                    ev("thread", "T3", "remote_create", owning_guid="P1", _native={"TargetProcessGuid": "{P-9}"}),
                    ev("thread", "T4", "remote_create", _native={"TargetProcessGuid": "{P-8}"}),
                    ev("thread", "T5", "remote_create", owning_guid="", _native={"TargetProcessGuid": "{P-8}"}),
                    ev("thread", "T6", "remote_create", owning_guid="P1",
                       _native={"TargetProcessGuid": "{P-7}", "target_process_guid": "{P-7}"}),
                    ev("thread", "T7", "create", owning_guid="P1", _native={"TargetProcessGuid": "T7"}),
                    ev("module", "M1", "load", owning_guid="P1", _native={"TargetProcessGuid": "{P-6}"})]},
        {"name": "a session an authentication opened that no record shows",
         "events": [ev("authentication", "A1", "success", second=1, target_user="alice", target_uid=ALICE,
                       _native={"TargetLogonId": "0X1A2B"}),
                    ev("authentication", "A2", "success", second=4, target_user="ALICE", _native={"TargetLogonId": " 0x1a2b "}),
                    ev("authentication", "A3", "failure", _native={"TargetLogonId": "0x1a2b"}),
                    ev("authentication", "A4", "success", _native={"TargetLogonId": "0x3e7"}),
                    ev("authentication", "A5", "success", _native={"TargetLogonId": "0x0"}),
                    ev("authentication", "A6", "success", _native={"TargetLogonId": "6699"}),
                    ev("authentication", "A7", "success", _native={"TargetLogonId": 0x1A2B}),
                    ev("authentication", "A8", "success",
                       _native={"TargetLogonId": "0x77", "target_session_guid": "user_session-x"}),
                    ev("authentication", "A9", "success", _native={"TargetLogonId": "0x88"}),
                    ev("user_session", "user_session-0x88", "login"),
                    ev("authentication", "user_session-0x99", "success", _native={"TargetLogonId": "0x99"}),
                    ev("authentication", "A10", "success", _native={"TargetLogonId": "0x3E70"})]},
        {"name": "two rules that infer one node",
         "events": [ev("file", "F1", second=4, owning_guid_native="{P-9}", owning_pid=900),
                    ev("process", "C1", second=2, ppid=901, parent_exe="gone.exe", _native={"ParentProcessGuid": "{P-9}"}),
                    ev("thread", "T1", "remote_create", second=9, owning_guid="P1", tgt_pid=902,
                       _native={"TargetProcessGuid": "{P-9}"}),
                    ev("file", "F2", second=1, owning_guid_native="{P-9}", host="OTHER"),
                    ev("file", "F3", second=7, owning_guid_native="{P-9}", host=None)]},
        {"name": "nothing to infer", "events": [ev("file", "F1"), ev("process", "P1"), ev("thread", "T1")]},
    ]


def _whole_cases() -> list[dict]:
    return [
        {"name": "a whole source: declared and derived, in one timeline",
         "events": [ev("process", "P1", second=1, sid=ALICE, sha256_hash=A, image_path="C:\\a.exe", user="alice",
                       _native={"ParentProcessGuid": "{P-0}"}),
                    ev("file", "F1", second=2, sha256_hash=A, file_path="C:\\a.exe", owning_guid="P1",
                       link_confidence="definitive", owner_uid=BOB),
                    ev("file", "F2", second=9, owning_guid_native="{P-9}", owning_pid=900),
                    ev("module", "M1", "load", second=3, owning_guid="P1", link_confidence="heuristic",
                       md5_hash=MD5, module_path="C:\\x.dll"),
                    ev("authentication", "A1", "success", second=4, uid=ALICE, target_uid=BOB,
                       _native={"TargetLogonId": "0x1a2b", "subject_session_guid": "S0",
                                "subject_session_link": "heuristic"}),
                    ev("user_session", "S0", "login", second=0, uid=ALICE),
                    ev("http", "H1", "get", second=5, _native={"resp_fuids": ["F1"], "flow_guid": "C1",
                                                                "flow_link": "definitive"}),
                    ev("thread", "T1", "remote_create", second=6, owning_guid="P1", link_confidence="definitive",
                       _native={"TargetProcessGuid": "{P-7}"}),
                    ev("file", "F3", second=None, sha256_hash=B, owning_guid_native="{P-9}", host="OTHER")]},
        {"name": "the same missing node on two hosts: the store keeps the last",
         "events": [ev("file", "F1", second=1, owning_guid_native="{P-9}", owning_pid=1),
                    ev("file", "F2", second=2, owning_guid_native="{P-9}", owning_pid=2, host="OTHER")]},
        {"name": "hosts that are not text",
         "events": [ev("process", "P1", host=None, sha256_hash=A), ev("file", "F1", host=None, sha256_hash=A),
                    ev("process", "P2", host=1, sha256_hash=B), ev("file", "F2", host=1.0, sha256_hash=B),
                    ev("process", "P3", host=float("nan"), sha256_hash=C),
                    ev("file", "F3", host=float("nan"), sha256_hash=C),
                    ev("file", "F4", host=float("nan"), owning_guid_native="{P-9}"),
                    ev("file", "F5", host=float("nan"), owning_guid_native="{P-9}"),
                    ev("file", "F6", host=True, owning_guid_native="{P-8}"),
                    ev("process", "{P-8}", "access", host=1)]},
        {"name": "no events", "events": []},
    ]


def _error_cases() -> list[dict]:
    return [
        {"name": "an event with a guid and no car_object", "events": [{"guid": "F1", "source_host": "H"}]},
        {"name": "a host that is a list", "events": [ev("file", "F1", host=["H"])]},
        {"name": "an object that is a list", "events": [ev(["file"], "F1")]},
        {"name": "a native record that is a list, on a process being created",
         "events": [ev("process", "P1", _native=[1])]},
        {"name": "a native record that is text, on an http row beside a file",
         "events": [ev("http", "H1", "get", _native="text"), ev("file", "F1")]},
        {"name": "a memory offset that is infinite", "events": [ev("module", "M1", "load", owning_offset=float("inf"))]},
        {"name": "rows of one hash seen at unlike kinds of time",
         "events": [ev("file", "F1", second=None, timestamp=5, sha256_hash=A), ev("file", "F2", sha256_hash=A)]},
        {"name": "a guid that is a list, on a file of a process's bytes",
         "events": [ev("process", "P1", sha256_hash=A), ev("file", ["F1"], sha256_hash=A)]},
        {"name": "an action that is a list, on a row whose owner no record shows",
         "events": [ev("file", "F1", ["create"], owning_guid_native="{P-9}")]},
        {"name": "a list written as text, nested too deep to read",
         "events": [ev("http", "H1", "get", _native={"resp_fuids": "[" * 20000 + "]" * 20000}), ev("file", "F1")]},
        {"name": "two inferred nodes first seen at unlike kinds of time",
         "events": [ev("file", "F1", second=None, timestamp=5, owning_guid_native="{P-9}"),
                    ev("file", "F2", owning_guid_native="{P-8}")]},
    ]


def _cases() -> list[dict]:
    return _content_cases() + _link_cases() + _actor_cases() + _reconstruct_cases() + _whole_cases()


def _read(out_dir: str) -> dict:
    files = {}
    for name in _FILES:
        with open(os.path.join(out_dir, name), encoding="utf-8") as fh:
            files[name] = fh.read()
    return files


def _dumps(rows) -> list[str]:
    return [json.dumps(r) for r in rows]


def _whole(events: list[dict], out_dir: str) -> dict:
    """The pass as the pipeline runs it: over a store that holds the declared edges."""
    st = superset.build_from_events(out_dir, events)
    summary = derive.derive(events, st, out_dir)
    return {"summary": json.dumps(summary), "files": _read(out_dir)}


_RAISES = (KeyError, TypeError, AttributeError, ValueError, OverflowError, RecursionError)


def build() -> dict:
    """Every case with what each part of the Python pass returns for it."""
    doc: dict = {"generated_by": "python tests/gen_go_derive_vectors.py", "cases": [], "error_cases": []}
    for case in _cases():
        events = copy.deepcopy(case["events"])
        observed = {(e.get("source_host"), e["car_object"], str(e["guid"])) for e in events if e.get("guid") is not None}
        nodes, inferred = derive.reconstruct(copy.deepcopy(events), observed)
        content, refs = derive.content_entities(copy.deepcopy(events))
        with tempfile.TemporaryDirectory() as tmp:
            doc["cases"].append({
                "name": case["name"], "events": case["events"],
                "links": _dumps(derive.link_edges(copy.deepcopy(events))),
                "actors": _dumps(derive.actor_edges(copy.deepcopy(events))),
                "inferred_nodes": _dumps(nodes), "inferred_edges": _dumps(inferred),
                "content_nodes": _dumps(content), "entity_refs": _dumps(refs),
                **_whole(copy.deepcopy(events), tmp)})
    for case in _error_cases():
        with tempfile.TemporaryDirectory() as tmp:
            try:
                _whole(copy.deepcopy(case["events"]), tmp)
            except _RAISES as exc:
                doc["error_cases"].append({**case, "raises": type(exc).__name__})
            else:
                raise AssertionError(f"{case['name']}: the Python pass accepted it")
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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/derive.py: "
                  "run python tests/gen_go_derive_vectors.py")
            return 1
        print("go derive vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
