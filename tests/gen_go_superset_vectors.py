"""Record the Go relationship store's parity vectors from the Python one.

    python tests/gen_go_superset_vectors.py          # write the vectors
    python tests/gen_go_superset_vectors.py --check  # exit 1 if they have drifted

go/internal/superset is the Go port of byakugan/superset.py. The vectors this
writes (go/internal/superset/testdata/superset_vectors.json) hold:

- for each list of enriched events, the declared edges edges_from_events
  returns and the car_relationships.jsonl build_from_events writes;
- for each set of rows handed to a SupersetStore, what it counts and the three
  files it writes.

`go test` replays them, and tests/test_go_superset.py holds them in step with
the Python module for as long as it exists.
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

from byakugan import superset  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "superset", "testdata", "superset_vectors.json")
_FILES = ("car_relationships.jsonl", "car_inferred.jsonl", "car_content.jsonl")


def _t(second: int) -> str:
    return f"2024-05-01T10:00:{second:02d}Z"


def ev(obj, guid, action="create", second: int | None = 0, host="H", **fields) -> dict:
    out = {"car_object": obj, "car_action": action, "source_host": host, "guid": guid}
    if second is not None:
        out["timestamp"] = _t(second)
    out.update(fields)
    return out


def owned(obj, guid, action="create", confidence="definitive", owner="P1", **fields) -> dict:
    return ev(obj, guid, action, owning_guid=owner, link_confidence=confidence, **fields)


def _owner_cases() -> list[dict]:
    return [
        {"name": "a process owns its rows, by the verb of their object and action",
         "events": [owned("file", "F1", "create"), owned("file", "F2", "write"), owned("file", "F3", "delete"),
                    owned("file", "F4", "content"), owned("registry", "R1", "add"),
                    owned("registry", "R2", "value_edit"), owned("module", "M1", "load"),
                    owned("module", "M2", "unload"), owned("driver", "D1", "load"), owned("flow", "C1", "start"),
                    owned("service", "S1", "create"), owned("thread", "T1", "remote_create"),
                    owned("user_session", "U1", "login"), owned("authentication", "A1", "success"),
                    owned("http", "H1", "get"), owned("socket", "K1", "create"), owned("email", "E1", "delete")]},
        {"name": "an action or object the rules do not name takes the default verb",
         "events": [owned("file", "F1", "unheard_of"), owned("unheard_of", "X1", "create"),
                    owned("file", "F2", None), owned("file", "F3", ""), owned("file", "F4", 5),
                    owned(5, "X2", "create"), owned(None, "X3", "create"), owned("", "X4", "create"),
                    owned(True, "X5", "create"), owned("File", "F5", "create")]},
        {"name": "how the link was found becomes the method",
         "events": [owned("file", "F1", confidence="definitive"), owned("file", "F2", confidence="heuristic"),
                    owned("file", "F3", confidence="inferred"), owned("file", "F4", confidence=None),
                    owned("file", "F5", confidence=""), owned("file", "F6", confidence=1),
                    owned("file", "F7", confidence="Definitive"),
                    {"car_object": "file", "car_action": "create", "source_host": "H", "guid": "F8",
                     "owning_guid": "P1"}]},
        {"name": "no edge without an owner, a guid, or two different ends",
         "events": [ev("file", "F1"), owned("file", "F2", owner=None), owned("file", "F3", owner=""),
                    owned("file", None), owned("file", ""), owned("file", 0), owned("file", "P1"),
                    owned("file", 1, owner=True), owned("file", 1.0, owner=1), owned("file", "1", owner=1),
                    owned("process", "P2", "terminate"), owned("process", "P1", "create"),
                    owned("file", "F4", owner=0), owned("file", "F5", owner=[]), owned("file", "F6", owner={})]},
        {"name": "the facts an edge carries",
         "events": [owned("file", "F1", "access", _native={"GrantedAccess": "0x120089", "HandleValue": "0x1a4"}),
                    owned("file", "F2", "access", _native={"GrantedAccess": "", "HandleValue": None}),
                    owned("file", "F3", "access", _native={"HandleValue": 0}),
                    owned("file", "F4", "access"),
                    owned("file", "F5", "timestomp", previous_creation_time="2020-01-01T00:00:00Z"),
                    owned("file", "F6", "timestomp", previous_creation_time=""),
                    owned("file", "F7", "acl_modify", _native={"OldSd": "D:(A;;FA;;;SY)", "NewSd": "D:(A;;FA;;;WD)"}),
                    owned("registry", "R1", "value_edit", new_content="C:\\evil.exe"),
                    owned("registry", "R2", "key_edit", new_content=False),
                    owned("registry", "R3", "add", new_content="not carried for an add"),
                    owned("module", "M1", "load", base_address="0x7ff6a0000000", tid=4242),
                    owned("module", "M2", "load", base_address=None, tid=0),
                    owned("driver", "D1", "load", base_address="0xfffff80000000000"),
                    owned("file", "F8", "access", access_level="a field of another name",
                          _native={"access_level": "nor this", "GrantedAccess": ["a", "list"]})]},
    ]


def _process_cases() -> list[dict]:
    def proc(guid, action="create", **fields):
        return ev("process", guid, action, **fields)
    return [
        {"name": "a process and its parent",
         "events": [proc("C1", parent_guid="P1", link_confidence="definitive"),
                    proc("C2", parent_guid="P1", link_confidence="heuristic"),
                    proc("C3", parent_guid="P1"), proc("C4", parent_guid="C4"), proc("C5", parent_guid=""),
                    proc("C6", parent_guid=None), proc("C7", "terminate", parent_guid="P1"),
                    proc(None, parent_guid="P1"), proc("C8", parent_guid="P1", owning_guid="P1"),
                    proc(1, parent_guid=True), proc("C9", parent_guid=0),
                    ev("file", "F1", parent_guid="P1")]},
        {"name": "a process that opens another",
         "events": [proc("A1", "access", owning_guid="P1", target_guid="P2", link_confidence="definitive",
                         access_level="0x1010", call_trace="ntdll.dll+a|kernel32.dll+b", target_address="0x1"),
                    proc("A2", "access", owning_guid="P1", target_guid="P2", link_confidence="heuristic",
                         _native={"GrantedAccess": "0x1fffff", "CallTrace": "from native"}),
                    proc("A3", "access", owning_guid="P1", target_guid="P2", access_level="",
                         _native={"GrantedAccess": "0x40"}),
                    proc("A4", "access", owning_guid="P1", target_guid="P1"),
                    proc("A5", "access", owning_guid=None, target_guid="P2"),
                    proc("A6", "access", owning_guid="P1", target_guid=""),
                    proc("A7", "access", owning_guid="P1"),
                    proc("A8", "create", owning_guid="P1", target_guid="P2"),
                    ev("file", "F1", "access", owning_guid="P1", target_guid="P2", link_confidence="definitive")]},
        {"name": "a process another one modified",
         "events": [proc("M1", "modify", _native={"modifier_process_guid": "P9", "modifier_process_link": "definitive"}),
                    proc("M2", "modify", _native={"modifier_process_guid": "P9"}),
                    proc("M3", "modify", _native={"modifier_process_guid": "M3"}),
                    proc("M4", "modify", _native={"modifier_process_guid": ""}),
                    proc(None, "modify", _native={"modifier_process_guid": "P9"}),
                    proc("M5", "modify"), proc("M6", "create", _native={"modifier_process_guid": "P9"}),
                    ev("file", "F1", "modify", _native={"modifier_process_guid": "P9"})]},
    ]


def _native_cases() -> list[dict]:
    return [
        {"name": "a row that rides a connection",
         "events": [ev("http", "H1", "get", _native={"flow_guid": "C1", "flow_link": "definitive"}),
                    ev("file", "F1", _native={"flow_guid": "C1"}),
                    ev("flow", "C2", "flow", _native={"flow_guid": "C1", "flow_link": "definitive"}),
                    ev("http", "C1", "get", _native={"flow_guid": "C1"}),
                    ev("http", None, "get", _native={"flow_guid": "C1"}),
                    ev("http", "H2", "get", _native={"flow_guid": ""}),
                    ev("process", "P1", _native={"flow_guid": "C1", "flow_link": "heuristic"})]},
        {"name": "a file a process ran",
         "events": [ev("file", "F1", _native={"executed_as_process_guid": "P1", "executed_as_process_link": "heuristic",
                                              "executed_as_process_count": 2}),
                    ev("file", "F2", _native={"executed_as_process_guid": "P1"}),
                    ev("file", "P1", _native={"executed_as_process_guid": "P1"}),
                    ev("file", None, _native={"executed_as_process_guid": "P1"}),
                    ev("module", "M1", "load", _native={"executed_as_process_guid": "P1"})]},
        {"name": "a thread injected into another process",
         "events": [owned("thread", "T1", "remote_create", owner="P1", start_address="0x7ff6a0000000", tgt_tid=4242,
                          _native={"target_process_guid": "P2", "target_process_link": "definitive",
                                   "StartModule": "C:\\Windows\\System32\\ntdll.dll", "StartFunction": "LdrLoadDll",
                                   "NewThreadId": "from native"}),
                    owned("thread", "T2", "remote_create", owner="P1",
                          _native={"target_process_guid": "P2", "StartAddress": "0x1", "NewThreadId": "7"}),
                    owned("thread", "T3", "remote_create", owner="P1", _native={"target_process_guid": "P1"}),
                    ev("thread", "T4", "remote_create", _native={"target_process_guid": "P2"}),
                    owned("thread", None, "remote_create", owner="P1", _native={"target_process_guid": "P2"}),
                    owned("module", "M1", "load", owner="P1", _native={"target_process_guid": "P2"})]},
        {"name": "an authentication and its sessions",
         "events": [ev("authentication", "A1", "success",
                       _native={"target_session_guid": "S1", "target_session_link": "definitive",
                                "subject_session_guid": "S2", "subject_session_link": "heuristic"}),
                    ev("authentication", "A2", "failure", _native={"subject_session_guid": "S2"}),
                    ev("authentication", "A3", "success", _native={"target_session_guid": "A3",
                                                                   "subject_session_guid": ""}),
                    ev("authentication", None, "success", _native={"target_session_guid": "S1"}),
                    ev("process", "P1", _native={"target_session_guid": "S1", "target_session_link": "definitive"})]},
        {"name": "one row, several edges, in the order they are found",
         "events": [owned("file", "F1", "create", owner="P1",
                          _native={"flow_guid": "C1", "flow_link": "definitive",
                                   "executed_as_process_guid": "P2", "executed_as_process_link": "heuristic",
                                   "target_process_guid": "P3", "target_session_guid": "S1",
                                   "subject_session_guid": "S2"}),
                    ev("process", "P5", "create", parent_guid="P1", owning_guid="P1", link_confidence="heuristic",
                       _native={"flow_guid": "C1", "executed_as_process_guid": "P2", "target_process_guid": "P3",
                                "modifier_process_guid": "P9"})]},
    ]


def _shape_cases() -> list[dict]:
    return [
        {"name": "the file is ordered by time, and rows of one time keep their order",
         "events": [owned("file", "third", second=30), owned("file", "first", second=10),
                    owned("file", "no time", second=None), owned("file", "second a", second=20),
                    owned("file", "second b", second=20), owned("file", "blank time", second=None, timestamp=""),
                    owned("file", "zero time", second=None, timestamp=0),
                    owned("file", "another host", second=5, host="OTHER"),
                    owned("file", "no host", second=6, host=None)]},
        {"name": "times that are numbers",
         "events": [owned("file", "F3", second=None, timestamp=30), owned("file", "F1", second=None, timestamp=1.5),
                    owned("file", "F2", second=None, timestamp=2 ** 53 + 1),
                    owned("file", "F0", second=None, timestamp=True)]},
        {"name": "rows with no native record, or an empty one",
         "events": [owned("file", "F1"), owned("file", "F2", _native=None), owned("file", "F3", _native={}),
                    owned("file", "F4", _native=""), owned("file", "F5", _native=0), owned("file", "F6", _native=[])]},
        {"name": "values beyond ASCII and values JSON carries oddly",
         "events": [owned("file", "caf\u00e9-\u65e5\u672c-\U0001f600", owner="\u00d6wner"),
                    owned("file", 2 ** 70, owner=-1), owned("file", 1.5, owner=float("inf")),
                    owned("file", "nan owner", owner=float("nan")),
                    owned("file", float("nan"), owner=float("nan"))]},
        {"name": "rows that imply nothing", "events": [ev("file", "F1"), ev("process", "P1"), ev("driver", "D1", "load")]},
        {"name": "no events", "events": []},
    ]


def _error_cases() -> list[dict]:
    return [
        {"name": "an event with no car_object", "events": [{"car_action": "create", "guid": "F1"}]},
        {"name": "a native record that is a list", "events": [ev("file", "F1", _native=[1])]},
        {"name": "a native record that is text", "events": [ev("process", "P1", _native="text")]},
        {"name": "a confidence that is a list, on an owned row", "events": [owned("file", "F1", confidence=["x"])]},
        {"name": "a confidence that is an object, on a process with a parent",
         "events": [ev("process", "C1", parent_guid="P1", link_confidence={"a": 1})]},
        {"name": "an action that is a list, on an owned row", "events": [owned("file", "F1", ["create"])]},
        {"name": "an object that is a list, on an owned row", "events": [owned(["file"], "F1")]},
        {"name": "times of unlike kinds cannot be put in order",
         "events": [owned("file", "F1", second=None, timestamp=5), owned("file", "F2")]},
    ]


def _cases() -> list[dict]:
    return _owner_cases() + _process_cases() + _native_cases() + _shape_cases()


# --------------------------------------------------------------------------- #
# the store: rows handed to it directly, as the derived pass will
# --------------------------------------------------------------------------- #
def _node(node_id, first_seen=None, **fields) -> dict:
    return {"node_id": node_id, "first_seen": first_seen, **fields}


def _ref(node_id, guid, host="H", obj="file", key="sha256_hash", **fields) -> dict:
    return {"source_host": host, "object": obj, "guid": guid, "node_id": node_id, "identity_key": key, **fields}


def _store_cases() -> list[dict]:
    edge = {"timestamp": _t(5), "source_host": "H", "relationship": "executed", "source_object": "process",
            "source_guid": "P1", "target_object": "file", "target_guid": "F1", "confidence": "definitive",
            "method": "shared_hash", "class": "derived", "identity_key": "sha256_hash", "inferred_end": None,
            "corroborated_by": ["P1", "F1"]}
    return [
        {"name": "edges of both classes, and keys the store does not keep",
         "edges": [edge, {**edge, "timestamp": _t(1), "class": None, "not a column": 1},
                   {"relationship": "created"}, {**edge, "timestamp": _t(3), "class": "declared",
                                                 "properties": {"access_level": "0x1"}},
                   {**edge, "timestamp": _t(3), "class": "something else", "inferred_end": "source"}, {}],
         "inferred": [], "content": [], "refs": []},
        {"name": "inferred nodes: the last with an id is kept, where the first stood",
         "edges": [],
         "inferred": [_node("proc-1", _t(9), source_host="H", object="process", reason="first"),
                      _node("proc-2", _t(3), source_host="H", object="process", extra="not a column"),
                      _node("proc-1", _t(1), source_host="OTHER", object="process", reason="replaces the first"),
                      _node("proc-3", None), _node("proc-4", ""), {"node_id": "proc-5"}, {},
                      _node(None, _t(2)), _node(7, _t(4)), _node(7.0, _t(6), reason="seven again"),
                      _node(float("nan"), _t(7)), _node(float("nan"), _t(8))],
         "content": [], "refs": []},
        {"name": "content nodes: by id, written in id order with only their columns",
         "edges": [], "inferred": [],
         "content": [_node("sha256:bb", _t(2), kind="file_content", identity_key="sha256_hash",
                           identity_value="bb", ref_count=2, properties={"file_path": ["a", "b"]}, last_seen=_t(4)),
                     _node("sha256:aa", None, kind="file_content", ref_count=1, extra="dropped on export"),
                     _node("sid:S-1-5-21-1", _t(1), kind="user_account"),
                     _node("sha256:bb", _t(9), kind="replaced", ref_count=5),
                     _node("md5:cc"), {"node_id": "Sha256:AA"}],
         "refs": []},
        {"name": "entity references: each one once",
         "edges": [], "inferred": [], "content": [],
         "refs": [_ref("sha256:aa", "F1", timestamp=_t(1)), _ref("sha256:aa", "F1", timestamp=_t(2)),
                  _ref("sha256:aa", "F2"), _ref("sha256:aa", "F1", host="OTHER"),
                  _ref("sha256:aa", "F1", obj="process"), _ref("sha256:aa", "F1", key="sha1_hash"),
                  _ref("sha1:bb", "F1"), _ref("sha256:aa", 1), _ref("sha256:aa", True), _ref("sha256:aa", 1.0),
                  _ref("sha256:aa", "1"), {"object": "file", "guid": "F9", "node_id": "sha256:aa"},
                  {"object": "file", "guid": "F9", "node_id": "sha256:aa", "source_host": None,
                   "identity_key": None},
                  _ref("sha256:aa", float("nan")), _ref("sha256:aa", float("nan"))]},
        {"name": "everything together",
         "edges": [edge, {**edge, "class": "declared", "timestamp": None}],
         "inferred": [_node("proc-1", _t(1), source_host="H", object="process", identity_key="guid",
                            identity_value="{P-1}", reason="r", method="native_guid", corroborated_by=["F1"],
                            properties={"pid": 4}, last_seen=_t(2))],
         "content": [_node("sha256:aa", _t(1), kind="file_content", identity_key="sha256_hash",
                           identity_value="aa", ref_count=1, properties={}, last_seen=_t(1))],
         "refs": [_ref("sha256:aa", "F1")]},
        {"name": "an empty store", "edges": [], "inferred": [], "content": [], "refs": []},
    ]


def _store_error_cases() -> list[dict]:
    empty = {"edges": [], "inferred": [], "content": [], "refs": []}
    return [
        {**empty, "name": "a content node with no id", "content": [{"kind": "file_content"}]},
        {**empty, "name": "an inferred node whose id is a list", "inferred": [_node(["proc-1"])]},
        {**empty, "name": "a content node whose id is an object", "content": [_node({"a": 1})]},
        {**empty, "name": "an entity reference with no guid", "refs": [{"object": "file", "node_id": "n"}]},
        {**empty, "name": "an entity reference with no object", "refs": [{"guid": "F1", "node_id": "n"}]},
        {**empty, "name": "an entity reference with no node", "refs": [{"object": "file", "guid": "F1"}]},
        {**empty, "name": "an entity reference whose guid is a list", "refs": [_ref("n", ["F1"])]},
        {**empty, "name": "edges whose times are of unlike kinds",
         "edges": [{"timestamp": 5}, {"timestamp": "2024"}]},
        {**empty, "name": "inferred nodes first seen at unlike kinds of time",
         "inferred": [_node("a", 5), _node("b", "2024")]},
        {**empty, "name": "content nodes whose ids are of unlike kinds", "content": [_node("a"), _node(5)]},
    ]


def _read(out_dir: str) -> dict:
    files = {}
    for name in _FILES:
        path = os.path.join(out_dir, name)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                files[name] = fh.read()
    return files


def _run_store(case: dict, out_dir: str) -> dict:
    st = superset.SupersetStore()
    returned = {"edges": st.insert_edges(copy.deepcopy(case["edges"])),
                "inferred": st.insert_inferred_nodes(copy.deepcopy(case["inferred"])),
                "content": st.insert_content_nodes(copy.deepcopy(case["content"])),
                "refs": st.insert_entity_refs(copy.deepcopy(case["refs"]))}
    exported = {"relationships": st.export_jsonl(out_dir), "inferred": st.export_inferred_jsonl(out_dir),
                "content": st.export_content_jsonl(out_dir)}
    return {"returned": returned, "counts": st.counts(), "exported": exported, "files": _read(out_dir),
            "entity_refs": [json.dumps(r) for r in st.entity_refs]}


_RAISES = (KeyError, TypeError, AttributeError, ValueError)


def build() -> dict:
    """Every case with what the Python module returns and writes for it."""
    doc: dict = {"generated_by": "python tests/gen_go_superset_vectors.py",
                 "rel_columns": list(superset.REL_COLUMNS), "inferred_columns": list(superset.INFERRED_COLUMNS),
                 "content_columns": list(superset.CONTENT_COLUMNS),
                 "cases": [], "error_cases": [], "store_cases": [], "store_error_cases": []}
    for case in _cases():
        edges = superset.edges_from_events(copy.deepcopy(case["events"]))
        with tempfile.TemporaryDirectory() as tmp:
            st = superset.build_from_events(tmp, copy.deepcopy(case["events"]))
            doc["cases"].append({"name": case["name"], "events": case["events"],
                                 "edges": [json.dumps(e) for e in edges],
                                 "exported": _read(tmp)["car_relationships.jsonl"],
                                 "relationships": st.counts()["relationships"]})
    for case in _error_cases():
        with tempfile.TemporaryDirectory() as tmp:
            try:
                superset.build_from_events(tmp, copy.deepcopy(case["events"]))
            except _RAISES as exc:
                doc["error_cases"].append({**case, "raises": type(exc).__name__})
            else:
                raise AssertionError(f"{case['name']}: the Python module accepted it")
    for case in _store_cases():
        with tempfile.TemporaryDirectory() as tmp:
            doc["store_cases"].append({**case, **_run_store(case, tmp)})
    for case in _store_error_cases():
        with tempfile.TemporaryDirectory() as tmp:
            try:
                _run_store(case, tmp)
            except _RAISES as exc:
                doc["store_error_cases"].append({**case, "raises": type(exc).__name__})
            else:
                raise AssertionError(f"{case['name']}: the Python store accepted it")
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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/superset.py: "
                  "run python tests/gen_go_superset_vectors.py")
            return 1
        print("go superset vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
