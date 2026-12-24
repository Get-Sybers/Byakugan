"""Record the Go store's parity vectors from the Python store.

    python tests/gen_go_store_vectors.py          # write the vectors
    python tests/gen_go_store_vectors.py --check  # exit 1 if they have drifted

go/internal/store is the Go port of byakugan/store.py. The vectors this writes
(go/internal/store/testdata/store_vectors.json) are what the Python module
does with each input: `go test` replays them, and tests/test_go_store.py holds
them in step with the Python module for as long as it exists.

Three kinds of case:

- export_cases: events -> the tree export_jsonl writes -> read_events of it
- reader_cases: hand-written files -> read_events of them
- error_cases: events insert_events refuses, and the rows it kept before that
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import carmodel, store  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "store", "testdata", "store_vectors.json")

_RICH_NATIVE = {
    "text": "caf\u00e9 \U0001f600 \"quoted\" back\\slash",
    "control": "tab\there\nnewline\u0001",
    "big": 2 ** 70,
    "negative": -42,
    "floats": [1.5, 1e-07, 1e+22, 0.1, -0.0],
    "flags": [True, False, None],
    "nested": {"z": 1, "a": {"deep": []}},
}


def _export_cases() -> list[dict]:
    one_of_each = [{"car_object": obj, "car_action": "create", "source_host": f"host-{i}"}
                   for i, obj in enumerate(carmodel.load())]
    header = {"timestamp": "2024-05-01T10:00:00Z", "car_action": "create",
              "guid": "0e6a1f8c-0000-5000-8000-000000000001",
              "owning_guid": "0e6a1f8c-0000-5000-8000-000000000002",
              "volume_guid": "{11111111-2222-3333-4444-555555555555}",
              "mac_address": "00:11:22:33:44:55", "device_serial": "SER-1",
              "link_confidence": "definitive", "source_artefact": "evtx/sysmon",
              "source_host": "WS01"}
    return [
        {"name": "one event of every object",
         "events": one_of_each},
        {"name": "every header column and rich values",
         "events": [{"car_object": "process", **header, "pid": 4242, "ppid": 4,
                     "exe": "evil.exe", "command_line": "evil.exe -a \"b c\"",
                     "image_path": "C:\\Windows\\Temp\\evil.exe",
                     "_native": _RICH_NATIVE}]},
        {"name": "what _native becomes",
         "events": [{"car_object": "file", "file_name": "absent"},
                    {"car_object": "file", "file_name": "none", "_native": None},
                    {"car_object": "file", "file_name": "empty dict", "_native": {}},
                    {"car_object": "file", "file_name": "empty list", "_native": []},
                    {"car_object": "file", "file_name": "zero", "_native": 0},
                    {"car_object": "file", "file_name": "empty string", "_native": ""},
                    {"car_object": "file", "file_name": "list", "_native": [1]},
                    {"car_object": "file", "file_name": "string", "_native": "kept"},
                    {"car_object": "file", "file_name": "number", "_native": 7},
                    {"car_object": "file", "file_name": "true", "_native": True}]},
        {"name": "keys that are not columns are dropped",
         "events": [{"car_object": "registry", "key": "HKLM\\Software\\X", "value": "v",
                     "native": {"ignored": "the store reads _native"},
                     "owning_guid_native": "transient", "owning_pid": 9, "not_a_field": 1,
                     "_native": {"kept": True}}]},
        {"name": "objects interleave and keep their order",
         "events": [{"car_object": "flow", "src_ip": "10.0.0.1", "dest_port": 443},
                    {"car_object": "process", "pid": 1},
                    {"car_object": "flow", "src_ip": "10.0.0.2", "dest_port": "443"},
                    {"car_object": "process", "pid": 2},
                    {"car_object": "flow", "src_ip": "10.0.0.3", "dest_port": None}]},
        {"name": "no events",
         "events": []},
    ]


def _reader_cases() -> list[dict]:
    return [
        {"name": "blank, unparseable and non-object lines are skipped",
         "files": {"car_process.jsonl":
                   '{"pid": 1, "native": {"a": 1}}\n'
                   '\n'
                   '   \t \n'
                   '{"pid": 2\n'
                   '[1, 2]\n'
                   '"text"\n'
                   '42\n'
                   'null\n'
                   '{"pid": 3, "native": {}} trailing\n'
                   '{"pid": 4, "native": {"b": 2}}\n'},
         "objects": None},
        {"name": "line endings: LF, CRLF, a lone CR and none at the end",
         "files": {"car_file.jsonl":
                   '{"file_name": "lf"}\n'
                   '{"file_name": "crlf"}\r\n'
                   '{"file_name": "cr"}\r'
                   '{"file_name": "last"}'},
         "objects": None},
        {"name": "whitespace around a line is stripped the way str.strip does",
         "files": {"car_file.jsonl":
                   ' \t{"file_name": "ascii"} \n'
                   '\u00a0\u2003{"file_name": "unicode spaces"}\u3000\u2028\n'
                   '\x1c{"file_name": "separators"}\x1f\n'},
         "objects": None},
        {"name": "a byte order mark is not stripped, so its line is skipped",
         "files": {"car_file.jsonl": '\ufeff{"file_name": "bom"}\n{"file_name": "next"}\n'},
         "objects": None},
        {"name": "values json.loads accepts",
         "files": {"car_flow.jsonl":
                   '{"a": 1, "a": 2, "b": 3}\n'
                   '{"big": 123456789012345678901234567890, "neg": -0, "f": 1.0, "e": 1E3}\n'
                   '{"x": NaN, "y": Infinity, "z": -Infinity, "over": 1e400}\n'
                   '{"lone": "\\ud83d", "pair": "\\ud83d\\ude00", "raw": "\U0001f600"}\n'},
         "objects": None},
        {"name": "native that is not an object becomes an empty one",
         "files": {"car_module.jsonl":
                   '{"module_name": "string", "native": "x"}\n'
                   '{"module_name": "null", "native": null}\n'
                   '{"module_name": "list", "native": [1]}\n'
                   '{"module_name": "absent"}\n'
                   '{"native": {"first": true}, "module_name": "native first"}\n'
                   '{"_native": "already here", "module_name": "both", "native": {"n": 1}}\n'},
         "objects": None},
        {"name": "car_object is added only where the line lacks it",
         "files": {"car_socket.jsonl":
                   '{"family": "inet"}\n'
                   '{"car_object": "process", "family": "kept as written"}\n'
                   '{"family": "first key wins its place", "car_object": null}\n'},
         "objects": None},
        {"name": "objects limits and orders what is read",
         "files": {"car_process.jsonl": '{"pid": 1}\n{"pid": 2}\n',
                   "car_file.jsonl": '{"file_name": "a"}\n',
                   "car_flow.jsonl": '{"src_ip": "10.0.0.1"}\n',
                   "car_nope.jsonl": '{"read": "only when asked for"}\n'},
         "objects": ["process", "thread", "nope", "file"]},
        {"name": "an empty list of objects reads nothing",
         "files": {"car_process.jsonl": '{"pid": 1}\n'},
         "objects": []},
        {"name": "a tree with no files",
         "files": {},
         "objects": None},
    ]


def _error_cases() -> list[dict]:
    return [
        {"name": "an event with no car_object", "events": [{"pid": 1}]},
        {"name": "a car_object that is not a string", "events": [{"car_object": 5}]},
        {"name": "a car_object that is null", "events": [{"car_object": None}]},
        {"name": "a car_object the model does not have", "events": [{"car_object": "nope"}]},
        {"name": "a batch that fails part way keeps the rows before the bad event",
         "events": [{"car_object": "process", "pid": 1}, {"car_object": "nope"}]},
    ]


def _read_tree(car_dir: str) -> dict[str, str]:
    tree = {}
    for name in sorted(os.listdir(car_dir)):
        with open(os.path.join(car_dir, name), encoding="utf-8", newline="") as fh:
            tree[name] = fh.read()
    return tree


def _events_lines(car_dir: str, objects) -> list[str]:
    return [json.dumps(ev) for ev in store.read_events(car_dir, objects)]


def build() -> dict:
    """Every case with what the Python store does with it."""
    doc: dict = {"generated_by": "python tests/gen_go_store_vectors.py",
                 "header": list(store.HEADER),
                 "export_cases": [], "reader_cases": [], "error_cases": []}
    for case in _export_cases():
        with tempfile.TemporaryDirectory() as tmp:
            st = store.CarStore()
            inserted = st.insert_events(case["events"])
            written = st.export_jsonl(tmp)
            doc["export_cases"].append({
                "name": case["name"], "events": case["events"], "inserted": inserted,
                "exported": written, "tree": _read_tree(tmp),
                "read_events": _events_lines(tmp, None)})
    for case in _reader_cases():
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in case["files"].items():
                with open(os.path.join(tmp, name), "w", encoding="utf-8", newline="") as fh:
                    fh.write(text)
            doc["reader_cases"].append({
                "name": case["name"], "files": case["files"], "objects": case["objects"],
                "read_events": _events_lines(tmp, case["objects"])})
    for case in _error_cases():
        st = store.CarStore()
        try:
            st.insert_events(case["events"])
        except (KeyError, TypeError) as exc:
            doc["error_cases"].append({"name": case["name"], "events": case["events"],
                                       "raises": type(exc).__name__, "kept": st.counts()})
        else:
            raise AssertionError(f"{case['name']}: insert_events accepted it")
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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/store.py: "
                  "run python tests/gen_go_store_vectors.py")
            return 1
        print("go store vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
