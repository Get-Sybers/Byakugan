"""Record the Go fold's parity vectors from the Python fold.

    python tests/gen_go_fold_vectors.py          # write the vectors
    python tests/gen_go_fold_vectors.py --check  # exit 1 if they have drifted

go/internal/enrich (fold.go) is the Go port of fold and _merge_into in
byakugan/enrich.py. The vectors this writes
(go/internal/enrich/testdata/fold_vectors.json) hold, for each list of events,
the rows the Python fold returns, one json.dumps line each. `go test` replays
them, and tests/test_go_fold.py holds them in step with the Python module for
as long as it exists.
"""
from __future__ import annotations

import copy
import json
import os
import sys

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import enrich  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "enrich", "testdata", "fold_vectors.json")


def _ev(guid="G1", artefact="a", **fields) -> dict:
    ev = {"car_object": "process", "car_action": "create", "source_host": "H",
          "guid": guid, "source_artefact": artefact}
    ev.update(fields)
    return ev


def _cases() -> list[dict]:
    many = [_ev(artefact=f"src{n}", pid=n, _native={"spindle_ref": {"record": n}}) for n in range(70)]
    return [
        {"name": "rows of different events are left alone",
         "events": [_ev("G1", pid=1), _ev("G2", pid=2), _ev("G3", pid=3)]},
        {"name": "two rows of one event fold additively",
         "events": [_ev(artefact="a", pid=1, exe="a.exe", user=None, command_line="",
                        _native={"x": 1, "kept": "base"}),
                    _ev(artefact="b", pid=1, exe="b.exe", user="alice", command_line="a.exe /x",
                        image_path="C:\\a.exe", _native={"x": 2, "y": 3, "kept": "base"})]},
        {"name": "three contributors, one of them twice",
         "events": [_ev(artefact="a", pid=1), _ev(artefact="b", pid=2), _ev(artefact="a", pid=3),
                    _ev(artefact="c", pid=1, exe="c.exe")]},
        {"name": "a row with no guid never folds",
         "events": [_ev(None, pid=1), _ev(None, pid=1),
                    {"car_object": "process", "car_action": "create", "source_host": "H", "pid": 1},
                    {"car_object": "process", "car_action": "create", "source_host": "H", "pid": 1}]},
        {"name": "an empty guid is an identity",
         "events": [_ev("", artefact="a", pid=1), _ev("", artefact="b", exe="e.exe")]},
        {"name": "the key is host, object, guid, action, target and access level",
         "events": [_ev(pid=1), _ev(car_action="terminate"), _ev(source_host="OTHER"),
                    _ev(car_object="file"), _ev(target_guid="T1"), _ev(target_guid="T2"),
                    _ev(access_level="read"), _ev(access_level="write"),
                    _ev(artefact="b", target_guid="T1", exe="folds into the T1 row"),
                    _ev(artefact="b", access_level="read", exe="folds into the read row"),
                    _ev(artefact="b", exe="folds into the first row")]},
        {"name": "values that print alike are not a conflict, the rest are",
         "events": [_ev(artefact="a", pid=1, ppid=1, exe=True, user=1.5, sid=None, fqdn=0,
                        _native={"int": 1, "float": 1, "bool": True, "list": [1, "a"],
                                 "list2": [1], "dict": {"a": 1, "b": 2}, "text": "[1]",
                                 "differs": [1, 2], "nested": {"k": [1, {"z": None}]}}),
                    _ev(artefact="b", pid="1", ppid=1.0, exe="True", user="1.5", sid="S-1-5-18",
                        fqdn="0", _native={"int": "1", "float": 1.0, "bool": 1, "list": [1, "a"],
                                           "list2": [1.0], "dict": {"b": 2, "a": 1}, "text": [1],
                                           "differs": [2, 1],
                                           "nested": {"k": [1, {"z": None}]}})]},
        {"name": "the fold's own native keys and the record reference are not merged",
         "events": [_ev(artefact="a", _native={"own": 1}),
                    _ev(artefact="b", _native={"coalesced_sources": ["x", "y"],
                                               "coalesced_conflicts": {"pid": []},
                                               "contributions": 5, "contributed_by": [{"source_artefact": "x"}],
                                               "spindle_ref": {"record": 9}, "other": 2})]},
        {"name": "rows that were folded before count what they already hold",
         "events": [_ev(artefact="a", _native={"contributions": 3,
                                               "contributed_by": [{"source_artefact": "a"},
                                                                  {"source_artefact": "p"},
                                                                  {"source_artefact": "q"}],
                                               "coalesced_sources": ["a", "p", "q"],
                                               "coalesced_conflicts": {"pid": [{"source_artefact": "p", "value": 7}]}},
                        pid=1),
                    _ev(artefact="b", pid=2, _native={"spindle_ref": {"record": 4}}),
                    _ev(artefact="p", pid=7)]},
        {"name": "the record reference travels with its contributor",
         "events": [_ev(artefact="a", _native={"spindle_ref": {"container": "c1", "record": 1}}),
                    _ev(artefact="b", _native={"spindle_ref": {"container": "c2", "record": 2}}),
                    _ev(artefact="c", _native={"spindle_ref": None})]},
        {"name": "contributed_by is capped and contributions are not",
         "events": many},
        {"name": "numbers that are equal are one key",
         "events": [_ev(1, artefact="int"), _ev(1.0, artefact="float"), _ev(True, artefact="bool"),
                    _ev("1", artefact="text"), _ev(2.5, artefact="x"), _ev(2.5, artefact="y"),
                    _ev(0, artefact="zero"), _ev(False, artefact="false"), _ev(-0.0, artefact="negative zero")]},
        {"name": "most_populated keeps the fullest row, the first of equals",
         "mode": "most_populated",
         "events": [_ev(artefact="a", pid=1, _native={"ignored": 1}, _private=1),
                    _ev(artefact="b", pid=1, exe="b.exe", user=""),
                    _ev(artefact="c", pid=1, exe="c.exe", user=None),
                    _ev("G2", artefact="lone")]},
        {"name": "_native absent or empty on a row",
         "events": [_ev(artefact="a", pid=1),
                    _ev(artefact="b", exe="e.exe", _native=None),
                    _ev(artefact="c", user="u", _native={}),
                    _ev("G2", artefact="a", _native={}), _ev("G2", artefact="b", _native={"k": 1})]},
        {"name": "rows that name no artefact",
         "events": [{"car_object": "file", "guid": "F1", "file_name": "a"},
                    {"car_object": "file", "guid": "F1", "file_path": "/a"},
                    {"car_object": "file", "guid": "F1", "source_artefact": None, "md5_hash": "m"}]},
        {"name": "rows keep first-seen order",
         "events": [_ev("G2", artefact="a"), _ev("G1", artefact="a"), _ev("G3"), _ev("G1", artefact="b"),
                    _ev("G2", artefact="b"), _ev(None), _ev("G1", artefact="c")]},
        {"name": "no events",
         "events": []},
    ]


def _error_cases() -> list[dict]:
    return [
        {"name": "an unknown mode", "mode": "newest", "events": [_ev()]},
        {"name": "an event with no car_object", "events": [{"guid": "G1"}]},
        {"name": "a key value that is a list", "events": [_ev(["G1"])]},
        {"name": "a key value that is an object", "events": [_ev(target_guid={"a": 1})]},
        {"name": "_native that is a list on the row folded into",
         "events": [_ev(artefact="a", _native=[1]), _ev(artefact="b")]},
        {"name": "_native that is null on the row folded into",
         "events": [_ev(artefact="a", _native=None), _ev(artefact="b")]},
        {"name": "_native that is a list on a row folded in",
         "events": [_ev(artefact="a"), _ev(artefact="b", _native=[1])]},
        {"name": "coalesced_sources that is not a list",
         "events": [_ev(artefact="a", _native={"coalesced_sources": "a"}), _ev(artefact="b")]},
        {"name": "contributions that is not a number",
         "events": [_ev(artefact="a", _native={"contributions": "3"}), _ev(artefact="b")]},
    ]


def build() -> dict:
    """Every case with the rows the Python fold returns for it."""
    doc: dict = {"generated_by": "python tests/gen_go_fold_vectors.py",
                 "key": enrich.dedupe_key(), "default_mode": enrich.dedupe_rules().get("fold"),
                 "cases": [], "error_cases": []}
    for case in _cases():
        out = enrich.fold(copy.deepcopy(case["events"]), case.get("mode"))
        doc["cases"].append({"name": case["name"], "mode": case.get("mode"),
                             "events": case["events"], "folded": [json.dumps(ev) for ev in out]})
    for case in _error_cases():
        try:
            enrich.fold(copy.deepcopy(case["events"]), case.get("mode"))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            doc["error_cases"].append({"name": case["name"], "mode": case.get("mode"),
                                       "events": case["events"], "raises": type(exc).__name__})
        else:
            raise AssertionError(f"{case['name']}: the Python fold accepted it")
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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/enrich.py: "
                  "run python tests/gen_go_fold_vectors.py")
            return 1
        print("go fold vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
