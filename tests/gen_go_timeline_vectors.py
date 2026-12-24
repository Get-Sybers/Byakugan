"""Record the Go timeline package's parity vectors from the Python timeline.

    python tests/gen_go_timeline_vectors.py          # write the vectors
    python tests/gen_go_timeline_vectors.py --check  # exit 1 if they have drifted

go/internal/timeline is the Go port of byakugan/timeline.py. The vectors this
writes (go/internal/timeline/testdata/timeline_vectors.json) hold what the
Python module answers for:

- whole trees, written from a list of their files, directories and links,
  under each set of filters: the directories it reads, the lines it writes and
  the extent it reports, or the message it stops with;
- lists of entries, in several orders: the order it puts them in, or the kind
  of error it raises;
- which timestamps are in range for a run at a given instant.

`go test` replays them, and tests/test_go_timeline.py holds them in step with
the Python module for as long as it exists.
"""
from __future__ import annotations

import json
import os
import random
import sys
import tempfile
from datetime import datetime, timedelta, timezone

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
for _p in (_REPO, os.path.dirname(os.path.abspath(__file__))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from byakugan import timeline  # noqa: E402
from port_trees import ROOT, jsonl, text, write_tree  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "timeline", "testdata", "timeline_vectors.json")
NOW = datetime(2026, 1, 1, 12, 0, 0, 250000, tzinfo=timezone.utc)

NO_FILTER = {"host": None, "after": None, "before": None, "objects_only": False, "edges_only": False}


def opts(**kw) -> dict:
    return {**NO_FILTER, **kw}


def obj(ts, **fields) -> dict:
    return {"car_object": "process", "car_action": "create", "timestamp": ts, "source_host": "HOST",
            "guid": "p-1", "native": {"EventID": 1}, **fields}


def edge(ts, **fields) -> dict:
    return {"timestamp": ts, "source_host": "HOST", "relationship": "created", "source_object": "process",
            "source_guid": "p-1", "target_object": "file", "target_guid": "f-1", "confidence": "definitive",
            "method": "native_guid", "class": "declared", **fields}


def _one_source() -> list[dict]:
    return [
        text("car_process.jsonl",
             obj("2020-01-01T00:00:02Z", guid="second"), obj("2020-01-01T00:00:01Z", guid="first"),
             obj(None, guid="no time"), {"car_action": "create", "guid": "no timestamp key"},
             obj("2020-01-01T00:00:03Z", guid="unset fields", command_line="", user=None, pid=0, elevated=False,
                 tags=[], extra={}, native={"a": None, "b": "", "c": 0, "d": False, "e": [], "f": {"g": None}}),
             obj("2020-01-01T00:00:04Z", guid="nothing left of native", native={"a": None, "b": ""}),
             obj("2020-01-01T00:00:05Z", guid="native not a record", native="text"),
             obj("2020-01-01T00:00:06Z", guid="native a list", native=[1]),
             obj("2020-01-01T00:00:07Z", guid="empty native", native={}),
             obj("2020-01-01T00:00:08Z", guid="fields named like the entry's own", kind="mine", object="mine too"),
             {"timestamp": "2020-01-01T00:00:09Z", "guid": "no car_object"},
             obj("2020-01-01T00:00:10Z", guid="car_object unset", car_object=""),
             obj("2020-01-01T00:00:11Z", guid="car_object zero", car_object=0),
             obj("2020-01-01T00:00:12Z", guid="another object's row", car_object="file")),
        text("car_relationships.jsonl",
             edge("2020-01-01T00:00:01Z"), edge(None), {"relationship": "no timestamp key"},
             {"timestamp": "2020-01-01T00:00:02Z"}, edge("2020-01-01T00:00:02Z", extra="left out", source_host=None),
             edge("2020-01-01T00:00:03Z", **{"class": "derived", "confidence": "inferred", "method": None})),
        text("car_inferred.jsonl", obj("2020-01-01T00:00:01Z", guid="an inferred node is not an event")),
        text("car_content.jsonl", {"content_id": "c-1"}, obj("2020-01-01T00:00:01Z", guid="content with a time")),
        text("car_.jsonl", {"timestamp": "2020-01-01T00:00:13Z", "guid": "a file with no object in its name"}),
        text("car_made_up.jsonl", {"timestamp": "2020-01-01T00:00:14Z", "guid": "an object the model does not have"}),
        text("car_file.jsonl.bak", obj("2020-01-01T00:00:01Z", guid="not a tree file")),
        text("timeline.jsonl", obj("2020-01-01T00:00:01Z", guid="an earlier timeline")),
        {"dir": "car_directory.jsonl"}, {"link": "car_gone.jsonl", "to": "nowhere"},
        {"file": "car_file.jsonl", "text": "\n  \nnot json\n[1]\n7\n" + jsonl(obj("2020-01-01T00:00:15Z", car_object="file"))
         + json.dumps(obj("2020-01-01T00:00:16Z", car_object="file", guid="cr")) + "\r"
         + json.dumps(obj("2020-01-01T00:00:17Z", car_object="file", guid="no line end"))},
    ]


def _many_sources() -> list[dict]:
    return [
        text("b/car_process.jsonl", obj("2020-01-01T00:00:02Z", guid="b", source_host="B")),
        text("a/deep/er/car_process.jsonl", obj("2020-01-01T00:00:01Z", guid="deep", source_host="A")),
        text("a/car_relationships.jsonl", edge("2020-01-01T00:00:01Z", source_host="A")),
        text("a-b/car_file.jsonl", obj("2020-01-01T00:00:03Z", car_object="file", source_host="A")),
        text(".hidden/car_process.jsonl", obj("2020-01-01T00:00:04Z", guid="in a hidden directory")),
        text("a/.hidden/car_process.jsonl", obj("2020-01-01T00:00:04Z", guid="in a hidden directory, deeper")),
        text("_staging/car_process.jsonl", obj("2020-01-01T00:00:05Z", guid="staging")),
        {"link": "linked", "to": "b"}, {"dir": "empty"},
        text("notes/readme.txt", {"not": "a tree"}),
    ]


def _looped() -> list[dict]:
    """A link that leads back up the tree: the glob goes round it until the
    system refuses the path, and every time round is one more source."""
    return [text("a/car_process.jsonl", obj("2020-01-01T00:00:01Z", guid="a")),
            text("b/car_file.jsonl", obj("2020-01-01T00:00:02Z", car_object="file", guid="b")),
            {"link": "a/up", "to": ".."}]


def _trees() -> list[tuple[str, str, list[dict], list[dict]]]:
    """(name, the path below the root to read, the entries, the option sets)."""
    filters = [NO_FILTER, opts(objects_only=True), opts(edges_only=True), opts(host="HOST"), opts(host=""),
               opts(host="nobody"), opts(after="2020-01-01T00:00:03Z"), opts(before="2020-01-01 00:00:03.000"),
               opts(after="2020-01-01T01:00:02+01:00", before="2020-01-01T00:00:10.5Z"),
               opts(after="2020-01-01T00:00:20Z", before="2020-01-01T00:00:01Z"),
               opts(after="soon"), opts(before=""), opts(after=" 2020-01-01T00:00:03Z\n"), opts(after="2020-01-01"),
               opts(before="it's \"late\""), opts(after="tab\there"), opts(objects_only=True, edges_only=True)]
    few = [NO_FILTER, opts(host="A"), opts(edges_only=True)]
    root_and_below = [text("car_process.jsonl", obj("2020-01-01T00:00:01Z", guid="root"))] + _many_sources()
    return [
        ("one source", "", _one_source(), filters),
        ("one source, named with a slash at its end", "src/", [{**e, **{k: "src/" + e[k] for k in ("file", "dir", "link") if k in e}}
                                                              for e in _one_source()], [NO_FILTER]),
        ("many sources under a tree", "", _many_sources(), few),
        ("many sources, read from one of them", "a", _many_sources(), few),
        ("many sources, read through a link", "linked", _many_sources(), [NO_FILTER]),
        ("a link back up the tree is read again each time round", "", _looped(), [NO_FILTER]),
        ("a tree whose root is a source too: only the root is read", "", root_and_below, few),
        ("no tree", "", [{"dir": "empty"}, text("notes/readme.txt", {"a": 1})], [NO_FILTER]),
        ("a directory that is not there", "absent", [{"dir": "empty"}], [NO_FILTER]),
        ("a path with a quote in it", "it's", [{"dir": "it's"}], [NO_FILTER]),
        ("relationships and nothing else", "", [text("car_relationships.jsonl", edge("2020-01-01T00:00:01Z"))], few),
        ("a tree with only a hidden source", "", [text(".h/car_process.jsonl", obj("2020-01-01T00:00:01Z"))], [NO_FILTER]),
        ("a file that is not UTF-8", "", [{"file": "car_process.jsonl", "hex": b'{"timestamp": "2020-01-01T00:00:01Z", "x": "\xff"}\n'.hex()}],
         [NO_FILTER]),
    ]


def _stamps() -> list:
    """Timestamps in every shape the engine's lanes write them, and shapes that are not timestamps."""
    return ["2020-01-01T00:00:00Z", "2020-01-01 00:00:00", "2020-01-01T00:00:00+00:00", "2020-01-01T01:00:00+01:00",
            "2019-12-31T23:00:00-0100", "2020-01-01T00:00:00.000000Z", "2020-01-01T00:00:00.0000001Z",
            "2020-01-01T00:00:00.5", "2020-01-01T00:00:00.500000Z", "2020-01-01T00:00:00.4999999",
            "2020-01-01T00:00:01Z", " 2020-01-01T00:00:01Z ", "2020-01-01T00:00:01Z\n", "2019-12-31T23:59:59.999999Z",
            "1970-01-01T00:00:00Z", "2106-02-07T06:28:15Z", "9999-12-31T23:59:59Z", "0001-01-01T00:00:00Z",
            "2020-02-30T00:00:00Z", "2020-01-01T24:00:00Z", "2020-01-01", "soon", "Soon", "", " ", "2020", "z"]


def _entry(ts, n: int, kind: str = "object") -> dict:
    return ({"timestamp": ts, "kind": kind, "object": "process", "guid": f"g-{n}"} if kind == "object" else
            {"timestamp": ts, "kind": kind, "source_host": None, "relationship": "created", "source_object": "process",
             "source_guid": f"g-{n}", "target_object": None, "target_guid": None, "confidence": None, "method": None})


def _sorts() -> list[tuple[str, list[dict], dict]]:
    rng = random.Random(155)
    mixed = [_entry(ts, n, kind) for n, ts in enumerate(_stamps()) for kind in ("object", "relationship")]
    rng.shuffle(mixed)
    twins = [_entry("2020-01-01T00:00:00Z", 1), _entry("2020-01-01 00:00:00", 1), _entry("2020-01-01T00:00:00Z", 1),
             _entry("2020-01-01T00:00:00Z", 1, "relationship"), _entry("2020-01-01T00:00:00Z", 0, "relationship"),
             {"timestamp": "2020-01-01T00:00:00Z", "kind": "object", "object": "process", "guid": "g-1", "nested": {"b": 1, "a": [{"z": 1, "y": 2}]}},
             {"timestamp": "2020-01-01T00:00:00Z", "kind": "object", "object": "process", "guid": "\u00e9"},
             {"timestamp": "2020-01-01T00:00:00Z", "kind": "object", "object": "process", "guid": "\U0001f600"},
             {"timestamp": "2020-01-01T00:00:00Z", "kind": "object", "object": "process", "guid": "~"},
             {"timestamp": "2020-01-01T00:00:00Z", "kind": "other", "object": "process", "guid": "g-1"},
             {"timestamp": "2020-01-01T00:00:00Z", "kind": None}, {"timestamp": "2020-01-01T00:00:00Z"}]
    # The same content with its keys in another order ties to the last: such
    # entries stay in the order they came in, and each is written as it came.
    reordered = [{"kind": "object", "timestamp": "2020-01-01T00:00:00Z", "guid": "g-1", "object": "process"},
                 _entry("2020-01-01T00:00:00Z", 1),
                 {"timestamp": "2020-01-01T00:00:00Z", "kind": "object", "object": "process", "guid": "g-1", "nested": {"a": [{"y": 2, "z": 1}], "b": 1}},
                 {"guid": "g-1", "object": "process", "kind": "object", "timestamp": "2020-01-01T00:00:00Z"}]
    numbers = [{"timestamp": t, "kind": "object", "n": n} for n, t in enumerate([5, 1.5, 0, True, False, 2 ** 70, -1, 5.0, 1])]
    words = [{"timestamp": t, "kind": k, "n": n} for n, (t, k) in enumerate(
        [("b", "object"), ("a", "relationship"), ("a", "object"), ("B", "object"), ("", "object"), (0, "object"),
         ([], "relationship"), ({}, "object"), (False, "object"), ("\u00e9", "object"), ("\U0001f600", "object"), ("~", "object")])]
    hosts = [{**_entry("2020-01-01T00:00:00Z", n), "source_host": h} for n, h in enumerate(["A", "a", "", None, 5, ["A"], "A "])]
    out = [("every shape of timestamp, objects and edges", mixed, NO_FILTER),
           ("entries that tie on their instant", twins, NO_FILTER),
           ("entries that differ only in the order of their keys", reordered + twins, NO_FILTER),
           ("the same, the other way round", list(reversed(reordered + twins)), NO_FILTER),
           ("timestamps that are numbers, a zero among them, which is no timestamp", numbers, NO_FILTER),
           ("timestamps that are numbers", [e for e in numbers if e["timestamp"]], NO_FILTER),
           ("timestamps that are words, or nothing", words, NO_FILTER),
           ("a number and a word cannot be ordered", [numbers[0], words[0]], NO_FILTER),
           ("a number and a word, with read timestamps between", [numbers[0], _entry("2020-01-01T00:00:00Z", 1), words[0]], NO_FILTER),
           ("one timestamp that is an object", [{"timestamp": {"a": 1}, "kind": "object"}, _entry("2020-01-01T00:00:00Z", 1)], NO_FILTER),
           ("two timestamps that are the same object", [{"timestamp": {"a": 1}, "kind": "object", "n": 2}, {"timestamp": {"a": 1}, "kind": "object", "n": 1}], NO_FILTER),
           ("two timestamps that are different objects", [{"timestamp": {"a": 1}, "kind": "object"}, {"timestamp": {"a": 2}, "kind": "object"}], NO_FILTER),
           ("a window leaves out what it cannot place", mixed, opts(after="2019-12-31T23:59:59.999999Z", before="2020-01-01T00:00:00.5Z")),
           ("a window with one end", mixed, opts(before="2020-01-01T00:00:00Z")),
           ("hosts", hosts, opts(host="A")), ("the empty host", hosts, opts(host="")),
           ("only objects", mixed, opts(objects_only=True)), ("only edges", mixed, opts(edges_only=True)),
           ("nothing", [], NO_FILTER)]
    for seed in range(4):                      # the same entries in other orders give the same timeline
        again = list(mixed) + list(twins)
        random.Random(seed).shuffle(again)
        out.append((f"everything, in order {seed}", again, NO_FILTER))
    return out


def _lines(rows: list[dict]) -> list[str]:
    return [json.dumps(e, default=str) for e in rows]


def _extent(rows: list[dict]) -> dict:
    return timeline.span(rows, NOW)


def _from_entries(entries: list[dict], o: dict) -> list[dict]:
    """What the timeline does with entries that come from elsewhere than the tree."""
    rows = [e for e in entries
            if not (e.get("kind") == "relationship" and o["objects_only"])
            and not (e.get("kind") != "relationship" and o["edges_only"])]
    return timeline._filter_and_sort(rows, o["host"], o["after"], o["before"])      # noqa: SLF001


def build() -> dict:
    """Every case with what the Python module answers for it."""
    doc: dict = {"generated_by": "python tests/gen_go_timeline_vectors.py", "now": NOW.isoformat(),
                 "trees": [], "sorts": [], "in_range": []}
    for name, below, entries, option_sets in _trees():
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, entries)
            path = os.path.join(tmp, below) if below else tmp
            case = {"name": name, "path": below, "entries": entries,
                    "stores": [s.replace(tmp, ROOT) for s in timeline._find_stores(path)], "runs": []}   # noqa: SLF001
            for o in option_sets:
                run = {"options": o}
                try:
                    rows = timeline.build_timeline(path, o["host"], o["after"], o["before"], o["objects_only"], o["edges_only"])
                    run.update({"lines": _lines(rows), "extent": _extent(rows)})
                except SystemExit as exc:
                    run["stops"] = str(exc).replace(tmp, ROOT)
                except Exception as exc:                                   # noqa: BLE001 - the kind is the vector
                    run["raises"] = type(exc).__name__
                case["runs"].append(run)
            doc["trees"].append(case)
    for name, entries, o in _sorts():
        case = {"name": name, "entries": entries, "options": o}
        try:
            rows = _from_entries(entries, o)
            case.update({"lines": _lines(rows), "extent": _extent(rows)})
        except SystemExit as exc:
            case["stops"] = str(exc)
        except Exception as exc:                                           # noqa: BLE001
            case["raises"] = type(exc).__name__
        doc["sorts"].append(case)
    edges = [timeline.SPAN_FLOOR, timeline.SPAN_FLOOR - timedelta(microseconds=1), NOW + timeline.SPAN_SKEW,
             NOW + timeline.SPAN_SKEW + timedelta(microseconds=1), NOW, NOW + timedelta(days=365)]
    for ts in _stamps() + [d.isoformat() for d in edges] + [d.strftime("%Y-%m-%d %H:%M:%S.%f") for d in edges] + [None, 5, 0, [], {}, True]:
        doc["in_range"].append({"timestamp": ts, "want": timeline.in_range({"timestamp": ts}, NOW)})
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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/timeline.py: "
                  "run python tests/gen_go_timeline_vectors.py")
            return 1
        print("go timeline vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
