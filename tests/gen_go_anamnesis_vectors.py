"""Record the Go Anamnesis reader's parity vectors from the Python reader.

    python tests/gen_go_anamnesis_vectors.py          # write the vectors
    python tests/gen_go_anamnesis_vectors.py --check  # exit 1 if they have drifted

go/anamnesis is the Go port of load_anamnesis_car in byakugan/readers.py. Each
case here is a car.db given as the SQL that builds it; the vectors
(go/anamnesis/testdata/anamnesis_vectors.json) hold the events the Python
reader returns for it, one json.dumps line each. `go test` builds the same
database and replays them, and tests/test_go_anamnesis.py holds them in step
with the Python reader for as long as it exists.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import readers  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "anamnesis", "testdata", "anamnesis_vectors.json")

# the header columns Anamnesis writes on every object table
_HEADER = ["timestamp", "car_action", "guid", "owning_pid", "owning_offset", "owning_guid",
           "parent_pid", "parent_guid", "link_confidence", "source_plugin", "source_image",
           "native"]


def _lit(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, (int, float)):
        return repr(v)
    return "'" + str(v).replace("'", "''") + "'"


def _table(name: str, props: list[str]) -> str:
    cols = ", ".join(f'"{c}"' for c in _HEADER + props)
    return f'CREATE TABLE "{name}" (event_id INTEGER PRIMARY KEY, {cols})'


def _row(name: str, **values) -> str:
    cols = ", ".join(f'"{c}"' for c in values)
    return f'INSERT INTO "{name}" ({cols}) VALUES ({", ".join(_lit(v) for v in values.values())})'


_CONTEXT = ["CREATE TABLE image_context (source_image TEXT, source_plugin TEXT, record TEXT)",
            "INSERT INTO image_context VALUES ('IMG-7', 'cmdline', '{\"raw\": \"never translated\"}')"]


def _cases() -> list[dict]:
    proc = ["hostname", "pid", "ppid", "exe", "user", "command_line"]
    mod = ["hostname", "pid", "module_name", "image_path"]
    return [
        {"name": "definitive links are handed on, heuristic ones are not",
         "sql": [_table("process", proc),
                 _row("process", timestamp="2024-05-01T10:00:00Z", car_action="create", guid="G-P1",
                      link_confidence=None, source_plugin="pslist", source_image="IMG-7",
                      native='{"offset": 4096}', hostname="WS01", pid=4, exe="System"),
                 _row("process", timestamp="2024-05-01T10:00:01Z", car_action="create", guid="G-P2",
                      parent_pid=4, parent_guid="G-P1", link_confidence="definitive",
                      source_plugin="pslist", native='{"offset": 8192}', hostname="WS01", pid=100,
                      ppid=4, exe="evil.exe", command_line="evil.exe /x"),
                 _row("process", guid="G-P3", parent_pid=4, parent_guid="G-P1",
                      link_confidence="heuristic", source_plugin="psscan", hostname="WS01", pid=200),
                 _row("process", guid="G-P4", parent_guid="", link_confidence="definitive",
                      source_plugin="pslist", hostname="WS01", pid=300),
                 _row("process", guid="G-P5", parent_guid="G-P1", link_confidence="definitive",
                      native='{"ParentProcessGuid": "already set"}', hostname="WS01", pid=400),
                 _table("module", mod),
                 _row("module", guid="G-M1", owning_pid=100, owning_offset=8192, owning_guid="G-P2",
                      link_confidence="definitive", source_plugin="dlllist", hostname="WS01",
                      pid=100, module_name="x.dll", image_path="C:\\x.dll"),
                 _row("module", guid="G-M2", owning_pid=100, owning_guid="G-P2",
                      link_confidence="heuristic", source_plugin="dlllist", hostname="WS01"),
                 _row("module", guid="G-M3", owning_guid=None, link_confidence="definitive"),
                 _row("module", guid="G-M4", owning_guid="", link_confidence="definitive"),
                 *_CONTEXT]},
        {"name": "what native becomes",
         "sql": [_table("module", mod),
                 _row("module", module_name="object", native='{"a": 1, "b": [1.5, null, "x"]}'),
                 _row("module", module_name="broken", native='{"a": 1'),
                 _row("module", module_name="null column", native=None),
                 _row("module", module_name="empty text", native=""),
                 _row("module", module_name="list", native="[1, 2]"),
                 _row("module", module_name="spaced", native=' \t{"spaced": true}\n'),
                 _row("module", module_name="integer column", native=5),
                 _row("module", module_name="real column", native=1.5),
                 _row("module", module_name="zero", native=0),
                 _row("module", module_name="json string", native='"text"'),
                 _row("module", module_name="json null", native="null"),
                 _row("module", module_name="json number", native="42"),
                 _row("module", module_name="duplicate keys", native='{"k": 1, "k": 2}'),
                 _row("module", module_name="unicode", native='{"caf\u00e9": "\U0001f600"}')]},
        {"name": "the source artefact and the source host fall back",
         "sql": [_table("driver", ["hostname", "driver_name"]),
                 _row("driver", driver_name="plugin and host", source_plugin="modules", hostname="WS01"),
                 _row("driver", driver_name="neither"),
                 _row("driver", driver_name="empty text", source_plugin="", hostname=""),
                 _row("driver", driver_name="zeros", source_plugin=0, hostname=0),
                 _row("driver", driver_name="numbers", source_plugin=5, hostname=7),
                 _row("driver", driver_name="real", source_plugin=1.5, hostname=2.5)]},
        {"name": "user is folded to its canonical token",
         "sql": [_table("process", proc)] + [
             _row("process", pid=n, user=u) for n, u in enumerate(
                 ["Local System", "NT AUTHORITY\\SYSTEM", "LocalService", "NetworkService",
                  "Local Service", "CORP\\alice", "alice", "", None, "S-1-5-18", "  padded  ",
                  "BUILTIN\\Administrators", 5, 1.5])]},
        {"name": "values keep the type SQLite stored",
         "sql": ['CREATE TABLE "file" (event_id INTEGER PRIMARY KEY, "timestamp" TIMESTAMP, '
                 '"car_action", "source_plugin", "source_image", "native", "source_host", '
                 '"created" DATETIME, "day" DATE, "count" INTEGER, "ratio" REAL, "label" TEXT, '
                 '"anything")',
                 _row("file", timestamp="2020-01-01 00:00:00", car_action="create",
                      source_image="dropped", source_host="set by a column",
                      created="2020-01-02T03:04:05Z", day="2020-01-03", count=9223372036854775807,
                      ratio=1.0, label="caf\u00e9 \U0001f600", anything="007"),
                 _row("file", timestamp="not a time", created="2020-01-02 03:04:05.123456",
                      day="03/01/2020", count=-1, ratio=1e+300, label="", anything=0),
                 _row("file", count=0, ratio=0.1, label="'quoted' \"double\" back\\slash",
                      anything=-0.5),
                 _row("file", count="text in an integer column", ratio="text", anything=None)]},
        {"name": "tables are read in the order they were created",
         "sql": [_table("thread", ["tid"]), _table("driver", ["driver_name"]),
                 *_CONTEXT, _table("authentication", ["user"]),
                 _row("authentication", user="Local System"), _row("driver", driver_name="d1"),
                 _row("thread", tid=2), _row("thread", tid=1), _row("driver", driver_name="d2")]},
        {"name": "the image name is used when given",
         "image_name": "IMG-GIVEN",
         "sql": [_table("driver", ["hostname", "driver_name"]),
                 _row("driver", driver_name="no host"),
                 _row("driver", driver_name="own host", hostname="WS09")]},
        {"name": "a table that is not a CAR object is still read",
         "sql": [_table("not_car", ["x"]), _row("not_car", x=1)]},
        {"name": "a database with no tables",
         "sql": []},
    ]


def _error_cases() -> list[dict]:
    return [
        {"name": "a definitive parent link with a native that is not an object",
         "sql": [_table("process", ["pid"]),
                 _row("process", pid=1, parent_guid="G-P1", link_confidence="definitive",
                      native="[1, 2]")]},
    ]


def _build_db(root: str, case: dict) -> str:
    path = os.path.join(root, "memory", "IMG-7", "car.db")
    os.makedirs(os.path.dirname(path))
    conn = sqlite3.connect(path)
    for stmt in case["sql"]:
        conn.execute(stmt)
    conn.commit()
    conn.close()
    return path


def build() -> dict:
    """Every case with the events the Python reader returns for it."""
    doc: dict = {"generated_by": "python tests/gen_go_anamnesis_vectors.py",
                 "path": "memory/IMG-7/car.db", "cases": [], "error_cases": []}
    for case in _cases():
        with tempfile.TemporaryDirectory() as tmp:
            events = readers.load_anamnesis_car(_build_db(tmp, case), case.get("image_name"))
        doc["cases"].append({"name": case["name"], "image_name": case.get("image_name"),
                             "sql": case["sql"], "events": [json.dumps(ev) for ev in events]})
    for case in _error_cases():
        with tempfile.TemporaryDirectory() as tmp:
            try:
                readers.load_anamnesis_car(_build_db(tmp, case))
            except AttributeError as exc:
                doc["error_cases"].append({"name": case["name"], "sql": case["sql"],
                                           "raises": type(exc).__name__})
            else:
                raise AssertionError(f"{case['name']}: the Python reader accepted it")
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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/readers.py: "
                  "run python tests/gen_go_anamnesis_vectors.py")
            return 1
        print("go anamnesis vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
