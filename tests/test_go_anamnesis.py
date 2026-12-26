"""A memory image's car.db: its rows as stored, and the events the engine makes of them.

Two programs do it. `byakugan-anamnesis` reads the SQLite file and prints its rows, and knows nothing of the
model; `byakugan-parse anamnesis` starts it and makes the events. Held to the record of the Python reader they
replaced:

- the rows are what Python's own sqlite3 reads, with each value's type;
- the events are the vectors recorded from the Python reader before it was retired, over real SQLite files,
  and what that reader refused is refused;
- the interchange fixture (a real build_car_schema shape) is read as the record holds, and its rows through
  the store are the object files of the build.

The Go unit tests replay the same vectors against each package; these drive the built binaries.
"""
from __future__ import annotations

import json
import sqlite3
import subprocess

import pytest

import golden
import port_sources
import vectors
from engine import sibling_binary
from go_engine import _binary as _engine_binary

_DOC = vectors.load("anamnesis")
_CAR_DBS = vectors.car_dbs()


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8")


def _reader(*args: str) -> subprocess.CompletedProcess:
    return _run([sibling_binary("byakugan-anamnesis", "anamnesis"), *args])


def _events(car_db: str, image_name: str | None = None) -> subprocess.CompletedProcess:
    sibling_binary("byakugan-anamnesis", "anamnesis")         # the engine starts it
    return _run([_engine_binary(), "anamnesis", "--in", car_db, *(["--image", image_name] if image_name else [])])


def _stored(car_db: str) -> list[dict]:
    """Every row of the file, by Python's own sqlite3."""
    con = sqlite3.connect(car_db)
    out = []
    for (table,) in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        cur = con.execute(f'SELECT * FROM "{table}"')         # noqa: S608
        columns = [described[0] for described in cur.description]
        out += [{"table": table, "row": dict(zip(columns, row, strict=True))} for row in cur]
    con.close()
    return out


@pytest.mark.parametrize("name", list(_CAR_DBS))
def test_the_reader_prints_the_rows_as_they_are_stored(name, tmp_path):
    car_db = vectors.anamnesis_db(str(tmp_path), _CAR_DBS[name])
    proc = _reader("--in", car_db)
    assert (proc.returncode, proc.stdout.splitlines()) == (0, _CAR_DBS[name]["rows"]), proc.stderr
    # repr tells 1 from 1.0 and from "1"
    assert repr([json.loads(line) for line in proc.stdout.splitlines()]) == repr(_stored(car_db))


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_the_events_are_the_vectors(case, tmp_path):
    assert case["rows"] == _CAR_DBS[case["name"]]["rows"]      # both halves are tested on the same rows
    proc = _events(vectors.anamnesis_db(str(tmp_path), _CAR_DBS[case["name"]]), case["image_name"])
    assert (proc.returncode, proc.stdout.splitlines()) == (0, case["events"]), proc.stderr


def test_what_the_python_reader_refused_is_refused(tmp_path):
    for n, case in enumerate(_DOC["error_cases"]):
        root = tmp_path / str(n)
        root.mkdir()
        proc = _events(vectors.anamnesis_db(str(root), _CAR_DBS[case["name"]]))
        assert proc.returncode == 1 and "anamnesis:" in proc.stderr, case["name"]
    assert _reader().returncode == 2 and _run([_engine_binary(), "anamnesis"]).returncode == 2
    for read in (lambda path: _reader("--in", path), _events):
        missing = read(str(tmp_path / "absent" / "car.db"))
        assert missing.returncode == 1 and not (tmp_path / "absent").exists()


def test_the_side_table_is_not_read(tmp_path):
    """A table that is not an object's: the engine tells the reader to leave it out, so what it holds cannot
    stop a build."""
    car_db = vectors.anamnesis_db(str(tmp_path), {"sql": [
        "CREATE TABLE \"driver\" (event_id INTEGER PRIMARY KEY, \"native\", \"driver_name\")",
        "INSERT INTO \"driver\" (\"driver_name\") VALUES ('d1')",
        "CREATE TABLE \"image_context\" (\"key\", \"value\")", "INSERT INTO \"image_context\" VALUES ('blob', x'00ff')"]})
    assert "a BLOB has no place" in _reader("--in", car_db).stderr
    proc = _events(car_db)
    assert proc.returncode == 0 and [json.loads(line)["car_object"] for line in proc.stdout.splitlines()] == ["driver"]


def test_the_interchange_database_reads_as_recorded_and_stores_as_the_build_does(tmp_path):
    car_db = port_sources.anamnesis_source(tmp_path)
    go_lines = _events(car_db).stdout.splitlines()
    golden.check("anamnesis", "interchange", golden.digest("".join(line + "\n" for line in go_lines)))
    assert len(go_lines) >= 4

    # the events through the store: the files the store wrote for the record
    go_dir = str(tmp_path / "go")
    proc = subprocess.run([_engine_binary(), "store-export", "--in", "-", "--out-dir", go_dir],
                          input="".join(line + "\n" for line in go_lines),
                          capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
    golden.check("anamnesis", "interchange/stored", {"printed": proc.stdout, "tree": golden.tree(go_dir)})
