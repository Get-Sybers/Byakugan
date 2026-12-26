"""The registry of a case's evidence, `L1-physical.db`: its table is the schema's, and the engine reads it.

The table is written in SSOT/model/spindle/l1_physical.yaml. What makes it (go/l1physical/schema.sql) is generated
from there, and `make drift` says whether it is up to date. Here is that SQLite makes that very table of it, what
the build finds in a table that the module could not write, and that the engine's reader (`byakugan-l1physical`)
gives a registry as it was written.

That the module writes every column and reads it back is its own test (go/l1physical), and so are the key of an
asset and the cleaned name. How the machines of a case are told apart is the engine's (go/internal/crosssource).
"""
from __future__ import annotations

import os
import shutil
import sqlite3

import pytest

import vectors
from engine import l1physical
from go_engine import _REPO
from SSOT.utils.generator import build, registry_files


def test_the_table_is_the_schemas():
    of = registry_files.registry(build.Model())
    with open(os.path.join(_REPO, registry_files.DDL), encoding="utf-8") as fh:
        ddl = fh.read()
    conn = sqlite3.connect(":memory:")
    conn.executescript(ddl)
    conn.executescript(ddl)                                 # on a registry that is there already
    columns = conn.execute(f"PRAGMA table_info({of.table})").fetchall()          # number, name, type, not null, default, place in the key
    assert [c[1] for c in columns] == list(of.columns)
    assert {c[1] for c in columns if c[3]} == {name for name, slot in of.columns.items() if slot.required}
    assert [name for _, name in sorted((c[5], c[1]) for c in columns if c[5])] == of.key
    assert conn.execute("PRAGMA user_version").fetchone()[0] == of.version
    conn.close()


def test_what_other_programs_rely_on_is_as_it_was():
    """Two engines and DX have written such files. A change here needs the next version of the table."""
    of = registry_files.registry(build.Model())
    assert (of.file, of.table, of.version, of.key) == (l1physical.DB_FILE_NAME, "spindle", 1, ["case_id", "asset_id"])
    assert list(of.columns) == ["case_id", "asset_id", "host_id", "host_label", "disk_serial", "volume_guid", "image_sha256",
                                "name", "registered_at", "updated_at"]


@pytest.mark.parametrize(("old", "new", "found"), [
    ("sqlite_file: .L1-physical.db", "sqlite_file: L1-physical.db",
     ": `sqlite_file` starts with a dot: the engine would take L1-physical.db for a source"),
    ("      sqlite_version: 1\n", "", ": the registry names its `sqlite_version`"),
    ("idx_spindle_host (case_id, host_id)", "case_id, host_id", ": `sqlite_index` is the index's name, and its columns in brackets"),
    ("(case_id, host_id)", "(case_id, host)", ": host is not one of its columns"),
    ("        - asset_id\n", "        - asset\n", ": asset is not one of its columns"),
    ("        - asset_id\n", "        - asset_id\n        - host_id\n", ".host_id: it is in the key, so it is `required`"),
    ("    unique_keys:\n", "    unique_keys:\n      machine:\n        unique_key_slots:\n        - case_id\n",
     ": a row has one key, in `unique_keys`: it has 2"),
    ("      disk_serial:\n", "      disk_serial:\n        range: integer\n", ".disk_serial: a column of the registry is a text"),
    ("        description: The GUID of the volume.\n", "", ".volume_guid: a column has a description"),
    ("      volume_guid:\n", "      volumeGuid:\n", ".volumeGuid: a name is lowercase snake_case"),
    ("        description: The GUID of the volume.\n        annotations:\n",
     "        description: The GUID of the volume.\n        annotations:\n          es_type: keyword\n",
     ".volume_guid: `es_type` is not for a column of the registry"),
])
def test_a_table_that_cannot_be_is_found(tmp_path, old, new, found):
    root = tmp_path / "model"
    shutil.copytree(os.path.dirname(build.SCHEMA), root, ignore=shutil.ignore_patterns("sources", "__pycache__"))
    path = root / "spindle" / "l1_physical.yaml"
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, old
    path.write_text(text.replace(old, new), encoding="utf-8")
    assert f"{registry_files.CLASS}{found}" in registry_files.problems(build.Model(str(root / "byakugan.yaml")))


def test_read_path_round_trips(tmp_path):
    db = str(tmp_path / l1physical.DB_FILE_NAME)
    rows = [vectors.reg("SER123", "mg-1", "WIN-1M3263ACE5D", case_id="case-A", disk_serial="SER123"),
            vectors.reg("VOLX", "mg-1", case_id="case-A", volume_guid="VOLX"), vectors.reg("OTHER", case_id="case-B")]
    vectors.write_registry(db, rows)
    assert l1physical.spindles(db) == rows and l1physical.spindles(db, "case-A") == rows[:2]
    assert list(l1physical.spindles(db)[0]) == list(registry_files.registry(build.Model()).columns)      # every column, in table order
    assert l1physical.get(db, "case-A", "SER123") == rows[0]
    assert l1physical.get(db, "case-A", "missing") is None


def test_reading_leaves_the_registry_as_it_was(tmp_path):
    """The engine opens a registry read-only: the file is the same afterwards,
    and nothing is left beside it."""
    db = tmp_path / l1physical.DB_FILE_NAME
    vectors.write_registry(str(db), [vectors.reg("SER", disk_serial="SER")])
    before = db.read_bytes()
    assert len(l1physical.spindles(str(db), "lonewolf")) == 1
    assert db.read_bytes() == before and sorted(p.name for p in tmp_path.iterdir()) == [l1physical.DB_FILE_NAME]


def test_a_registry_that_is_not_there_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        l1physical.spindles(str(tmp_path / "nope.db"))
