"""The L1-physical registry: the DDL byakugan owns, and the engine's read path.

Holds the schema source of truth and the reader honest: the DDL executes, the
committed artifact matches the renderer (the drift gate the Go module depends
on), and a registry made from that DDL is read by the engine's reader
(`byakugan-l1physical`) as it was written.

The per-asset key and the cleaned name are the Go module's own tests
(go/l1physical, TestAssetIDPrecedence and TestCleanName), and the host
reconciliation the engine's (go/internal/crosssource,
TestReconcileHostsReusesNativeIDs).
"""
from __future__ import annotations

import os
import sqlite3

import pytest

from SSOT.utils.generator import l1physical_ddl
from engine import l1physical


def test_render_ddl_executes():
    conn = sqlite3.connect(":memory:")
    conn.executescript(l1physical_ddl.render_ddl())
    cols = [r[1] for r in conn.execute("PRAGMA table_info(spindle)")]
    assert cols == [name for name, _decl, _p in l1physical_ddl.COLUMNS]
    assert conn.execute("PRAGMA user_version").fetchone()[0] == l1physical_ddl.SCHEMA_VERSION
    conn.close()


def test_committed_ddl_in_sync():
    # The drift gate: `python -m SSOT.utils.generator.snapshots` must have been run. The Go
    # module embeds this very file, so a stale commit would ship a wrong schema.
    assert l1physical_ddl.verify_ddl() == [], (
        "go/l1physical/schema.sql is stale — run `python -m SSOT.utils.generator.snapshots` "
        "(or `python -m SSOT.utils.generator.l1physical_ddl --out go/l1physical/schema.sql`)")
    assert os.path.exists(l1physical_ddl.DDL_PATH)


def _make_db(path: str, rows: list[dict]) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(l1physical_ddl.render_ddl())
    for r in rows:
        conn.execute(
            "INSERT INTO spindle (case_id, asset_id, host_id, host_label, "
            "disk_serial, volume_guid, image_sha256, name, registered_at, updated_at) "
            "VALUES (:case_id, :asset_id, :host_id, :host_label, :disk_serial, "
            ":volume_guid, :image_sha256, :name, :ts, :ts)",
            {"host_id": None, "host_label": None, "disk_serial": None,
             "volume_guid": None, "image_sha256": None, "name": None,
             "ts": "2026-10-21T00:00:00Z", **r})
    conn.commit()
    conn.close()


def test_read_path_round_trips(tmp_path):
    db = str(tmp_path / l1physical.DB_FILE_NAME)
    _make_db(db, [
        {"case_id": "case-A", "asset_id": "SER123", "host_id": "mg-1",
         "host_label": "WIN-1M3263ACE5D", "disk_serial": "SER123"},
        {"case_id": "case-A", "asset_id": "VOLX", "host_id": "mg-1",
         "volume_guid": "VOLX"},
        {"case_id": "case-B", "asset_id": "OTHER"},
    ])
    rows = l1physical.spindles(db, "case-A")
    assert [r["asset_id"] for r in rows] == ["SER123", "VOLX"]
    assert list(rows[0]) == [name for name, _decl, _p in l1physical_ddl.COLUMNS]      # every column, in table order
    one = l1physical.get(db, "case-A", "SER123")
    assert one["host_id"] == "mg-1" and one["host_label"] == "WIN-1M3263ACE5D" and one["volume_guid"] is None
    assert l1physical.get(db, "case-A", "missing") is None
    assert [r["case_id"] for r in l1physical.spindles(db)] == ["case-A", "case-A", "case-B"]


def test_reading_leaves_the_registry_as_it_was(tmp_path):
    """The engine opens a registry read-only: the file is the same afterwards,
    and nothing is left beside it."""
    db = tmp_path / l1physical.DB_FILE_NAME
    _make_db(str(db), [{"case_id": "c", "asset_id": "SER", "disk_serial": "SER"}])
    before = db.read_bytes()
    assert len(l1physical.spindles(str(db), "c")) == 1
    assert db.read_bytes() == before and sorted(p.name for p in tmp_path.iterdir()) == [l1physical.DB_FILE_NAME]


def test_a_registry_that_is_not_there_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        l1physical.spindles(str(tmp_path / "nope.db"))


def test_db_file_name_is_dot_prefixed():
    assert l1physical.DB_FILE_NAME == l1physical_ddl.DB_FILE_NAME == ".L1-physical.db"
    assert l1physical.DB_FILE_NAME.startswith(".")
