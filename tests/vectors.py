"""The vectors recorded from the Python reference engine before it was retired.

They sit beside the Go package that replays them (go/**/testdata/), and they
are the byte-level specification of each stage now: nothing records them again.
The same files are replayed here through the engine's binaries, so that what a
command prints is held to the record as well as what a package returns.

Also here: what a vector needs written to disk before a command can read it.
"""
from __future__ import annotations

import json
import os
import sqlite3

_GO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "go"))
_PACKAGE = {"fold": os.path.join("internal", "enrich")}

MACHINE = "8b9b9f31-6016-4b10-83ef-324b62a37898"    # the machine id the registry cases share


def load(name: str) -> dict:
    """One stage's vectors, by the name of their file: `fold` is fold_vectors.json."""
    package = _PACKAGE.get(name, os.path.join("internal", name))
    with open(os.path.join(_GO, package, "testdata", name + "_vectors.json"), encoding="utf-8") as fh:
        return json.load(fh)


def car_dbs() -> dict[str, dict]:
    """The cases of the car.db reader, by name: the statements that make each file, and its rows
    (go/anamnesis/testdata/rows.json). What the engine makes of the rows is `load("anamnesis")`."""
    with open(os.path.join(_GO, "anamnesis", "testdata", "rows.json"), encoding="utf-8") as fh:
        return {case["name"]: case for case in json.load(fh)["cases"]}


def anamnesis_db(root: str, case: dict) -> str:
    """The car.db of a reader case, written from its statements."""
    path = os.path.join(root, "memory", "IMG-7", "car.db")
    os.makedirs(os.path.dirname(path))
    conn = sqlite3.connect(path)
    for stmt in case["sql"]:
        conn.execute(stmt)
    conn.commit()
    conn.close()
    return path


def reg(asset_id, host_id=None, host_label=None, **kw) -> dict:
    """One row of the L1 physical registry."""
    return {"case_id": "lonewolf", "asset_id": asset_id, "host_id": host_id, "host_label": host_label,
            "disk_serial": None, "volume_guid": None, "image_sha256": None, "name": None,
            "registered_at": "2026-10-21T00:00:00Z", "updated_at": "2026-10-21T00:00:00Z", **kw}


def write_registry(path: str, rows: list[dict]) -> None:
    """An L1 physical registry holding the rows."""
    conn = sqlite3.connect(path)
    with open(os.path.join(_GO, "l1physical", "schema.sql"), encoding="utf-8") as fh:      # as the Go module makes one
        conn.executescript(fh.read())
    names = [row[1] for row in conn.execute("PRAGMA table_info(spindle)")]
    for r in rows:
        conn.execute(f"INSERT INTO spindle ({', '.join(names)}) VALUES ({', '.join(':' + n for n in names)})", r)  # noqa: S608
    conn.commit()
    conn.close()
