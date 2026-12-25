"""L1-physical — the artefact spindle-identity registry byakugan OWNS.

The physical half of Layer 1 (`L1-physical.db`): a SQLite registry whose schema
byakugan defines and both engines (godaemonhunter, gowindowlicker) and DX
consume. One row per artefact/asset holds the evidence *spindle* — host -> disk
-> volume -> image — captured at mount/collection time (the gomount manifest +
gohost / the SOFTWARE-hive MachineGuid), so a single, queryable thing names the
flat output (`<subtool>/<asset-id>.jsonl`) and stamps every record, superseding
the fragile per-lane host string that `docs/CAR-CrossSource.md` calls the master
blocker ("host identity fragmented across lanes") and `evidence-spine` FM-2
("cases collide"). The knowledge-registry brief and byakugan#136 scope it.

This module is the schema's source of truth and byakugan's own READ path:

* `render_ddl()` renders the DDL from the column definitions below — the single
  renderer. `python SSOT/model/generate.py` writes it to the artifact the Go shared
  module embeds and this module reads, so the two consumers share one DDL and
  `verify_ddl()` fails on drift (the same discipline `byakugan.spindle --check`
  holds the spindle snapshot to).
* the reader (`connect`, `spindles`, `get`, `reconcile_hosts`) opens a per-case
  registry read-only and lets byakugan R2 reconcile host identity over the raw,
  as-is rows — reusing `byakugan.native_ids` for the canonicalisation it already
  owns (volume GUID, device/disk serial), never a second copy of those rules.

Stdlib only (sqlite3) — byakugan's runtime deps do not grow. The SQLite *write*
mechanics live in the Go shared module (go/l1physical), not here.

Decision 3 (byakugan ratifies): store the raw per-asset spindle + the OS-native
`host_id` (MachineGuid / machine-id / hw-UUID) AS-IS; byakugan R2 reconciles at
read time; no cross-OS unification in v1.

    python -m byakugan.l1physical [--out PATH] [--check]
"""
from __future__ import annotations

import os
import re
import sqlite3

from . import native_ids
# the schema and its renderer are the generator's (SSOT/utils/generator/l1physical_ddl.py)
from .l1physical_ddl import (COLUMNS, DB_FILE_NAME, DDL_PATH, KEY_COLUMNS, SCHEMA_VERSION,  # noqa: F401
                             STAMP_FIELDS, TABLE, load_ddl, main, render_ddl, verify_ddl, write_ddl)


# --------------------------------------------------------------------------- #
# The per-asset key = the flat-output leaf.
# --------------------------------------------------------------------------- #
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def _blank(value: object) -> bool:
    """byakugan's blank rule: None, "", whitespace and "-" are all blank."""
    if value is None:
        return True
    s = str(value).strip()
    return s == "" or s == "-"


def clean_name(name: object) -> str:
    """The cleaned item-name fallback rung: a filesystem-safe leaf. Conservative
    — basename, non-[A-Za-z0-9._-] collapsed to '_', stripped of leading/trailing
    separators; "" when nothing survives. Mirrors go/l1physical CleanName."""
    if _blank(name):
        return ""
    s = str(name).strip().replace("\\", "/")
    s = s.rsplit("/", 1)[-1]
    s = _UNSAFE.sub("_", s).strip("._-")
    return s


def asset_id(disk_serial: object = None, volume_guid: object = None,
             image_sha256: object = None, name: object = None) -> str:
    """The per-asset key: the first non-blank of disk_serial > volume_guid >
    image_sha256 > cleaned name (exactly the flat leaf). "" when none apply."""
    for value in (disk_serial, volume_guid, image_sha256):
        if not _blank(value):
            return str(value).strip()
    return clean_name(name)


# --------------------------------------------------------------------------- #
# The read path — byakugan R2 reconciles host identity over the as-is rows.
# --------------------------------------------------------------------------- #
def connect(db_path: str) -> sqlite3.Connection:
    """Open a per-case registry READ-ONLY (mode=ro — a read never creates or
    mutates the store, the .registry.db discipline). Rows come back as mappings."""
    if not os.path.exists(db_path):
        raise FileNotFoundError(db_path)
    uri = "file:" + os.path.abspath(db_path) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def spindles(conn: sqlite3.Connection, case_id: str | None = None) -> list[dict]:
    """Every spindle row (optionally scoped to one case), as dicts."""
    sql = f"SELECT * FROM {TABLE}"  # noqa: S608 — TABLE is a module constant
    params: tuple = ()
    if case_id is not None:
        sql += " WHERE case_id = ?"
        params = (case_id,)
    sql += " ORDER BY case_id, asset_id"
    return [dict(row) for row in conn.execute(sql, params)]


def get(conn: sqlite3.Connection, case_id: str, asset_id_: str) -> dict | None:
    """One spindle row by its per-asset key, or None."""
    row = conn.execute(
        f"SELECT * FROM {TABLE} WHERE case_id = ? AND asset_id = ?",  # noqa: S608
        (case_id, asset_id_)).fetchone()
    return dict(row) if row is not None else None


def reconcile_hosts(conn: sqlite3.Connection,
                    case_id: str | None = None) -> dict[str, dict]:
    """R2's host-identity reconciliation over the as-is rows: group assets by the
    stable OS-native `host_id` (the master-blocker fix — the key that is the same
    whoever parsed the image), collecting the fragmented human labels and the
    *canonical* volume GUIDs / disk serials byakugan.native_ids already defines.
    Keyed by host_id; rows with no host_id are grouped under "" (un-joinable —
    CAR-CrossSource: empty host is never fused). Canonicalisation happens HERE,
    at reconcile time, not at write time (decision 3: rows are stored as-is)."""
    hosts: dict[str, dict] = {}
    for row in spindles(conn, case_id):
        hid = (row.get("host_id") or "").strip()
        h = hosts.setdefault(hid, {
            "host_id": hid, "labels": set(), "assets": [],
            "volume_guids": set(), "disk_serials": set()})
        h["assets"].append(row["asset_id"])
        if not _blank(row.get("host_label")):
            h["labels"].add(str(row["host_label"]).strip())
        canon_vol = native_ids.canonical(row.get("volume_guid"))
        if canon_vol:
            h["volume_guids"].add(canon_vol)
        canon_serial = native_ids.as_serial(row.get("disk_serial"))
        if canon_serial:
            h["disk_serials"].add(canon_serial)
    return hosts


# --------------------------------------------------------------------------- #
# CLI — mirror byakugan.spindle: --check (drift gate) / --out (write).
# --------------------------------------------------------------------------- #


if __name__ == "__main__":
    raise SystemExit(main())
