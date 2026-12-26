"""The Anamnesis interchange contract (docs/Anamnesis-Interchange.md): how a
`car.db`, the finished CAR Anamnesis writes for a memory image, becomes this
store's events.

The shape of a `car.db` is the schema's (`SSOT/model/car/car_db.yaml`, and the
objects' own fields). Both repositories take it from there: the reader here
from the model the engine embeds, and Anamnesis's store from the Go package
that gives the same model out (`go/carmodel`), which it imports at a pinned version.
Neither keeps a copy, so there is no copy to compare: these tests build a
`car.db` as the schema describes it and hold the translation to it.

- every documented translation rule, on the reader's events
  (`readers.load_anamnesis_car`);
- the same file through the full per-file pipeline (`pipeline.process_file`),
  asserted on the exported `car_<object>.jsonl` / `car_relationships.jsonl`.
"""
from __future__ import annotations

import json
import os
import sqlite3

from engine import pipeline, readers, superset
from SSOT.utils import tree


def _shape() -> dict:
    """The shape of a car.db, as generated from the schema: {"key", "header", "tables"}."""
    with open(tree.GO_MODEL, encoding="utf-8") as fh:
        return json.load(fh)["car_db"]


def _columns(obj: str) -> list:
    """The columns of an object's table after its key, as Anamnesis's store
    lays them out (`cols()` in internal/store/store.go): the header, then the
    object's own fields in alphabetical order, without those the header
    already has (a process's `guid` and `parent_guid`)."""
    header = _shape()["header"]
    with open(tree.GO_MODEL, encoding="utf-8") as fh:
        fields = next(o["fields"] for o in json.load(fh)["objects"] if o["name"] == obj)
    return header + sorted(f for f in fields if f not in header)


def _make_anamnesis_car_db(path: str, tables: dict, extra: dict | None = None) -> None:
    """A car.db of the schema's shape, populated with `tables` ({object:
    [{column: value, ...}, ...]}), plus one row in each table that is not an
    object's. `extra` adds columns the schema does not have ({object: [name]})."""
    shape = _shape()
    conn = sqlite3.connect(path)
    for obj, rows in tables.items():
        cols = _columns(obj) + (extra or {}).get(obj, [])
        for row in rows:
            assert set(row) <= set(cols), sorted(set(row) - set(cols))    # a typo here would go unseen
        colsql = ", ".join(f'"{c}"' for c in cols)
        conn.execute(f'CREATE TABLE "{obj}" ({shape["key"]} INTEGER PRIMARY KEY, {colsql})')
        placeholders = ", ".join("?" for _ in cols)
        for row in rows:
            conn.execute(f'INSERT INTO "{obj}" ({colsql}) VALUES ({placeholders})',
                        [row.get(c) for c in cols])
    # what a plugin gave that has no place in the model: never translated
    for table, cols in shape["tables"].items():
        conn.execute(f'CREATE TABLE "{table}" ({", ".join(f"{c} TEXT" for c in cols)})')
        conn.execute(f'INSERT INTO "{table}" VALUES ({", ".join("?" for _ in cols)})',
                    [f"some {c}" for c in cols])
    conn.commit()
    conn.close()


# A parent (P1) + child (P2) process, a module spoke (M1) owned by P2, and a
# standalone driver (D1) — every link (P2.parent_guid, M1.owning_guid) already
# resolved by ANAMNESIS itself (memory-offset-based), exactly as its store
# writes it. P1/P2/M1 share one host, so the pipeline-passthrough test's
# owner/parent re-resolution has a candidate to find (see that test's
# docstring); D1 carries no `hostname` of its own and no owner, in a family
# the other rows don't touch, purely to exercise the image-name fallback in
# isolation (translation-only test, below — it never reaches enrich there).
_P1_GUID = "proc-fffff8a000001040"
_P2_GUID = "proc-fffff8a000002080"
_M1_GUID = "mod-fffff8a000003000"
_D1_GUID = "drv-fffff8a000004500"


def _fixture_tables() -> dict:
    return {
        "process": [
            {"timestamp": "2024-06-01T00:00:00Z", "car_action": "create", "guid": _P1_GUID,
             "link_confidence": None, "source_plugin": "pslist", "source_image": "IMG-7",
             "native": json.dumps({"offset": "0xfffff8a000001040"}),
             "pid": 100, "ppid": 4, "exe": "winlogon.exe",
             "image_path": r"C:\Windows\winlogon.exe", "hostname": "WORKSTATION1",
             "user": "Local System"},
            {"timestamp": "2024-06-01T00:00:05Z", "car_action": "create", "guid": _P2_GUID,
             "parent_pid": 100, "parent_guid": _P1_GUID, "link_confidence": "definitive",
             "source_plugin": "pslist", "source_image": "IMG-7", "native": "{}",
             "pid": 200, "ppid": 100, "exe": "evil.exe",
             "image_path": r"C:\Users\bob\evil.exe", "hostname": "WORKSTATION1", "user": "bob"},
        ],
        "module": [
            {"timestamp": "2024-06-01T00:00:06Z", "car_action": "load", "guid": _M1_GUID,
             "owning_pid": 200, "owning_offset": 2147483648, "owning_guid": _P2_GUID,
             "link_confidence": "definitive", "source_plugin": "ldrmodules",
             "source_image": "IMG-7", "native": json.dumps({"foo": "bar"}),
             "pid": 200, "module_name": "evil.dll", "image_path": r"C:\Users\bob\evil.dll",
             "base_address": "0x7ffe0000", "hostname": "WORKSTATION1"},
        ],
        "driver": [
            {"timestamp": "2024-06-01T00:00:02Z", "car_action": "load", "guid": _D1_GUID,
             "link_confidence": None, "source_plugin": "modules", "source_image": "IMG-7",
             "native": "{}", "module_name": "evildrv.sys",
             "image_path": r"C:\Windows\System32\drivers\evildrv.sys"},   # no hostname, no owner
        ],
    }


# --------------------------------------------------------------------------- #
# the translation: readers.load_anamnesis_car in isolation
# --------------------------------------------------------------------------- #
def test_load_anamnesis_car_translation_rules(tmp_path):
    image_dir = tmp_path / "memory" / "IMG-7"
    image_dir.mkdir(parents=True)
    car_db = str(image_dir / "car.db")
    _make_anamnesis_car_db(car_db, _fixture_tables())

    events = readers.load_anamnesis_car(car_db)
    assert len(events) == 4                              # image_context is never translated
    by_guid = {e["guid"]: e for e in events}
    p1, p2, m1, d1 = (by_guid[_P1_GUID], by_guid[_P2_GUID],
                     by_guid[_M1_GUID], by_guid[_D1_GUID])

    # the key (Anamnesis's own SQLite row number) is dropped, never carried through
    for ev in (p1, p2, m1, d1):
        assert _shape()["key"] not in ev

    # car_object = the table name; car_action passes through verbatim
    assert p1["car_object"] == "process" and p1["car_action"] == "create"
    assert m1["car_object"] == "module" and m1["car_action"] == "load"
    assert d1["car_object"] == "driver" and d1["car_action"] == "load"

    # source_artefact = "memory/" + source_plugin
    assert p1["source_artefact"] == "memory/pslist"
    assert m1["source_artefact"] == "memory/ldrmodules"
    assert d1["source_artefact"] == "memory/modules"

    # source_host: the row's OWN hostname property wins when present (P1/P2/M1);
    # falls back to the image name (the car.db's parent directory) when absent (D1)
    assert p1["source_host"] == "WORKSTATION1" and p2["source_host"] == "WORKSTATION1"
    assert m1["source_host"] == "WORKSTATION1"
    assert d1["source_host"] == "IMG-7"

    # native: JSON-decoded into `_native`; the raw `native` column name is gone.
    # P2's is no longer merely the decoded empty blob: a definitive PROCESS->
    # PARENT link (below) is surfaced into it as ParentProcessGuid — the same
    # key enrich's tier 1 reads off a native Sysmon record.
    assert p1["_native"] == {"offset": "0xfffff8a000001040"}
    assert m1["_native"] == {"foo": "bar"}                     # unaffected: owner rides owning_guid_native, not _native
    assert p2["_native"] == {"ParentProcessGuid": _P1_GUID}
    for ev in (p1, p2, m1, d1):
        assert "native" not in ev

    # owning_guid_native carries Anamnesis's OWN resolved owning_guid ONLY when
    # Anamnesis itself called the link "definitive" (a resolved _EPROCESS
    # pointer, Sysmon-ProcessGuid strength) — so enrich's tier-1 check can
    # trust it exactly the way it trusts a natively-carried sensor guid (see
    # docs/Anamnesis-Interchange.md "The second enrich pass" — the
    # definitive-confidence fix). P1/D1 carry no definitive owner link at all;
    # P2's OWN link (definitive) is a PARENT link, not an owner link — parent
    # rides in _native.ParentProcessGuid (above), not this field — so its
    # owning_guid_native is still None. Only M1 (a definitive spoke->owner
    # link) surfaces one here.
    assert p1["owning_guid_native"] is None
    assert p2["owning_guid_native"] is None
    assert d1["owning_guid_native"] is None
    assert m1["owning_guid_native"] == _P2_GUID

    # links Anamnesis minted are passed through 1:1 at this stage, verbatim,
    # confidence included
    assert p2["parent_guid"] == _P1_GUID and p2["link_confidence"] == "definitive"
    assert m1["owning_guid"] == _P2_GUID and m1["link_confidence"] == "definitive"
    assert m1["owning_pid"] == 200

    # every other Anamnesis column passes through as a CAR property, verbatim
    assert p1["exe"] == "winlogon.exe" and p1["pid"] == 100
    assert m1["module_name"] == "evil.dll" and m1["base_address"] == "0x7ffe0000"

    # memory's friendly principal rendering folds to the shared canonical
    # token (readers.py's own normalize._canon_user pass); a real account
    # name is untouched
    assert p1["user"] == "SYSTEM"                         # "Local System" -> SYSTEM
    assert p2["user"] == "bob"


def test_the_reader_takes_the_shape_of_a_car_db_from_the_schema(tmp_path):
    """What is a header column, and which table is not an object's, is the
    schema's to say. A column it does not know is a property of the object,
    as it always was; the plugin and image columns never come through as one."""
    car_db = str(tmp_path / "car.db")
    tables = {"driver": [{"car_action": "load", "guid": _D1_GUID, "source_plugin": "modules",
                          "source_image": "IMG-7", "owning_offset": "18446735827372048448",
                          "native": "{}", "image_path": "a.sys", "newer_column": "kept"}]}
    _make_anamnesis_car_db(car_db, tables, extra={"driver": ["newer_column"]})
    (event,) = readers.load_anamnesis_car(car_db)
    assert event["image_path"] == "a.sys" and event["newer_column"] == "kept"
    assert event["owning_offset"] == "18446735827372048448"        # above a signed 64-bit number: text
    assert not {"source_plugin", "source_image", _shape()["key"]} & set(event)


# --------------------------------------------------------------------------- #
# the translation: the FULL pipeline passthrough
# --------------------------------------------------------------------------- #
def test_anamnesis_passthrough_survives_the_full_pipeline(tmp_path):
    """readers.load_anamnesis_car feeds `pipeline.process_file` (the "name ==
    car.db" passthrough route) exactly like every other source feeds it: the
    SAME second enrich pass (fold, null-only inheritance, owner/parent
    resolution) runs over these rows too — memory rows join the relationship
    timeline and logs-car.* through the same one pipeline, not a special
    case. THE DEFINITIVE-CONFIDENCE FIX: a DEFINITIVE Anamnesis link (P2's
    parent, M1's owner) is surfaced as the transient native-guid signal
    enrich's tier 1 already trusts (see readers.py), so the pass CONFIRMS —
    rather than re-derives via its own pid+time-window heuristic — the exact
    guid Anamnesis already minted, AND keeps `link_confidence: "definitive"`
    intact all the way into the exported car_<object>.jsonl. P1 carries no
    parent link at all (ppid 4 matches no process in this source): an honest
    null, untouched either way.
    """
    image_dir = tmp_path / "memory" / "IMG-7"
    image_dir.mkdir(parents=True)
    car_db = str(image_dir / "car.db")
    _make_anamnesis_car_db(car_db, _fixture_tables())

    out_dir = str(tmp_path / "out")
    result = pipeline.process_file(car_db, out_dir)
    assert result["artefacts"] == ["memory (passthrough)"]
    assert result["objects"] == {"process": 2, "module": 1, "driver": 1}

    with open(os.path.join(out_dir, "car_process.jsonl"), encoding="utf-8") as fh:
        procs = {row["guid"]: row for row in (json.loads(line) for line in fh)}
    with open(os.path.join(out_dir, "car_module.jsonl"), encoding="utf-8") as fh:
        modules = {row["guid"]: row for row in (json.loads(line) for line in fh)}

    p1, p2, m1 = procs[_P1_GUID], procs[_P2_GUID], modules[_M1_GUID]

    # the guids/owning_guid/parent_guid Anamnesis minted survive UNCHANGED
    # into the exported car_<object>.jsonl
    assert p1["guid"] == _P1_GUID and p2["guid"] == _P2_GUID and m1["guid"] == _M1_GUID
    assert p2["parent_guid"] == _P1_GUID          # confirmed via the native-guid (tier-1) signal
    assert m1["owning_guid"] == _P2_GUID          # confirmed via the native-guid (tier-1) signal
    assert p1["parent_guid"] is None              # ppid 4 matches no process in this source: honest null

    # ... and link_confidence SURVIVES intact — the fix: no longer re-stamped
    # "heuristic" by the pass's own pid-window tier, because tier 1 (not
    # tier 2) is what resolved these links this time
    assert p2["link_confidence"] == "definitive"
    assert m1["link_confidence"] == "definitive"

    # the superset edges reference the SAME (unchanged) guids, and their
    # `method` reflects the tier that actually resolved them (native_guid,
    # not pid_window) now that confidence survives
    rel_path = os.path.join(out_dir, "car_relationships.jsonl")
    with open(rel_path, encoding="utf-8") as fh:
        edges = [json.loads(line) for line in fh]
    by_pair = {(e["source_object"], e["source_guid"], e["target_object"], e["target_guid"]): e
              for e in edges}

    verbs = superset.rules()                    # the cascade's verbs, as the model writes them
    parent_verb = verbs["edges"]["parent_process"]
    owner_verb = (verbs["spoke_owner"].get("module") or {}).get("load") or verbs["default_spoke_verb"]
    assert ("process", _P1_GUID, "process", _P2_GUID) in by_pair
    parent_edge = by_pair[("process", _P1_GUID, "process", _P2_GUID)]
    assert parent_edge["relationship"] == parent_verb
    assert parent_edge["confidence"] == "definitive" and parent_edge["method"] == "native_guid"
    assert ("process", _P2_GUID, "module", _M1_GUID) in by_pair
    owner_edge = by_pair[("process", _P2_GUID, "module", _M1_GUID)]
    assert owner_edge["relationship"] == owner_verb
    assert owner_edge["confidence"] == "definitive" and owner_edge["method"] == "native_guid"
