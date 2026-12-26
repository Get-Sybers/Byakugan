"""SSOT/utils/tree.py: a built CAR tree and the published model, as the Python tools read them.

The module is what the Elastic loader and the STIX export share. It reads the
published model and a tree's files, and asks the engine's binary for what only
the engine computes. These tests hold it to the engine without importing one:
the model it reads is the model the engine embeds, and what it asks the binary
for is the same whether the events are handed over or read from the tree.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone

import pytest
import yaml

from SSOT.utils import tree

from SSOT.utils.stix_export import stix
from go_engine import _REPO, _binary


@pytest.fixture(autouse=True)
def _engine():
    _binary()               # built once a session


def _engine_model() -> list[dict]:
    with open(os.path.join(_REPO, "go", "internal", "carmodel", "car_model.json"), encoding="utf-8") as fh:
        return json.load(fh)["objects"]


def test_the_model_read_is_the_model_the_engine_embeds():
    embedded = _engine_model()
    assert tree.objects() == [o["name"] for o in embedded]              # in the engine's order
    header = tree.header()
    assert header[:3] == ["timestamp", "car_action", "guid"] and header[-1] == "native" and len(header) == 11
    columns = tree.relationship_columns()
    assert columns[:3] == ["timestamp", "source_host", "relationship"] and "class" in columns and len(columns) == 14
    for obj in embedded:
        assert tree.object_fields(obj["name"]) == [f for f in obj["fields"] if f not in header]
        assert tree.actions(obj["name"]) == obj["actions"]
        assert tree.model()[obj["name"]]["header"] == header            # one header, in every object's file


def test_a_value_is_written_as_the_schema_says():
    """SSOT/fixtures/forms.yaml: the engine is held to the same values (go/internal/carmodel, TestForms)."""
    with open(os.path.join(tree.REPO, "SSOT", "fixtures", "forms.yaml"), encoding="utf-8") as fh:
        fixtures = yaml.safe_load(fh)
    assert set(fixtures) == set(tree.forms())
    for name, pairs in fixtures.items():
        assert {value: tree.as_written(tree.forms()[name], value) for value, _ in pairs} == dict(pairs), name
    assert tree.form_of("sha256_hash") == tree.forms()["sha256"] and tree.form_of("command_line") is None


def test_identities_are_read_from_the_model():
    md5 = "D41D8CD98F00B204E9800998ECF8427E"
    assert tree.identified("hash", f"  {md5} ") == md5.lower()
    assert tree.identified("hash", "nothex") is None and tree.identified("hash", md5[:-1]) is None
    assert tree.identified("sid", "s-1-5-21-1-2-3-1001") == "S-1-5-21-1-2-3-1001"
    assert tree.identified("sid", "S-1-5-18") is None                    # a well-known SID names no account
    assert tree.identified("luid", "0x3E8") == "0x3e8" and tree.identified("luid", "0x3e7") is None
    assert tree.identified("guid", " As Is ") == "As Is"                 # an identity whose values have no form


def test_a_tree_is_read_as_the_engine_wrote_it(tmp_path):
    (tmp_path / "car_process.jsonl").write_text(
        '{"car_action": "create", "guid": "p1", "native": {"x": 1}}\n\nnot json\n[1, 2]\n'
        '{"car_action": "create", "guid": "p2", "native": "text", "car_object": "kept"}\n', encoding="utf-8")
    (tmp_path / "car_file.jsonl").write_text('{"guid": "f1"}\n', encoding="utf-8")
    assert list(tree.read_jsonl(str(tmp_path / "absent.jsonl"))) == []
    assert [r["guid"] for r in tree.read_jsonl(str(tmp_path / "car_process.jsonl"))] == ["p1", "p2"]
    events = tree.read_events(str(tmp_path))
    assert [(e["car_object"], e["guid"], e["_native"]) for e in events] == [
        ("file", "f1", {}), ("process", "p1", {"x": 1}), ("kept", "p2", {})]      # the model's order of objects
    assert all("native" not in e for e in events)
    assert [e["guid"] for e in tree.read_events(str(tmp_path), only=["process"])] == ["p1", "p2"]


def test_timestamps_and_numbers():
    utc = lambda *a: datetime(*a, tzinfo=timezone.utc)      # noqa: E731
    assert tree.parse_ts("2024-01-02T03:04:05Z") == utc(2024, 1, 2, 3, 4, 5)
    assert tree.parse_ts(" 2024-01-02 03:04:05.5 ") == utc(2024, 1, 2, 3, 4, 5, 500000)
    assert tree.parse_ts("2024-01-02T03:04:05.123456789+01:00") == utc(2024, 1, 2, 2, 4, 5, 123456)
    assert tree.parse_ts("2024-01-02T03:04:05-0530") == utc(2024, 1, 2, 8, 34, 5)
    for bad in (None, "", 0, "yesterday", "2024-13-01T00:00:00Z", "2024-01-02"):
        assert tree.parse_ts(bad) is None
    assert [tree.to_int(v) for v in (None, 5, "5", "0x1FC", "ff", "zz", 4.7, [1])] == [None, 5, 5, 508, 255, None, 4, None]


def test_the_binary_is_found_or_missing_says_so(monkeypatch, tmp_path):
    assert os.access(tree.engine_binary(), os.X_OK)
    monkeypatch.setenv(tree.PARSE_BIN_ENV, str(tmp_path / "absent"))
    with pytest.raises(SystemExit, match="is not an executable file"):
        tree.engine_binary()
    monkeypatch.delenv(tree.PARSE_BIN_ENV)
    with pytest.raises(SystemExit, match="byakugan-parse derive: "):
        tree.engine(["derive", "--content"])                  # the engine's own refusal, in its words


def _rows() -> dict[str, list[dict]]:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    return {
        "process": [{"car_action": "create", "guid": "p1", "source_host": "H", "timestamp": "2024-01-01T00:00:00Z",
                     "exe": "cmd.exe", "image_path": "C:\\a.exe", "md5_hash": md5.upper(), "sid": "S-1-5-21-1-2-3-1001",
                     "native": {"k": "v"}}],
        "file": [{"car_action": "create", "guid": "f1", "source_host": "H", "timestamp": "2024-01-01T00:00:01Z",
                  "file_path": "C:\\a.exe", "md5_hash": md5}],
    }


def test_what_the_engine_computes_is_the_same_from_events_as_from_their_tree(tmp_path):
    for obj, rows in _rows().items():
        (tmp_path / f"car_{obj}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    events = tree.read_events(str(tmp_path))

    nodes, refs = tree.content_entities(car_dir=str(tmp_path))
    assert (nodes, refs) == tree.content_entities(events=events)
    assert {n["node_id"] for n in nodes} == {"md5:d41d8cd98f00b204e9800998ecf8427e", "sid:S-1-5-21-1-2-3-1001"}
    assert sorted((r["object"], r["guid"], r["identity_key"]) for r in refs) == [
        ("file", "f1", "md5_hash"), ("process", "p1", "md5_hash"), ("process", "p1", "sid")]
    with pytest.raises(ValueError):
        tree.content_entities()
    with pytest.raises(ValueError):
        tree.content_entities(events=events, car_dir=str(tmp_path))

    hits = tree.behaviour_hits(car_dir=str(tmp_path))
    assert hits and hits == tree.behaviour_hits(events=events)
    hit = next(h for h in hits if h.analytic_id == "CAR-2013-02-003")     # a process created from cmd.exe
    assert (hit.car_object, hit.car_action, hit.guid, hit.source_host, hit.timestamp) == (
        "process", "create", "p1", "H", "2024-01-01T00:00:00Z")
    assert hit.coverage and hit.coverage[0].technique.startswith("T") and isinstance(hit.coverage[0].tactics, list)
    assert tree.behaviour_hits(events=[]) == []


def test_the_analytics_are_the_engines():
    catalogue = tree.analytics_catalogue()
    assert catalogue is tree.analytics_catalogue() and len(catalogue) > 90
    runnable = [a for a in catalogue if a.runnable]
    assert 30 < len(runnable) < len(catalogue)
    for an in runnable:
        assert an.id.startswith("CAR-") and an.title and an.pseudocode and an.coverage and an.skip_reason is None
        assert an.car_object in tree.objects() and an.car_action in tree.actions(an.car_object)
    assert all(a.skip_reason for a in catalogue if not a.runnable)


def test_the_stix_namespaces_are_the_ones_the_engine_mints_under():
    """The seed of every deterministic id: the engine's own row identities hang
    one level under the project namespace the STIX export mints with."""
    with open(os.path.join(_REPO, "go", "internal", "ir", "ir.json"), encoding="utf-8") as fh:
        namespace = json.load(fh)["spindle"]["namespace"]
    assert (str(uuid.uuid5(uuid.NAMESPACE_URL, namespace["CAR_NS_URL"])), namespace["CAR_NS"]) == (str(stix.CAR_NS),) * 2
    assert str(uuid.uuid5(stix.CAR_NS, namespace["SPINDLE_LABEL"])) == namespace["SPINDLE_NS"]
    assert str(stix.STIX_NS) == "00abedb4-aa42-466c-9c01-fed23315a9b7"                 # STIX 2.1 §2.9
    assert stix.canonical_json({"b": 1, "a": "é"}) == '{"a":"é","b":1}'
