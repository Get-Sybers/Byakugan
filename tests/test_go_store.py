"""The Go row store (go/internal/store) against the Python one it ports.

Three checks, each of which fails if the two stores stop writing the same
bytes:

- the committed vectors are what byakugan/store.py does today, and the CAR
  model the Go engine embeds is the model Python loads;
- the Go binary's store-export and store-read reproduce every vector;
- on real builds (Sysmon, the framework tree, an Anamnesis car.db) the tree
  the Go store writes from the pipeline's own events equals the tree the
  pipeline wrote, and both read it back the same.

`go test ./internal/store` replays the same vectors without Python.
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

import gen_go_store_vectors as gen
from byakugan import build_data_model, carmodel, pipeline, store
from go_engine import _binary
from processed_fixtures import write_framework_tree


def _go(*argv: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    proc = subprocess.run([_binary(), *argv], input=stdin, capture_output=True,
                          text=True, encoding="utf-8")
    assert proc.returncode == 0, f"byakugan-parse {' '.join(argv)}: {proc.stderr}"
    return proc


def _object_files(car_dir: str) -> dict[str, bytes]:
    """The car_<object>.jsonl files of a tree, by name (not the relationship
    or inferred files, which the store does not write)."""
    out = {}
    for obj in carmodel.load():
        path = os.path.join(car_dir, f"car_{obj}.jsonl")
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                out[os.path.basename(path)] = fh.read()
    return out


def _go_export(events: list[dict], out_dir: str) -> dict:
    """store-export over the events as a stage would hand them on: one
    json.dumps line each, a value JSON cannot carry written as str()."""
    lines = "".join(json.dumps(ev, default=str) + "\n" for ev in events)
    return json.loads(_go("store-export", "--in", "-", "--out-dir", out_dir, stdin=lines).stdout)


def test_committed_vectors_are_what_the_python_store_does():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_store_vectors.py"


def test_go_embeds_the_model_python_loads():
    with open(build_data_model.GO_MODEL_PATH, encoding="utf-8") as fh:
        committed = fh.read()
    assert committed == build_data_model.go_model(), (
        "run python -m byakugan.build_data_model --write-go-model")
    doc = json.loads(committed)
    assert [o["name"] for o in doc["objects"]] == list(carmodel.load())
    assert {o["name"]: o["fields"] for o in doc["objects"]} == {
        name: spec["fields"] for name, spec in carmodel.load().items()}


@pytest.mark.parametrize("case", gen.build()["export_cases"], ids=lambda c: c["name"])
def test_binary_reproduces_export_vectors(case, tmp_path):
    out = str(tmp_path / "car")
    summary = _go_export(case["events"], out)
    assert summary == {"exported": case["exported"]}
    assert list(summary["exported"]) == list(case["exported"])
    got = {name: open(os.path.join(out, name), encoding="utf-8", newline="").read()
           for name in sorted(os.listdir(out))}
    assert got == case["tree"]
    assert _go("store-read", "--car-dir", out).stdout.splitlines() == case["read_events"]


@pytest.mark.parametrize("case", [c for c in gen.build()["reader_cases"] if c["objects"] != []],
                         ids=lambda c: c["name"])
def test_binary_reproduces_reader_vectors(case, tmp_path):
    for name, text in case["files"].items():
        with open(tmp_path / name, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    argv = ["store-read", "--car-dir", str(tmp_path)]
    if case["objects"] is not None:
        argv += ["--objects", ",".join(case["objects"])]
    assert _go(*argv).stdout.splitlines() == case["read_events"]


def test_binary_refuses_what_the_python_store_refuses(tmp_path):
    for case in gen.build()["error_cases"]:
        lines = "".join(json.dumps(ev) + "\n" for ev in case["events"])
        proc = subprocess.run([_binary(), "store-export", "--in", "-", "--out-dir", str(tmp_path / "x")],
                              input=lines, capture_output=True, text=True)
        assert proc.returncode == 1, case["name"]
        assert "store:" in proc.stderr, case["name"]
    bad = subprocess.run([_binary(), "store-export", "--in", "-", "--out-dir", str(tmp_path / "y")],
                         input='{"car_object": "file"}\nnot json\n', capture_output=True, text=True)
    assert bad.returncode == 1 and "line 2" in bad.stderr


# --------------------------------------------------------------------------- #
# real builds: the events the pipeline hands its own store, through both stores
# --------------------------------------------------------------------------- #
def _sysmon(eid: int, rid: int, data: dict) -> dict:
    payload = {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}}
    return {"EventId": eid, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "HOSTA",
            "Provider": "Microsoft-Windows-Sysmon", "EventRecordId": rid,
            "TimeCreated": f"2020-01-01T00:00:0{rid}Z", "Payload": json.dumps(payload)}


def _sysmon_source(root) -> str:
    src = root / "sysmon"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [
        _sysmon(1, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000", "CommandLine": "evil.exe /x",
                       "User": r"CORP\alice", "Hashes": "SHA256=" + "a" * 64 + ",MD5=" + "b" * 32,
                       "ParentProcessGuid": "{LOST}", "ParentProcessId": "4",
                       "ParentImage": r"C:\Windows\explorer.exe"}),
        _sysmon(7, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "ImageLoaded": r"C:\x.dll",
                       "Hashes": "SHA256=" + "a" * 64, "Signed": "false"}),
        _sysmon(3, 3, {**proc, "UtcTime": "2020-01-01 00:00:03.000", "User": r"CORP\alice",
                       "Protocol": "tcp", "SourceIp": "10.0.0.5", "SourcePort": "49152",
                       "DestinationIp": "203.0.113.9", "DestinationPort": "443"}),
        _sysmon(11, 4, {**proc, "UtcTime": "2020-01-01 00:00:04.000",
                        "TargetFilename": r"C:\Users\alice\caf\u00e9.txt"}),
        _sysmon(13, 5, {**proc, "UtcTime": "2020-01-01 00:00:05.000", "EventType": "SetValue",
                        "TargetObject": r"HKLM\Software\Run\evil", "Details": r"C:\evil.exe"}),
    ]
    (src / "Sysmon_EvtxECmd_Output.json").write_text(
        "\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return str(src)


def _anamnesis_source(root) -> str:
    import test_anamnesis_interchange as mem
    image_dir = root / "memory" / "IMG-7"
    image_dir.mkdir(parents=True)
    car_db = str(image_dir / "car.db")
    mem._make_anamnesis_car_db(car_db, mem._load_fixture_model(), mem._fixture_tables())
    return car_db


def _real_sources(root) -> list[tuple[str, str, str | None]]:
    tree = root / "processed"
    tree.mkdir()
    write_framework_tree(tree)
    sources = list(pipeline.discover_sources(str(tree)))
    assert len(sources) >= 5, sources
    return sources + [("sysmon", _sysmon_source(root), None),
                      ("anamnesis", _anamnesis_source(root), None)]


def test_real_builds_are_written_and_read_the_same(tmp_path, monkeypatch):
    handed: list[dict] = []
    real_insert = store.CarStore.insert_events

    def recording_insert(self, events):
        handed.extend(json.loads(json.dumps(events, default=str)))
        return real_insert(self, events)

    monkeypatch.setattr(store.CarStore, "insert_events", recording_insert)
    objects_seen: set[str] = set()
    rows = 0
    for n, (name, path, host) in enumerate(_real_sources(tmp_path)):
        handed.clear()
        py_dir = str(tmp_path / f"py-{n}")
        result = pipeline.process_file(path, py_dir, default_host=host, derive_pass=True)
        go_dir = str(tmp_path / f"go-{n}")
        summary = _go_export(handed, go_dir)

        assert summary["exported"] == result["exported"], name
        assert _object_files(go_dir) == _object_files(py_dir), name
        assert sorted(os.listdir(go_dir)) == sorted(_object_files(py_dir)), name
        read_py = [json.dumps(ev) for ev in store.read_events(py_dir)]
        assert _go("store-read", "--car-dir", py_dir).stdout.splitlines() == read_py, name
        objects_seen.update(result["exported"])
        rows += len(read_py)
    assert len(objects_seen) >= 6 and rows >= 12, (sorted(objects_seen), rows)
