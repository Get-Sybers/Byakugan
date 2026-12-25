"""The Go row store against the record of the Python one it replaced.

- the model the Go store embeds is the one the schema generates;
- the binary (store-export, store-read) reproduces the vectors recorded from
  the Python store before it was retired, over real files;
- it refuses what that store refused;
- the trees of real sources are read back as the record holds them, and what
  was read exports to the same files.

The Go unit tests replay the same vectors against the package; these drive the
built binary.
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

import golden
import port_sources
import vectors
from SSOT.utils.generator import build
from SSOT.utils import tree as published
from engine import carmodel
from go_engine import _binary

_DOC = vectors.load("store")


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


def test_go_embeds_the_model_the_schema_generates():
    with open(published.GO_MODEL, encoding="utf-8") as fh:
        committed = fh.read()
    assert committed == build.go_model(build.Model()), "run python -m SSOT.utils.generator.build"
    doc = json.loads(committed)
    assert doc["header"] == published.header() and len(doc["header"]) == 11
    assert [o["name"] for o in doc["objects"]] == published.objects()
    # the tools read an object's own fields; the engine's list also has a
    # header column an object declares again (a process's guid)
    header = set(doc["header"])
    assert {o["name"]: [f for f in o["fields"] if f not in header] for o in doc["objects"]} == {
        name: published.object_fields(name) for name in published.objects()}


@pytest.mark.parametrize("case", _DOC["export_cases"], ids=lambda c: c["name"])
def test_binary_reproduces_export_vectors(case, tmp_path):
    out = str(tmp_path / "car")
    summary = _go_export(case["events"], out)
    assert summary == {"exported": case["exported"]}
    assert list(summary["exported"]) == list(case["exported"])
    got = {name: open(os.path.join(out, name), encoding="utf-8", newline="").read()
           for name in sorted(os.listdir(out))}
    assert got == case["tree"]
    assert _go("store-read", "--car-dir", out).stdout.splitlines() == case["read_events"]


@pytest.mark.parametrize("case", [c for c in _DOC["reader_cases"] if c["objects"] != []],
                         ids=lambda c: c["name"])
def test_binary_reproduces_reader_vectors(case, tmp_path):
    for name, text in case["files"].items():
        with open(tmp_path / name, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
    argv = ["store-read", "--car-dir", str(tmp_path)]
    if case["objects"] is not None:
        argv += ["--objects", ",".join(case["objects"])]
    assert _go(*argv).stdout.splitlines() == case["read_events"]


def test_binary_refuses_what_the_python_store_refused(tmp_path):
    for case in _DOC["error_cases"]:
        lines = "".join(json.dumps(ev) + "\n" for ev in case["events"])
        proc = subprocess.run([_binary(), "store-export", "--in", "-", "--out-dir", str(tmp_path / "x")],
                              input=lines, capture_output=True, text=True)
        assert proc.returncode == 1, case["name"]
        assert "store:" in proc.stderr, case["name"]
    bad = subprocess.run([_binary(), "store-export", "--in", "-", "--out-dir", str(tmp_path / "y")],
                         input='{"car_object": "file"}\nnot json\n', capture_output=True, text=True)
    assert bad.returncode == 1 and "line 2" in bad.stderr


# --------------------------------------------------------------------------- #
# real builds: what the store wrote, read back
# --------------------------------------------------------------------------- #
def test_real_builds_are_read_back_as_recorded_and_written_again_the_same(tmp_path):
    objects_seen: set[str] = set()
    rows = 0
    for n, (name, path, host) in enumerate(port_sources.real_sources(tmp_path)):
        build = port_sources.build(name, path, host, str(tmp_path / f"car-{n}"), derive_pass=True)
        read = _go("store-read", "--car-dir", build.car_dir).stdout
        golden.check("store", f"read/{name}", golden.digest(read))

        # the store's own round trip: what was read exports to the same files
        again = str(tmp_path / f"again-{n}")
        summary = json.loads(_go("store-export", "--in", "-", "--out-dir", again, stdin=read).stdout)
        assert summary["exported"] == build.result["exported"], name
        assert _object_files(again) == _object_files(build.car_dir), name
        assert sorted(os.listdir(again)) == sorted(_object_files(build.car_dir)), name
        objects_seen.update(build.result["exported"])
        rows += len(read.splitlines())
    assert len(objects_seen) >= 6 and rows >= 12, (sorted(objects_seen), rows)
