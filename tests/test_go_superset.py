"""The Go relationship store (go/internal/superset) against the Python one it ports.

- the committed vectors are what byakugan/superset.py returns and writes today,
  and the rules the Go engine embeds are the hand-written cascade rules;
- the Go binary's relationships command writes the car_relationships.jsonl of
  every vector, and refuses what the Python module refuses;
- on real builds (tests/port_sources.py), the Go command over the pipeline's
  own enriched events writes the file the Python pipeline wrote, and so do
  the Go enrichment and the Go command chained. The builds between them make
  every declared edge a real map can lead to; the test fails if one goes
  unmade. (No map names the process that modified another, so that one edge
  is held by the vectors alone.)

`go test ./internal/superset` replays the same vectors without Python.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

import gen_go_superset_vectors as gen
import port_sources
from byakugan import superset
from go_engine import _binary

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_FILE = "car_relationships.jsonl"


def _go_relationships(events_text: str, out_dir: str, *flags: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "relationships", "--in", "-", "--out-dir", out_dir, *flags],
                          input=events_text, capture_output=True, text=True, encoding="utf-8")


def _read(car_dir, name: str = _FILE) -> str:
    with open(os.path.join(str(car_dir), name), encoding="utf-8") as fh:
        return fh.read()


def test_committed_vectors_are_what_the_python_module_does():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_superset_vectors.py"


def test_go_embeds_the_hand_written_cascade_rules():
    proc = subprocess.run([sys.executable, os.path.join("SSOT", "utils", "generator", "go_inputs.py"),
                           "--check"], cwd=_REPO, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    with open(os.path.join(_REPO, "go", "internal", "rules", "cascade_relationships.json"), encoding="utf-8") as fh:
        assert json.load(fh) == superset.rules()


@pytest.mark.parametrize("case", gen.build()["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case, tmp_path):
    proc = _go_relationships(port_sources.lines(case["events"]), str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert _read(tmp_path) == case["exported"]
    assert json.loads(proc.stdout) == {"relationships": case["relationships"],
                                       "relationships_exported": case["relationships"]}


def test_binary_refuses_what_the_python_module_refuses(tmp_path):
    for n, case in enumerate(gen.build()["error_cases"]):
        proc = _go_relationships(port_sources.lines(case["events"]), str(tmp_path / str(n)))
        assert proc.returncode == 1, case["name"]
        assert "superset:" in proc.stderr, case["name"]


# what the real builds must make between them: (verb, from, to, method)
_EDGES = {
    ("created", "process", "file", "native_guid"), ("deleted", "process", "file", "native_guid"),
    ("loaded", "process", "module", "native_guid"), ("modified", "process", "registry", "native_guid"),
    ("connected to", "process", "flow", "native_guid"),
    ("created", "process", "process", "native_guid"), ("created", "process", "process", "pid_window"),
    ("accessed", "process", "process", "native_guid"),
    ("contained", "flow", "http", "capture_uid"), ("contained", "flow", "file", "capture_uid"),
    ("executed", "process", "file", "image_path"), ("created", "authentication", "user_session", "luid"),
}
# the facts an edge carries: an opened process, an injected thread, a registry value, a loaded module
_PROPERTIES = {"access_level", "call_trace", "start_address", "new_thread_id", "new_content", "base_address"}


def test_real_builds_write_the_same_relationships(tmp_path, monkeypatch):
    edges: set[tuple] = set()
    properties: set[str] = set()
    for n, build in enumerate(port_sources.python_builds(tmp_path, monkeypatch)):
        python_file = _read(build.car_dir)

        proc = _go_relationships(port_sources.lines(build.enriched), str(tmp_path / f"go-{n}"))
        assert proc.returncode == 0, (build.name, proc.stderr)
        assert _read(tmp_path / f"go-{n}") == python_file, build.name
        assert json.loads(proc.stdout)["relationships"] == build.result["relationships"], build.name

        # the Go stages chained: enrich, then the relationships
        enriched = subprocess.run([_binary(), "enrich", "--in", "-"], input=port_sources.lines(build.given),
                                  capture_output=True, text=True, encoding="utf-8")
        assert enriched.returncode == 0, (build.name, enriched.stderr)
        chained = _go_relationships(enriched.stdout, str(tmp_path / f"chain-{n}"))
        assert chained.returncode == 0, (build.name, chained.stderr)
        assert _read(tmp_path / f"chain-{n}") == python_file, build.name

        for row in map(json.loads, python_file.splitlines()):
            edges.add((row["relationship"], row["source_object"], row["target_object"], row["method"]))
            properties.update(row["properties"] or {})
    assert not _EDGES - edges, f"no real build made the edges {sorted(_EDGES - edges)}"
    assert not _PROPERTIES - properties, f"no real build put {sorted(_PROPERTIES - properties)} on an edge"
