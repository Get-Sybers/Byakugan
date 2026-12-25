"""The Go declared relationships against the record of the Python ones.

- the cascade rules Go embeds are the hand-written ones;
- the binary reproduces the vectors recorded from the Python module before it
  was retired, and refuses what that module refused;
- real sources (tests/port_sources.py) get the relationships the record
  holds, and between them every kind of declared edge. The stages chained (the
  events a source parses to, enriched, related) write the file the build writes.

The Go unit tests replay the same vectors against the package; these drive the
built binary.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

import golden
import port_sources
import vectors
from SSOT.utils import tree as published
from go_engine import _binary

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_FILE = "car_relationships.jsonl"
_DOC = vectors.load("superset")


def _go_relationships(events_text: str, out_dir: str, *flags: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "relationships", "--in", "-", "--out-dir", out_dir, *flags],
                          input=events_text, capture_output=True, text=True, encoding="utf-8")


def _read(car_dir, name: str = _FILE) -> str:
    with open(os.path.join(str(car_dir), name), encoding="utf-8") as fh:
        return fh.read()


def test_go_embeds_the_hand_written_cascade_rules():
    proc = subprocess.run([sys.executable, os.path.join("SSOT", "utils", "generator", "go_inputs.py"),
                           "--check"], cwd=_REPO, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    with open(os.path.join(_REPO, "go", "internal", "rules", "cascade_relationships.json"), encoding="utf-8") as fh:
        assert json.load(fh) == published.cascade_rules()


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case, tmp_path):
    proc = _go_relationships(port_sources.lines(case["events"]), str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert _read(tmp_path) == case["exported"]
    assert json.loads(proc.stdout) == {"relationships": case["relationships"],
                                       "relationships_exported": case["relationships"]}


def test_binary_refuses_what_the_python_module_refused(tmp_path):
    for n, case in enumerate(_DOC["error_cases"]):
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


def test_real_builds_write_the_relationships_recorded(tmp_path):
    edges: set[tuple] = set()
    properties: set[str] = set()
    for n, build in enumerate(port_sources.builds(tmp_path)):
        built = _read(build.car_dir)
        golden.check("superset", build.name, golden.digest(built))

        # the stages chained: enrich, then the relationships, write the file the build wrote
        enriched = subprocess.run([_binary(), "enrich", "--in", "-"], input=build.parsed,
                                  capture_output=True, text=True, encoding="utf-8")
        assert enriched.returncode == 0, (build.name, enriched.stderr)
        chained = _go_relationships(enriched.stdout, str(tmp_path / f"chain-{n}"))
        assert chained.returncode == 0, (build.name, chained.stderr)
        assert _read(tmp_path / f"chain-{n}") == built, build.name
        assert json.loads(chained.stdout)["relationships"] == build.result["relationships"], build.name

        for row in map(json.loads, built.splitlines()):
            edges.add((row["relationship"], row["source_object"], row["target_object"], row["method"]))
            properties.update(row["properties"] or {})
    assert not _EDGES - edges, f"no real build made the edges {sorted(_EDGES - edges)}"
    assert not _PROPERTIES - properties, f"no real build put {sorted(_PROPERTIES - properties)} on an edge"
