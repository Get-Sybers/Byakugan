"""The Go derived pass against the record of the Python one it replaced.

- the binary reproduces the vectors recorded from each part of the Python pass
  before it was retired: the links, the actors, the inferred and content nodes
  and the files they are written to; and it refuses what that pass refused;
- on real sources (tests/port_sources.py), the stages chained (the events a
  source parses to, enriched, stored, related and derived) write the tree the
  build writes, and the builds between them make every kind of derived edge,
  inferred node and content node;
- deriving again over a written tree writes what the record holds.

The Go unit tests replay the same vectors against the package; these drive the
built binary.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

import golden
import port_sources
import vectors
from go_engine import _binary
from test_go_store import _go, _object_files
from test_go_superset import _go_relationships

_DOC = vectors.load("derive")

_FILES = ("car_relationships.jsonl", "car_inferred.jsonl", "car_content.jsonl")
_COUNTS = ("relationships", "derived", "inferred_nodes", "content_nodes", "entity_refs",
           "relationships_exported", "inferred_exported", "content_exported")


def _files(car_dir) -> dict[str, str]:
    out = {}
    for name in _FILES:
        with open(os.path.join(str(car_dir), name), encoding="utf-8") as fh:
            out[name] = fh.read()
    return out


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case, tmp_path):
    proc = _go_relationships(port_sources.lines(case["events"]), str(tmp_path), "--derive")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == case["summary"] + "\n"
    assert _files(tmp_path) == case["files"]


def test_binary_refuses_what_the_python_pass_refused(tmp_path):
    for n, case in enumerate(_DOC["error_cases"]):
        proc = _go_relationships(port_sources.lines(case["events"]), str(tmp_path / str(n)), "--derive")
        assert proc.returncode == 1, case["name"]
        assert "derive:" in proc.stderr or "superset:" in proc.stderr, case["name"]


# what the real builds must make between them
_METHODS = {"shared_hash", "actor_sid", "native_guid", "memory_offset"}   # of derived edges
_ACTORS = {("created", "process"), ("created", "user_session"), ("attempted to authenticate", "user_account")}
_INFERRED_BY = {"owning_process", "owning_process_memory", "parent_process", "injection_target"}
_CONTENT = {"file_content", "user_account"}


def test_real_builds_derive_stage_by_stage(tmp_path):
    methods, actors, inferred_by, content, ends = set(), set(), set(), set(), set()
    for n, build in enumerate(port_sources.builds(tmp_path, derive_pass=True)):
        built = _files(build.car_dir)

        # the stages chained: enrich, then the store and the relationships, write the whole tree
        chain_dir = str(tmp_path / f"chain-{n}")
        enriched = _go("enrich", "--in", "-", stdin=build.parsed).stdout
        _go("store-export", "--in", "-", "--out-dir", chain_dir, stdin=enriched)
        chained = _go_relationships(enriched, chain_dir, "--derive")
        assert chained.returncode == 0, (build.name, chained.stderr)
        assert json.loads(chained.stdout) == {k: build.result[k] for k in _COUNTS}, build.name
        assert _files(chain_dir) == built, build.name
        assert _object_files(chain_dir) == _object_files(build.car_dir), build.name

        for row in map(json.loads, built["car_relationships.jsonl"].splitlines()):
            if row["class"] != "derived":
                continue
            methods.add(row["method"])
            ends.add(row["inferred_end"])
            if row["method"] == "actor_sid":
                actors.add((row["relationship"], row["target_object"]))
        for row in map(json.loads, built["car_inferred.jsonl"].splitlines()):
            inferred_by.update(row["reason"].split(":")[0].split("+"))
        content.update(json.loads(line)["kind"] for line in built["car_content.jsonl"].splitlines())
    assert not _METHODS - methods, f"no real build made a derived edge by {sorted(_METHODS - methods)}"
    assert not _ACTORS - actors, f"no real build made the actor edges {sorted(_ACTORS - actors)}"
    assert not _INFERRED_BY - inferred_by, f"no real build inferred a node by {sorted(_INFERRED_BY - inferred_by)}"
    assert not _CONTENT - content, f"no real build made a content node of kind {sorted(_CONTENT - content)}"
    assert {None, "source", "target"} <= ends, ends


def test_deriving_again_over_a_written_tree(tmp_path):
    derived_something = 0
    for n, build in enumerate(port_sources.builds(tmp_path)):
        if not _object_files(build.car_dir):
            continue    # a source that mapped nothing has no tree to derive over
        again = str(tmp_path / f"again-{n}")
        shutil.copytree(build.car_dir, again)

        proc = _go("derive", "--car-dir", again)
        golden.check("derive", f"again/{build.name}",
                     {"printed": proc.stdout, "files": {name: golden.digest(text) for name, text in _files(again).items()}})
        assert _object_files(again) == _object_files(build.car_dir), build.name
        derived_something += json.loads(proc.stdout)["derived"] > 0
    assert derived_something >= 2


def test_deriving_over_no_tree_is_refused(tmp_path):
    proc = subprocess.run([_binary(), "derive", "--car-dir", str(tmp_path)], capture_output=True, text=True)
    assert proc.returncode == 1 and "no materialised CAR" in proc.stderr
    assert subprocess.run([_binary(), "derive"], capture_output=True).returncode == 2
    assert sorted(os.listdir(tmp_path)) == []
