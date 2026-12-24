"""The Go derived pass (go/internal/derive) against the Python pass it ports.

- the committed vectors are what each part of byakugan/derive.py returns today;
- the Go binary's relationships command, with --derive, prints the summary and
  writes the three files of every vector, and refuses what the Python pass
  refuses;
- on real builds (tests/port_sources.py), the Go command over the pipeline's
  own enriched events writes the files the Python pipeline wrote; and the Go
  stages chained (enrich, the store, the relationships) write the whole tree.
  The builds between them make the derived links, actor edges, inferred nodes
  and content nodes a real map can lead to; the test fails if one goes unmade;
- deriving again over a written tree gives what `python -m byakugan.derive`
  gives.

Two rules are held by the vectors alone, because no real source makes them:
an http row never links to the file it carried (the file's guid is
"file-<fuid>", which no fuid equals), and an authentication that opened a
session always has that session's row beside it.

`go test ./internal/derive` replays the same vectors without Python.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

import gen_go_derive_vectors as gen
import port_sources
from byakugan import derive
from go_engine import _binary
from test_go_store import _go, _object_files
from test_go_superset import _go_relationships

_FILES = ("car_relationships.jsonl", "car_inferred.jsonl", "car_content.jsonl")
_COUNTS = ("relationships", "derived", "inferred_nodes", "content_nodes", "entity_refs",
           "relationships_exported", "inferred_exported", "content_exported")


def _files(car_dir) -> dict[str, str]:
    out = {}
    for name in _FILES:
        with open(os.path.join(str(car_dir), name), encoding="utf-8") as fh:
            out[name] = fh.read()
    return out


def test_committed_vectors_are_what_the_python_pass_returns():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_derive_vectors.py"


@pytest.mark.parametrize("case", gen.build()["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case, tmp_path):
    proc = _go_relationships(port_sources.lines(case["events"]), str(tmp_path), "--derive")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == case["summary"] + "\n"
    assert _files(tmp_path) == case["files"]


def test_binary_refuses_what_the_python_pass_refuses(tmp_path):
    for n, case in enumerate(gen.build()["error_cases"]):
        proc = _go_relationships(port_sources.lines(case["events"]), str(tmp_path / str(n)), "--derive")
        assert proc.returncode == 1, case["name"]
        assert "derive:" in proc.stderr or "superset:" in proc.stderr, case["name"]


# what the real builds must make between them
_METHODS = {"shared_hash", "actor_sid", "native_guid", "memory_offset"}   # of derived edges
_ACTORS = {("created", "process"), ("created", "user_session"), ("attempted to authenticate", "user_account")}
_INFERRED_BY = {"owning_process", "owning_process_memory", "parent_process", "injection_target"}
_CONTENT = {"file_content", "user_account"}


def test_real_builds_derive_the_same(tmp_path, monkeypatch):
    methods, actors, inferred_by, content, ends = set(), set(), set(), set(), set()
    for n, build in enumerate(port_sources.python_builds(tmp_path, monkeypatch, derive_pass=True)):
        python_files = _files(build.car_dir)

        go_dir = tmp_path / f"go-{n}"
        proc = _go_relationships(port_sources.lines(build.enriched), str(go_dir), "--derive")
        assert proc.returncode == 0, (build.name, proc.stderr)
        assert _files(go_dir) == python_files, build.name
        assert json.loads(proc.stdout) == {k: build.result[k] for k in _COUNTS}, build.name

        # the Go stages chained: enrich, then the store and the relationships, write the whole tree
        chain_dir = str(tmp_path / f"chain-{n}")
        enriched = _go("enrich", "--in", "-", stdin=port_sources.lines(build.given)).stdout
        _go("store-export", "--in", "-", "--out-dir", chain_dir, stdin=enriched)
        chained = _go_relationships(enriched, chain_dir, "--derive")
        assert chained.returncode == 0, (build.name, chained.stderr)
        assert _files(chain_dir) == python_files, build.name
        assert _object_files(chain_dir) == _object_files(build.car_dir), build.name

        for row in map(json.loads, python_files["car_relationships.jsonl"].splitlines()):
            if row["class"] != "derived":
                continue
            methods.add(row["method"])
            ends.add(row["inferred_end"])
            if row["method"] == "actor_sid":
                actors.add((row["relationship"], row["target_object"]))
        for row in map(json.loads, python_files["car_inferred.jsonl"].splitlines()):
            inferred_by.update(row["reason"].split(":")[0].split("+"))
        content.update(json.loads(line)["kind"] for line in python_files["car_content.jsonl"].splitlines())
    assert not _METHODS - methods, f"no real build made a derived edge by {sorted(_METHODS - methods)}"
    assert not _ACTORS - actors, f"no real build made the actor edges {sorted(_ACTORS - actors)}"
    assert not _INFERRED_BY - inferred_by, f"no real build inferred a node by {sorted(_INFERRED_BY - inferred_by)}"
    assert not _CONTENT - content, f"no real build made a content node of kind {sorted(_CONTENT - content)}"
    assert {None, "source", "target"} <= ends, ends


def test_deriving_again_over_a_written_tree(tmp_path, monkeypatch):
    derived_something = 0
    for n, build in enumerate(port_sources.python_builds(tmp_path, monkeypatch)):
        if not _object_files(build.car_dir):
            continue    # a source that mapped nothing has no tree to derive over
        python_dir, go_dir = str(tmp_path / f"again-py-{n}"), str(tmp_path / f"again-go-{n}")
        shutil.copytree(build.car_dir, python_dir)
        shutil.copytree(build.car_dir, go_dir)

        summary = derive.run(python_dir)
        proc = _go("derive", "--car-dir", go_dir)
        assert proc.stdout == json.dumps(summary) + "\n", build.name
        assert _files(go_dir) == _files(python_dir), build.name
        assert _object_files(go_dir) == _object_files(build.car_dir), build.name
        derived_something += summary["derived"] > 0
    assert derived_something >= 2


def test_deriving_over_no_tree_is_refused(tmp_path):
    with pytest.raises(SystemExit):
        derive.run(str(tmp_path))
    proc = subprocess.run([_binary(), "derive", "--car-dir", str(tmp_path)], capture_output=True, text=True)
    assert proc.returncode == 1 and "no materialised CAR" in proc.stderr
    assert subprocess.run([_binary(), "derive"], capture_output=True).returncode == 2
    assert sorted(os.listdir(tmp_path)) == []
