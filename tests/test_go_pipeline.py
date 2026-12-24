"""The Go pipeline package (go/internal/pipeline) against the Python pipeline it ports.

- the committed vectors are what byakugan/pipeline.py answers today;
- the Go binary's discover command finds, in every recorded tree and in the
  trees the discovery tests write, the sources the Python pipeline finds, with
  the same names, paths and fallback hosts, in the same order;
- the Go binary's route command reads each source as the Python pipeline
  does: the same files, each routed to the same maps, each recognised or not
  as a raw log2timeline container.

`go test ./internal/pipeline` replays the vectors without Python.
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

import gen_go_pipeline_vectors as gen
import port_sources
from byakugan import pipeline
from go_engine import _binary
from processed_fixtures import write_framework_tree
from test_pipeline_discovery import _write_tool_tree


def _go(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), *argv], capture_output=True, text=True, encoding="utf-8")


def _go_discover(processed: str) -> list[list]:
    proc = _go("discover", "--processed", processed)
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines()]


def _go_route(source: str) -> list[dict]:
    proc = _go("route", "--in", source)
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines()]


def _python_route(source: str) -> list[dict]:
    return [{"file": f, "artefacts": pipeline.route(f), "raw_l2t": pipeline._is_raw_l2t(f)}  # noqa: SLF001
            for f in pipeline._iter_source_files(source)]  # noqa: SLF001


def test_committed_vectors_are_what_the_python_pipeline_answers():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_pipeline_vectors.py"


@pytest.mark.parametrize("tree", gen.build()["trees"], ids=lambda t: t["name"])
def test_binary_discovers_the_recorded_trees(tree, tmp_path):
    root = str(tmp_path / "processed")
    if tree["entries"] is not None:
        os.makedirs(root)
        gen.write_tree(root, tree["entries"])
    found = _go_discover(root + tree["root_suffix"])
    assert [[name, gen.ROOT + path[len(root):], host] for name, path, host in found] == tree["sources"]


def _discovery_trees(root) -> list[str]:
    """The trees the Python discovery tests write: the framework fixture, and
    the tool-leaf layout flat and scoped by a collection."""
    trees = []
    for name, write in (("framework", write_framework_tree),
                        ("flat", lambda d: _write_tool_tree(d, None)),
                        ("scoped", lambda d: _write_tool_tree(d, "case-7"))):
        tree = root / name
        tree.mkdir()
        write(tree)
        trees.append(str(tree))
    return trees


def test_binary_discovers_what_python_discovers_and_reads_it_the_same(tmp_path):
    sources = 0
    for tree in _discovery_trees(tmp_path):
        python = [list(src) for src in pipeline.discover_sources(tree)]
        assert _go_discover(tree) == python, tree
        for _name, path, _host in python:
            assert _go_route(path) == _python_route(path), path
        sources += len(python)
    assert sources >= 15


def test_binary_reads_the_port_sources_the_same(tmp_path):
    files = raw = 0
    for _name, path, _host in port_sources.sources(tmp_path):
        python = _python_route(path)
        assert _go_route(path) == python, path
        files += len(python)
        raw += sum(f["raw_l2t"] for f in python)
    # a raw container among them, so that recognising one is not left to the vectors alone
    assert files >= 15 and raw >= 1


def test_binary_needs_its_arguments():
    assert _go("discover").returncode == 2
    assert _go("route").returncode == 2
