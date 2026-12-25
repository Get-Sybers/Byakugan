"""The Go routing and source discovery against the record of the Python ones.

- the binary discovers the trees recorded from the Python pipeline before it
  was retired (go/internal/pipeline/testdata), written to disk here;
- over the trees the discovery tests write, and over the port sources, it
  finds the sources and reads each file the way the record holds.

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
from go_engine import _binary
from port_trees import ROOT, write_tree
from processed_fixtures import write_framework_tree
from test_pipeline_discovery import _write_tool_tree

_DOC = vectors.load("pipeline")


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


def _stood_in(value, root) -> object:
    """A value with the directory it was made under stood in for."""
    return json.loads(json.dumps(value).replace(json.dumps(str(root))[1:-1], ROOT))


@pytest.mark.parametrize("tree", _DOC["trees"], ids=lambda t: t["name"])
def test_binary_discovers_the_recorded_trees(tree, tmp_path):
    root = str(tmp_path / "processed")
    if tree["entries"] is not None:
        os.makedirs(root)
        write_tree(root, tree["entries"])
    found = _go_discover(root + tree["root_suffix"])
    assert [[name, ROOT + path[len(root):], host] for name, path, host in found] == tree["sources"]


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


def test_binary_discovers_and_reads_the_discovery_trees_as_recorded(tmp_path):
    sources = 0
    for tree in _discovery_trees(tmp_path):
        found = _go_discover(tree)
        golden.check("pipeline", f"discover/{os.path.basename(tree)}", _stood_in(found, tmp_path))
        for name, path, _host in found:
            golden.check("pipeline", f"route/{os.path.basename(tree)}/{name}", _stood_in(_go_route(path), tmp_path))
        sources += len(found)
    assert sources >= 15


def test_binary_reads_the_port_sources_as_recorded(tmp_path):
    files = raw = 0
    for name, path, _host in port_sources.sources(tmp_path):
        routed = _go_route(path)
        golden.check("pipeline", f"route/{name}", _stood_in(routed, tmp_path))
        files += len(routed)
        raw += sum(f["raw_l2t"] for f in routed)
    # a raw container among them, so that recognising one is not left to the vectors alone
    assert files >= 15 and raw >= 1


def test_binary_needs_its_arguments():
    assert _go("discover").returncode == 2
    assert _go("route").returncode == 2
