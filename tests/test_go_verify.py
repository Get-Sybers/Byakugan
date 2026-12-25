"""The Go run-through against the record of the Python one it replaced.

- the binary gives the report recorded from the Python run-through before it
  was retired for every tree in the vectors, and stops where that one raised;
- real builds (tests/port_sources.py) get the report the record holds;
- the tree is named anywhere on the command line.

The Go unit tests replay the same vectors against the package; these drive the
built binary.
"""
from __future__ import annotations

import os
import subprocess

import pytest

import golden
import port_sources
import vectors
from go_engine import _binary
from port_trees import ROOT, write_tree

_DOC = vectors.load("verify")


def _go(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "verify", *argv], capture_output=True, text=True, encoding="utf-8")


@pytest.mark.parametrize("tree", _DOC["trees"], ids=lambda t: t["name"])
def test_binary_reports_the_recorded_trees(tree, tmp_path):
    root = str(tmp_path)
    write_tree(root, tree["entries"])
    proc = _go(root)
    if not tree["present"]:
        assert (proc.returncode, proc.stdout) == (2, "")
        assert proc.stderr == f"no materialised CAR under {root} — build the CAR first.\n"
        return
    assert proc.stdout.replace(os.path.realpath(root), ROOT) == tree["report"]
    assert proc.returncode == (1 if tree["failed"] else 0), proc.stderr


@pytest.mark.parametrize("tree", _DOC["error_trees"], ids=lambda t: t["name"])
def test_binary_stops_where_the_python_run_through_raised(tree, tmp_path):
    write_tree(str(tmp_path), tree["entries"])
    proc = _go(str(tmp_path))
    assert (proc.returncode, proc.stdout) == (1, "")
    assert "unhashable type" in proc.stderr


def test_real_builds_get_the_report_recorded(tmp_path):
    builds = port_sources.builds(tmp_path, derive_pass=True)
    trees = [(b.name, b.car_dir) for b in builds] + [("no-tree", str(tmp_path)), ("absent", str(tmp_path / "absent"))]
    exercised = set()
    for name, tree in trees:
        proc = _go(tree)
        stood_in = [text.replace(os.path.realpath(str(tmp_path)), ROOT).replace(str(tmp_path), ROOT)
                    for text in (proc.stdout, proc.stderr)]
        golden.check("verify", name, {"code": proc.returncode, "report": stood_in[0], "stderr": stood_in[1]})
        exercised.update(line.split()[1] for line in proc.stdout.splitlines() if line.startswith("── ") and "(car_" in line)
    # the sources between them put rows in most of the objects, so most checks ran on real rows
    assert len(exercised) >= 9, sorted(exercised)


def test_the_tree_is_named_anywhere_on_the_command_line(tmp_path):
    write_tree(str(tmp_path), _DOC["trees"][1]["entries"])
    named = [_go(str(tmp_path)), _go("--car-dir", str(tmp_path)), _go("--", str(tmp_path))]
    assert len({(p.returncode, p.stdout) for p in named}) == 1 and named[0].returncode == 0
    here = subprocess.run([_binary(), "verify"], capture_output=True, text=True, encoding="utf-8", cwd=str(tmp_path))
    assert (here.returncode, here.stdout) == (0, named[0].stdout)      # the current directory when none is named
    assert _go(str(tmp_path), str(tmp_path)).returncode == 2
