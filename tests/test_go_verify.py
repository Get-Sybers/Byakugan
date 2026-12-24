"""The Go verify package (go/internal/verify) against the Python run-through it ports.

- the committed vectors are what byakugan/verify.py answers today;
- the Go binary's verify command gives, for every recorded tree, the report
  the Python module gives, with the same exit code: 0 when every check passed,
  1 when one failed, 2 when the directory holds no tree;
- it stops where the Python module raises;
- for the trees the Python pipeline builds from every test source, and for
  all of them read as one, the two print the same report.

`go test ./internal/verify` replays the vectors without Python.
"""
from __future__ import annotations

import os
import subprocess

import pytest

import gen_go_verify_vectors as gen
import port_sources
from byakugan import verify
from go_engine import _binary
from port_trees import ROOT, write_tree

_DOC = gen.build()


def _go(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "verify", *argv], capture_output=True, text=True, encoding="utf-8")


def _python(tree: str, capsys) -> tuple[int, str, str]:
    """python -m byakugan.verify TREE: its exit code and what it printed."""
    capsys.readouterr()
    code = verify.main([tree])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_committed_vectors_are_what_the_python_run_through_answers():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_verify_vectors.py"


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
def test_binary_stops_where_the_python_run_through_raises(tree, tmp_path):
    write_tree(str(tmp_path), tree["entries"])
    proc = _go(str(tmp_path))
    assert (proc.returncode, proc.stdout) == (1, "")
    assert "unhashable type" in proc.stderr


def test_real_builds_get_the_same_report_from_both(tmp_path, monkeypatch, capsys):
    builds = port_sources.python_builds(tmp_path, monkeypatch, derive_pass=True)
    trees = [b.car_dir for b in builds] + [str(tmp_path), str(tmp_path / "absent")]
    exercised = set()
    for tree in trees:
        code, out, err = _python(tree, capsys)
        proc = _go(tree)
        assert (proc.returncode, proc.stdout, proc.stderr) == (code, out, err), tree
        exercised.update(line.split()[1] for line in out.splitlines() if line.startswith("── ") and "(car_" in line)
    # the sources between them put rows in most of the objects, so most checks ran on real rows
    assert len(exercised) >= 9, sorted(exercised)


def test_the_tree_is_named_anywhere_on_the_command_line(tmp_path):
    write_tree(str(tmp_path), _DOC["trees"][1]["entries"])
    named = [_go(str(tmp_path)), _go("--car-dir", str(tmp_path)), _go("--", str(tmp_path))]
    assert len({(p.returncode, p.stdout) for p in named}) == 1 and named[0].returncode == 0
    here = subprocess.run([_binary(), "verify"], capture_output=True, text=True, encoding="utf-8", cwd=str(tmp_path))
    assert (here.returncode, here.stdout) == (0, named[0].stdout)      # the current directory when none is named
    assert _go(str(tmp_path), str(tmp_path)).returncode == 2
