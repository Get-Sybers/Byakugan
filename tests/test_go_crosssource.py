"""The Go crosssource package (go/internal/crosssource) against the Python stage it ports.

- the committed vectors are what byakugan/crosssource.py answers today;
- the Go binary's crosssource command writes, for every recorded case, the
  convergences the Python stage writes, line for line, with the same summary
  and exit code, reading a case's registry through byakugan-l1physical as the
  Python stage reads it through sqlite3;
- it stops where the Python stage raises;
- for every test source built by the Python pipeline and read as one case,
  the two write the same file.

`go test ./internal/crosssource` replays the vectors without Python.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

import gen_go_crosssource_vectors as gen
import port_sources
from byakugan import crosssource, l1physical, pipeline
from go_engine import _REPO, _binary
from port_trees import write_tree

_DOC = gen.build()
_reader_path: str | None = None


def _reader() -> str:
    """A built byakugan-l1physical, rebuilt once per session like the engine's
    binary (tests/go_engine.py). It sits beside byakugan-parse, where the
    engine looks for it."""
    global _reader_path
    if _reader_path is not None:
        return _reader_path
    binary = os.path.join(_REPO, "go", "bin", "byakugan-l1physical")
    if shutil.which("go") is not None:
        proc = subprocess.run(["go", "build", "-o", os.path.join("..", "bin", "byakugan-l1physical"),
                               "./cmd/byakugan-l1physical"],
                              cwd=os.path.join(_REPO, "go", "l1physical"), capture_output=True, text=True)
        if proc.returncode != 0:
            pytest.fail(f"go build byakugan-l1physical failed:\n{proc.stdout}\n{proc.stderr}", pytrace=False)
    elif not os.path.isfile(binary):
        pytest.skip("Go toolchain not installed and no prebuilt byakugan-l1physical")
    assert os.path.isfile(binary), binary
    _reader_path = binary
    return binary


def _go(*argv: str) -> subprocess.CompletedProcess:
    _reader()
    return subprocess.run([_binary(), "crosssource", *argv], capture_output=True, text=True, encoding="utf-8")


def _python(argv: list[str], capsys) -> tuple[int, str]:
    """python -m byakugan.crosssource ARGV: its exit code and its summary line."""
    capsys.readouterr()
    code = crosssource.main(argv)
    return code, capsys.readouterr().out


def _read(path: str) -> str:
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


def _case(tmp_path, case: dict) -> str:
    """Write a recorded case, with its registry as the Go module writes one."""
    root = str(tmp_path / "case")
    os.makedirs(root)
    write_tree(root, case["entries"])
    if case.get("registry") is not None:
        gen.write_registry(os.path.join(root, l1physical.DB_FILE_NAME), case["registry"])
    return root


def test_committed_vectors_are_what_the_python_stage_answers():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_crosssource_vectors.py"


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_binary_converges_the_recorded_cases(case, tmp_path):
    root, out = _case(tmp_path, case), str(tmp_path / "out.jsonl")
    proc = _go(root, "--out", out)
    assert _read(out) == "".join(line + "\n" for line in case["lines"]), proc.stderr
    assert proc.returncode == (0 if case["lines"] else 1), proc.stderr
    assert json.loads(proc.stdout) == {**case["summary"], "case_dir": root, "out": out}


@pytest.mark.parametrize("case", _DOC["error_cases"], ids=lambda c: c["name"])
def test_binary_stops_where_the_python_stage_raises(case, tmp_path):
    proc = _go(_case(tmp_path, case), "--out", str(tmp_path / "out.jsonl"))
    assert (proc.returncode, proc.stdout) == (1, "")
    assert proc.stderr.startswith("byakugan-parse crosssource: ")


def test_a_real_case_converges_the_same_in_both(tmp_path, monkeypatch, capsys):
    builds = port_sources.python_builds(tmp_path, monkeypatch, derive_pass=True)
    case = tmp_path / "case"
    case.mkdir()
    for n, b in enumerate(builds):
        os.rename(b.car_dir, case / f"src-{n}")
    for seed in (1, 2):
        pipeline.process_file(port_sources.bulk_source(tmp_path, seed, records=500), str(case / f"bulk-{seed}"), derive_pass=True)
    py_out, go_out = str(tmp_path / "py.jsonl"), str(tmp_path / "go.jsonl")
    code, summary = _python([str(case), "--out", py_out], capsys)
    proc = _go(str(case), "--out", go_out)
    assert proc.returncode == code == 0, proc.stderr
    assert _read(go_out) == _read(py_out)
    assert proc.stdout.replace(go_out, "OUT") == summary.replace(py_out, "OUT")
    tiers = json.loads(summary)["by_tier"]
    # the comparison ran on real convergences, of more than one tier
    assert json.loads(summary)["convergences"] >= 100 and len(tiers) >= 2, tiers

    # the same case with a registry that names the machine two of its sources were taken from
    gen.write_registry(str(case / l1physical.DB_FILE_NAME),
                       [gen.reg("bulk-1", gen.MACHINE, "BULK"), gen.reg("bulk-2", gen.MACHINE, "BULK")])
    code, summary = _python([str(case), "--out", py_out], capsys)
    proc = _go(str(case), "--out", go_out)
    assert proc.returncode == code == 0, proc.stderr
    assert _read(go_out) == _read(py_out) and gen.MACHINE in _read(go_out)


def test_the_registry_is_the_cases_own_or_the_one_named(tmp_path, capsys):
    lanes = next(c for c in _DOC["cases"] if c["name"] == "three names of one machine, and no registry")
    root = _case(tmp_path, lanes)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    db = str(elsewhere / "registry.db")
    gen.write_registry(db, [gen.reg("a", gen.MACHINE, "WIN-1M3263ACE5D"), gen.reg("b", gen.MACHINE, "DESKTOP-PM6C56D")])
    out = str(tmp_path / "out.jsonl")
    assert _go(root, "--out", out).returncode == 1 and _read(out) == ""           # no registry: three machines
    named = _go(root, "--out", out, "--registry", db)
    assert named.returncode == 0 and json.loads(_read(out))["join_key"][0] == gen.MACHINE
    code, _summary = _python([root, "--out", str(tmp_path / "py.jsonl"), "--registry", db], capsys)
    assert code == 0 and _read(str(tmp_path / "py.jsonl")) == _read(out)
    absent = _go(root, "--out", out, "--registry", str(elsewhere / "absent.db"))    # a registry that is not there: none
    assert absent.returncode == 1 and _read(out) == ""
    default = _go(root, "--registry", db)                                         # the default output, beside the case
    assert default.returncode == 0 and json.loads(default.stdout)["out"] == os.path.join(root, "crosssource.jsonl")


def test_a_registry_needs_its_reader(tmp_path, monkeypatch):
    with_registry = next(c for c in _DOC["cases"] if c["registry"])
    root = _case(tmp_path, with_registry)
    monkeypatch.setenv("BYAKUGAN_L1PHYSICAL_BIN", str(tmp_path / "no-such-binary"))
    refused = _go(root, "--out", str(tmp_path / "out.jsonl"))
    assert refused.returncode == 1 and "BYAKUGAN_L1PHYSICAL_BIN" in refused.stderr

    elsewhere = tmp_path / "bin" / "reader"            # named outright, away from the engine's own directory
    elsewhere.parent.mkdir()
    shutil.copy2(_reader(), elsewhere)
    monkeypatch.setenv("BYAKUGAN_L1PHYSICAL_BIN", str(elsewhere))
    found = _go(root, "--out", str(tmp_path / "out.jsonl"))
    assert found.returncode == (0 if with_registry["lines"] else 1), found.stderr
    assert _read(str(tmp_path / "out.jsonl")) == "".join(line + "\n" for line in with_registry["lines"])

    # a case with no registry never asks for the reader
    plain = next(c for c in _DOC["cases"] if c["registry"] is None and c["lines"])
    monkeypatch.setenv("BYAKUGAN_L1PHYSICAL_BIN", str(tmp_path / "no-such-binary"))
    other = tmp_path / "plain"
    other.mkdir()
    assert _go(_case(other, plain), "--out", str(tmp_path / "plain.jsonl")).returncode == 0


def test_the_command_needs_one_case(tmp_path):
    assert _go().returncode == 2
    assert _go(str(tmp_path), str(tmp_path)).returncode == 2
