"""The Go cross-source stage against the record of the Python one it replaced.

- the binary converges every case recorded from the Python stage before it
  was retired, written to disk here, and stops where that stage raised;
- a real case (the port sources' builds, and two large ones) converges as the
  record holds, with and without a registry that joins two of its sources;
- the registry is the case's own or the one named, and needs its reader.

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
from engine import l1physical
from go_engine import _REPO, _binary
from port_trees import ROOT, write_tree

_DOC = vectors.load("crosssource")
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


def _read(path: str) -> str:
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


def _case(tmp_path, case: dict) -> str:
    """Write a recorded case, with its registry as the Go module writes one."""
    root = str(tmp_path / "case")
    os.makedirs(root)
    write_tree(root, case["entries"])
    if case.get("registry") is not None:
        vectors.write_registry(os.path.join(root, l1physical.DB_FILE_NAME), case["registry"])
    return root


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_binary_converges_the_recorded_cases(case, tmp_path):
    root, out = _case(tmp_path, case), str(tmp_path / "out.jsonl")
    proc = _go(root, "--out", out)
    assert _read(out) == "".join(line + "\n" for line in case["lines"]), proc.stderr
    assert proc.returncode == (0 if case["lines"] else 1), proc.stderr
    assert json.loads(proc.stdout) == {**case["summary"], "case_dir": root, "out": out}


@pytest.mark.parametrize("case", _DOC["error_cases"], ids=lambda c: c["name"])
def test_binary_stops_where_the_python_stage_raised(case, tmp_path):
    proc = _go(_case(tmp_path, case), "--out", str(tmp_path / "out.jsonl"))
    assert (proc.returncode, proc.stdout) == (1, "")
    assert proc.stderr.startswith("byakugan-parse crosssource: ")


def _converged(name: str, proc: subprocess.CompletedProcess, out: str, tmp_path) -> dict:
    """Hold a convergence to the record; return its summary."""
    assert proc.returncode == 0, proc.stderr
    golden.check("crosssource", name, {"printed": proc.stdout.replace(out, "OUT").replace(str(tmp_path), ROOT),
                                       "written": golden.digest(_read(out))})
    return json.loads(proc.stdout)


def test_a_real_case_converges_as_recorded(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    for n, b in enumerate(port_sources.builds(tmp_path, derive_pass=True)):
        os.rename(b.car_dir, case / f"src-{n}")
    for seed in (1, 2):
        port_sources.build(f"bulk-{seed}", port_sources.bulk_source(tmp_path, seed, records=500), None,
                           str(case / f"bulk-{seed}"), derive_pass=True)
    out = str(tmp_path / "go.jsonl")
    summary = _converged("real case", _go(str(case), "--out", out), out, tmp_path)
    # the record is of real convergences, of more than one tier
    assert summary["convergences"] >= 100 and len(summary["by_tier"]) >= 2, summary["by_tier"]

    # the same case with a registry that names the machine two of its sources were taken from
    vectors.write_registry(str(case / l1physical.DB_FILE_NAME),
                           [vectors.reg("bulk-1", vectors.MACHINE, "BULK"), vectors.reg("bulk-2", vectors.MACHINE, "BULK")])
    _converged("real case, with a registry", _go(str(case), "--out", out), out, tmp_path)
    assert vectors.MACHINE in _read(out)


def test_the_registry_is_the_cases_own_or_the_one_named(tmp_path):
    lanes = next(c for c in _DOC["cases"] if c["name"] == "three names of one machine, and no registry")
    root = _case(tmp_path, lanes)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    db = str(elsewhere / "registry.db")
    vectors.write_registry(db, [vectors.reg("a", vectors.MACHINE, "WIN-1M3263ACE5D"), vectors.reg("b", vectors.MACHINE, "DESKTOP-PM6C56D")])
    out = str(tmp_path / "out.jsonl")
    assert _go(root, "--out", out).returncode == 1 and _read(out) == ""           # no registry: three machines
    named = _go(root, "--out", out, "--registry", db)
    assert named.returncode == 0 and json.loads(_read(out))["join_key"][0] == vectors.MACHINE
    golden.check("crosssource", "a registry named", golden.digest(_read(out)))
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
