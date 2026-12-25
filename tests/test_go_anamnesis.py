"""The Go car.db reader against the record of the Python one it replaced.

- the binary reproduces the vectors recorded from the Python reader before it
  was retired, over real SQLite files, and refuses what that reader refused;
- the interchange fixture (a real build_car_schema shape) is read as the record
  holds, and its rows through the store are the object files of the build.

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
from go_engine import _binary as _engine_binary

_DOC = vectors.load("anamnesis")
_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_binary_path: str | None = None


def _binary() -> str:
    """A built byakugan-anamnesis, rebuilt once per session like the engine's
    binary (tests/go_engine.py): Go's build cache makes that a no-op when
    nothing changed."""
    global _binary_path
    if _binary_path is not None:
        return _binary_path
    binary = os.path.join(_REPO, "go", "bin", "byakugan-anamnesis")
    if shutil.which("go") is not None:
        proc = subprocess.run(["go", "build", "-o", os.path.join("..", "bin", "byakugan-anamnesis"),
                               "./cmd/byakugan-anamnesis"],
                              cwd=os.path.join(_REPO, "go", "anamnesis"),
                              capture_output=True, text=True)
        if proc.returncode != 0:
            pytest.fail(f"go build byakugan-anamnesis failed:\n{proc.stdout}\n{proc.stderr}",
                        pytrace=False)
    elif not os.path.isfile(binary):
        pytest.skip("Go toolchain not installed and no prebuilt byakugan-anamnesis")
    assert os.path.isfile(binary), binary
    _binary_path = binary
    return binary


def _go_lines(car_db: str, image_name: str | None = None) -> list[str]:
    argv = [_binary(), "--in", car_db]
    if image_name:
        argv += ["--image", image_name]
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.splitlines()


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case, tmp_path):
    car_db = vectors.anamnesis_db(str(tmp_path), case)
    assert _go_lines(car_db, case["image_name"]) == case["events"]


def test_binary_refuses_what_the_python_reader_refused(tmp_path):
    for n, case in enumerate(_DOC["error_cases"]):
        root = tmp_path / str(n)
        root.mkdir()
        proc = subprocess.run([_binary(), "--in", vectors.anamnesis_db(str(root), case)],
                              capture_output=True, text=True)
        assert proc.returncode == 1, case["name"]
        assert "anamnesis:" in proc.stderr, case["name"]
    assert subprocess.run([_binary()], capture_output=True).returncode == 2
    missing = subprocess.run([_binary(), "--in", str(tmp_path / "absent" / "car.db")],
                             capture_output=True, text=True)
    assert missing.returncode == 1 and not (tmp_path / "absent").exists()


def test_the_interchange_database_reads_as_recorded_and_stores_as_the_build_does(tmp_path):
    car_db = port_sources.anamnesis_source(tmp_path)
    go_lines = _go_lines(car_db)
    golden.check("anamnesis", "interchange", golden.digest("".join(line + "\n" for line in go_lines)))
    assert len(go_lines) >= 4

    # the reader's events through the store: the files the store wrote for the record
    go_dir = str(tmp_path / "go")
    proc = subprocess.run([_engine_binary(), "store-export", "--in", "-", "--out-dir", go_dir],
                          input="".join(line + "\n" for line in go_lines),
                          capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
    golden.check("anamnesis", "interchange/stored", {"printed": proc.stdout, "tree": golden.tree(go_dir)})
