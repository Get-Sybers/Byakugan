"""The Go Anamnesis reader (go/anamnesis) against the Python one it ports.

- the committed vectors are what load_anamnesis_car in byakugan/readers.py
  returns today;
- the byakugan-anamnesis binary reproduces every vector, and refuses what the
  Python reader refuses;
- on the car.db the interchange tests build, both readers return the same
  events, and those events build the same tree through either store.

`go test` in go/anamnesis replays the same vectors without Python.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest

import gen_go_anamnesis_vectors as gen
import test_anamnesis_interchange as mem
from byakugan import readers, store
from go_engine import _binary as _engine_binary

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


def test_committed_vectors_are_what_the_python_reader_returns():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_anamnesis_vectors.py"


@pytest.mark.parametrize("case", gen.build()["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case, tmp_path):
    car_db = gen._build_db(str(tmp_path), case)
    assert _go_lines(car_db, case["image_name"]) == case["events"]


def test_binary_refuses_what_the_python_reader_refuses(tmp_path):
    for n, case in enumerate(gen.build()["error_cases"]):
        root = tmp_path / str(n)
        root.mkdir()
        proc = subprocess.run([_binary(), "--in", gen._build_db(str(root), case)],
                              capture_output=True, text=True)
        assert proc.returncode == 1, case["name"]
        assert "anamnesis:" in proc.stderr, case["name"]
    assert subprocess.run([_binary()], capture_output=True).returncode == 2
    missing = subprocess.run([_binary(), "--in", str(tmp_path / "absent" / "car.db")],
                             capture_output=True, text=True)
    assert missing.returncode == 1 and not (tmp_path / "absent").exists()


def test_the_interchange_database_reads_the_same_and_builds_the_same_tree(tmp_path):
    image_dir = tmp_path / "memory" / "IMG-7"
    image_dir.mkdir(parents=True)
    car_db = str(image_dir / "car.db")
    mem._make_anamnesis_car_db(car_db, mem._load_fixture_model(), mem._fixture_tables())

    python_events = readers.load_anamnesis_car(car_db)
    go_lines = _go_lines(car_db)
    assert go_lines == [json.dumps(ev) for ev in python_events]
    assert len(go_lines) >= 4

    # the Go reader's events through the Go store, against Python end to end
    py_dir, go_dir = str(tmp_path / "py"), str(tmp_path / "go")
    st = store.CarStore()
    st.insert_events(python_events)
    written = st.export_jsonl(py_dir)
    proc = subprocess.run([_engine_binary(), "store-export", "--in", "-", "--out-dir", go_dir],
                          input="".join(line + "\n" for line in go_lines),
                          capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == {"exported": written}
    assert sorted(os.listdir(go_dir)) == sorted(os.listdir(py_dir))
    for name in os.listdir(py_dir):
        with open(os.path.join(py_dir, name), "rb") as a, open(os.path.join(go_dir, name), "rb") as b:
            assert a.read() == b.read(), name
