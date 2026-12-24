"""The Go enrichment (go/internal/enrich) against the Python enrichment it ports.

- the committed vectors are what enrich in byakugan/enrich.py returns today;
- the Go binary's enrich command reproduces every vector and refuses what the
  Python enrichment refuses;
- on real builds, the Go enrichment of the pipeline's own events gives the
  events the Python enrichment gave. Some of the sources (tests/port_sources.py)
  are written to make every kind of link, and the test fails if one goes
  unmade;
- the Go stages chained (enrich, then the store) write the object files the
  Python pipeline writes, and for a memory image so do the Go reader, the Go
  enrichment and the Go store with no Python between them.

`go test ./internal/enrich` replays the same vectors without Python.
"""
from __future__ import annotations

import json
import subprocess

import pytest

import gen_go_enrich_vectors as gen
import port_sources
from byakugan import pipeline
from go_engine import _binary
from test_go_anamnesis import _go_lines as _go_reader_lines
from test_go_store import _anamnesis_source, _go, _go_export, _object_files


def _go_enrich(events: list[dict]) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "enrich", "--in", "-"], input=port_sources.lines(events),
                          capture_output=True, text=True, encoding="utf-8")


def test_committed_vectors_are_what_the_python_enrichment_returns():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_enrich_vectors.py"


@pytest.mark.parametrize("case", gen.build()["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case):
    proc = _go_enrich(case["events"])
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == case["enriched"]


def test_binary_refuses_what_the_python_enrichment_refuses():
    for case in gen.build()["error_cases"]:
        proc = _go_enrich(case["events"])
        assert proc.returncode == 1, case["name"]
        assert "enrich:" in proc.stderr, case["name"]


# --------------------------------------------------------------------------- #
# real builds
# --------------------------------------------------------------------------- #
# what the written sources must make the enrichment write, so that a link the
# test never exercised cannot pass for one that matches
_COLUMNS = ("owning_guid", "parent_guid", "link_confidence", "dest_fqdn")
_NATIVE = ("target_session_guid", "subject_session_guid", "session_login_guid", "session_logout_guid",
           "transfer_start_guid", "transfer_stop_guid", "executed_as_process_guid", "target_process_guid",
           "flow_guid", "server_cert_subject")


def _written(given: list[dict], out: list[dict]) -> set[str]:
    """The columns and native keys the enrichment wrote."""
    before = {(e["car_object"], json.dumps(e.get("guid")), e.get("car_action")): e for e in given}
    seen: set[str] = set()
    for ev in out:
        was = before.get((ev["car_object"], json.dumps(ev.get("guid")), ev.get("car_action")), {})
        seen.update(k for k in _COLUMNS if ev.get(k) not in (None, "") and ev.get(k) != was.get(k))
        native = ev.get("_native") if isinstance(ev.get("_native"), dict) else {}
        seen.update(k for k in _NATIVE if k in native)
    return seen


def test_real_builds_enrich_the_same(tmp_path, monkeypatch):
    written: set[str] = set()
    for n, build in enumerate(port_sources.python_builds(tmp_path, monkeypatch)):
        proc = _go_enrich(build.given)
        assert proc.returncode == 0, (build.name, proc.stderr)
        assert proc.stdout.splitlines() == [json.dumps(ev) for ev in build.enriched], build.name
        written |= _written(build.given, build.enriched)

        # the Go stages chained: enrich, then the store, write the same tree
        go_dir = str(tmp_path / f"go-{n}")
        _go_export([json.loads(line) for line in proc.stdout.splitlines()], go_dir)
        assert _object_files(go_dir) == _object_files(build.car_dir), build.name
    missing = set(_COLUMNS + _NATIVE) - written
    assert not missing, f"no real build made the enrichment write {sorted(missing)}"


def test_a_memory_image_becomes_the_same_rows_with_no_python_between(tmp_path):
    car_db = _anamnesis_source(tmp_path)
    py_dir, go_dir = str(tmp_path / "py"), str(tmp_path / "go")
    result = pipeline.process_file(car_db, py_dir)

    read = "".join(line + "\n" for line in _go_reader_lines(car_db))
    enriched = _go("enrich", "--in", "-", stdin=read).stdout
    summary = json.loads(_go("store-export", "--in", "-", "--out-dir", go_dir, stdin=enriched).stdout)

    assert summary["exported"] == result["exported"]
    assert _object_files(go_dir) == _object_files(py_dir)
    assert len(_object_files(go_dir)) >= 3
