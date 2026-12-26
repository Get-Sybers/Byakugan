"""The Go enrichment against the record of the Python one it replaced.

- the binary reproduces the vectors recorded from the Python enrichment before
  it was retired, and refuses what that enrichment refused;
- real sources enrich to what the record holds, and between them make the
  enrichment write every column and native key it can write. Some of the
  sources (tests/port_sources.py) are written for that;
- the stages chained (the events a source parses to, enriched, stored) write
  the object files the build writes.

The Go unit tests replay the same vectors against the package; these drive the
built binary.
"""
from __future__ import annotations

import json
import subprocess

import pytest

import golden
import port_sources
import vectors
from go_engine import _binary
from test_go_anamnesis import _events as _memory_events
from test_go_store import _go, _object_files

_DOC = vectors.load("enrich")


def _go_enrich(events: list[dict]) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "enrich", "--in", "-"], input=port_sources.lines(events),
                          capture_output=True, text=True, encoding="utf-8")


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case):
    proc = _go_enrich(case["events"])
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == case["enriched"]


def test_binary_refuses_what_the_python_enrichment_refused():
    for case in _DOC["error_cases"]:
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


def test_real_builds_enrich_as_recorded(tmp_path):
    written: set[str] = set()
    for n, build in enumerate(port_sources.builds(tmp_path)):
        enriched = _go("enrich", "--in", "-", stdin=build.parsed).stdout
        golden.check("enrich", build.name, golden.digest(enriched))
        written |= _written([json.loads(line) for line in build.parsed.splitlines()],
                            [json.loads(line) for line in enriched.splitlines()])

        # the stages chained: enrich, then the store, write the files the build wrote
        go_dir = str(tmp_path / f"chain-{n}")
        _go("store-export", "--in", "-", "--out-dir", go_dir, stdin=enriched)
        assert _object_files(go_dir) == _object_files(build.car_dir), build.name
    missing = set(_COLUMNS + _NATIVE) - written
    assert not missing, f"no real build made the enrichment write {sorted(missing)}"


def test_a_memory_image_becomes_its_rows_stage_by_stage(tmp_path):
    car_db = port_sources.anamnesis_source(tmp_path)
    build = port_sources.build("anamnesis", car_db, None, str(tmp_path / "built"))

    read = "".join(line + "\n" for line in _memory_events(car_db).stdout.splitlines())
    enriched = _go("enrich", "--in", "-", stdin=read).stdout
    chain_dir = str(tmp_path / "chain")
    summary = json.loads(_go("store-export", "--in", "-", "--out-dir", chain_dir, stdin=enriched).stdout)

    assert summary["exported"] == build.result["exported"]
    assert _object_files(chain_dir) == _object_files(build.car_dir)
    assert len(_object_files(chain_dir)) >= 3
