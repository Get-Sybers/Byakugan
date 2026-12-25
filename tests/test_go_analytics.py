"""The Go behaviour analytics against the record of the Python ones.

- the binary prints the coverage report recorded from the Python module before
  it was retired;
- real builds (tests/port_sources.py) score the hits the record holds;
- a tree written to trigger the corpus scores the recorded hits, as lines and
  through the store.

The Go unit tests replay the same vectors against the package; these drive the
built binary.
"""
from __future__ import annotations

import json
import os
import subprocess

import golden
import port_sources
import vectors
from go_engine import _binary
from test_go_store import _go_export

_DOC = vectors.load("analytics")


def _go(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "analytics", *argv], capture_output=True, text=True, encoding="utf-8")


def _go_hits(car_dir: str) -> list[dict]:
    proc = _go("--car-dir", car_dir)
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines()]


def test_binary_prints_the_coverage_report_recorded():
    as_json = _go("--json")
    assert as_json.returncode == 0 and json.loads(as_json.stdout) == _DOC["report"]
    assert _DOC["report"]["runnable"] >= 40
    as_text = _go()
    assert as_text.returncode == 0
    golden.check("analytics", "the report as text", golden.digest(as_text.stdout))
    assert _go("unexpected").returncode == 2


def test_real_builds_score_the_hits_recorded(tmp_path):
    hits = 0
    for b in port_sources.builds(tmp_path, derive_pass=True):
        found = _go_hits(b.car_dir)
        golden.check("analytics", f"hits/{b.name}", found)
        hits += len(found)
    assert _go_hits(str(tmp_path / "absent")) == []
    assert hits >= 1, "no test source triggers any analytic: the record is of nothing"


def test_a_tree_written_to_trigger_the_corpus_scores_the_hits_recorded(tmp_path):
    fuzz = _DOC["fuzz"]
    tree = str(tmp_path / "tree")
    os.makedirs(tree)
    for obj, rows in fuzz["rows"].items():        # as lines, the way a build leaves them
        with open(os.path.join(tree, f"car_{obj}.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(r) + "\n" for r in rows))
    found = _go_hits(tree)
    assert found == fuzz["hits"]
    assert len({h["analytic_id"] for h in found}) == fuzz["analytics_hit"] >= 40
    # and the same rows through the store, which lays them out by the model
    written = str(tmp_path / "written")
    _go_export([{**{k: v for k, v in r.items() if k != "native"}, "_native": r.get("native") or {}}
                for rows in fuzz["rows"].values() for r in rows], written)
    stored = _go("--car-dir", written)
    assert stored.returncode == 0 and len(stored.stdout.splitlines()) >= 100
    golden.check("analytics", "the fuzz rows, through the store", golden.digest(stored.stdout))
