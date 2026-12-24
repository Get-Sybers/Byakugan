"""The Go analytics package (go/internal/analytics) against the Python behaviour layer it ports.

- the committed vectors are what byakugan/analytics.py answers today;
- the embedded corpus is the pinned MITRE CAR analytics, as the generator renders them;
- the Go binary's analytics command prints the coverage report the Python
  module prints, as text and as JSON;
- over the trees the Python pipeline builds from every test source, and over
  a tree of rows written to trigger the corpus, it scores the hits the Python
  analytics score, in the same order.

`go test ./internal/analytics` replays the vectors without Python.
"""
from __future__ import annotations

import dataclasses
import json
import os
import subprocess

import gen_go_analytics_vectors as gen
import port_sources
from byakugan import analytics, store
from go_engine import _binary


def _go(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "analytics", *argv], capture_output=True, text=True, encoding="utf-8")


def _go_hits(car_dir: str) -> list[dict]:
    proc = _go("--car-dir", car_dir)
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines()]


def _python_hits(car_dir: str) -> list[dict]:
    return json.loads(json.dumps([dataclasses.asdict(h) for h in analytics.flag_store(car_dir)]))


def test_committed_vectors_are_what_the_python_module_answers():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_analytics_vectors.py"


def test_binary_prints_the_python_coverage_report(capsys):
    capsys.readouterr()
    assert analytics.main([]) == 0
    text = capsys.readouterr().out
    assert analytics.main(["--json"]) == 0
    as_json = capsys.readouterr().out
    assert (_go().returncode, _go().stdout) == (0, text)
    assert (_go("--json").returncode, _go("--json").stdout) == (0, as_json)
    assert json.loads(as_json)["runnable"] >= 40
    assert _go("unexpected").returncode == 2


def test_real_builds_score_the_same_hits_in_both(tmp_path, monkeypatch):
    builds = port_sources.python_builds(tmp_path, monkeypatch, derive_pass=True)
    hits = 0
    for b in builds:
        want = _python_hits(b.car_dir)
        assert _go_hits(b.car_dir) == want, b.name
        hits += len(want)
    assert _go_hits(str(tmp_path / "absent")) == _python_hits(str(tmp_path / "absent")) == []
    assert hits >= 1, "no test source triggers any analytic: the comparison ran on nothing"


def test_a_tree_written_to_trigger_the_corpus_scores_the_same_hits(tmp_path):
    fuzz = gen.build()["fuzz"]
    tree = str(tmp_path / "tree")
    os.makedirs(tree)
    for obj, rows in fuzz["rows"].items():        # as lines, the way a build leaves them
        with open(os.path.join(tree, f"car_{obj}.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(r) + "\n" for r in rows))
    want = _python_hits(tree)
    assert _go_hits(tree) == want
    assert len({h["analytic_id"] for h in want}) >= 40
    # and the same rows through the store, which lays them out by the model
    st = store.CarStore()
    st.insert_events([{**{k: v for k, v in r.items() if k != "native"}, "_native": r.get("native") or {}}
                      for rows in fuzz["rows"].values() for r in rows])
    written = str(tmp_path / "written")
    os.makedirs(written)
    st.export_jsonl(written)
    want = _python_hits(written)
    assert _go_hits(written) == want and len(want) >= 100
