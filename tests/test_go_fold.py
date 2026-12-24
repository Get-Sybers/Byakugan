"""The Go fold (go/internal/enrich) against the Python fold it ports.

- the committed vectors are what fold in byakugan/enrich.py returns today, and
  the rules the Go engine embeds are the hand-written rule file;
- the Go binary's fold command reproduces every vector and refuses what the
  Python fold refuses;
- on real builds, including one whose source holds every record twice, the Go
  fold of the pipeline's own events gives the rows the Python fold gave.

`go test ./internal/enrich` replays the same vectors without Python.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

import gen_go_fold_vectors as gen
from byakugan import enrich, pipeline
from go_engine import _binary
from test_go_store import _real_sources, _sysmon

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))


def _go_fold(events: list[dict], mode: str | None = None) -> subprocess.CompletedProcess:
    argv = [_binary(), "fold", "--in", "-"]
    if mode:
        argv += ["--mode", mode]
    lines = "".join(json.dumps(ev, default=str) + "\n" for ev in events)
    return subprocess.run(argv, input=lines, capture_output=True, text=True, encoding="utf-8")


def test_committed_vectors_are_what_the_python_fold_returns():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_fold_vectors.py"


def test_go_embeds_the_hand_written_rules():
    proc = subprocess.run([sys.executable, os.path.join("SSOT", "utils", "generator", "go_inputs.py"),
                           "--check"], cwd=_REPO, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    with open(os.path.join(_REPO, "go", "internal", "rules", "relationships.json"), encoding="utf-8") as fh:
        assert json.load(fh) == enrich.rules()


@pytest.mark.parametrize("case", gen.build()["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case):
    proc = _go_fold(case["events"], case["mode"])
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == case["folded"]


def test_binary_refuses_what_the_python_fold_refuses():
    for case in gen.build()["error_cases"]:
        proc = _go_fold(case["events"], case["mode"])
        assert proc.returncode == 1, case["name"]
        assert "enrich:" in proc.stderr, case["name"]


def _doubled_source(root) -> str:
    """One source whose two files hold the same Sysmon records: every event
    arrives twice, so every row folds."""
    src = root / "doubled"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [_sysmon(1, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000", "CommandLine": "evil.exe /x",
                           "User": r"CORP\alice", "ParentProcessId": "4"}),
            _sysmon(7, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "ImageLoaded": r"C:\x.dll"}),
            _sysmon(11, 3, {**proc, "UtcTime": "2020-01-01 00:00:03.000",
                            "TargetFilename": r"C:\Users\alice\a.txt"})]
    text = "\n".join(json.dumps(r) for r in recs) + "\n"
    (src / "Sysmon_EvtxECmd_Output.json").write_text(text, encoding="utf-8")
    (src / "Copy_EvtxECmd_Output.json").write_text(text, encoding="utf-8")
    return str(src)


def test_real_builds_fold_the_same(tmp_path, monkeypatch):
    calls: list[tuple[list[dict], list[str]]] = []
    real_fold = enrich.fold

    def recording_fold(events, mode=None):
        given = json.loads(json.dumps(events, default=str))
        out = real_fold(events, mode)
        calls.append((given, [json.dumps(ev, default=str) for ev in out]))
        return out

    monkeypatch.setattr(enrich, "fold", recording_fold)
    sources = _real_sources(tmp_path) + [("doubled", _doubled_source(tmp_path), None)]
    for n, (_name, path, host) in enumerate(sources):
        pipeline.process_file(path, str(tmp_path / f"out-{n}"), default_host=host)
    assert len(calls) == len(sources)

    folded_something = 0
    for given, python_rows in calls:
        proc = _go_fold(given)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.splitlines() == python_rows
        folded_something += len(python_rows) < len(given)
    assert folded_something >= 1, "no real build folded anything, so the fold itself went untested"
