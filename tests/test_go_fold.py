"""The Go fold against the record of the Python one it replaced.

- the rules Go embeds are the hand-written ones;
- the binary reproduces the vectors recorded from the Python fold before it
  was retired, and refuses what that fold refused;
- a real source whose every event arrives twice folds, and builds the tree the
  record holds.

The Go unit tests replay the same vectors against the package; these drive the
built binary.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

import golden
import port_sources
import vectors
from SSOT.utils import tree as published
from go_engine import _binary

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
_DOC = vectors.load("fold")


def _go_fold(events: list[dict], mode: str | None = None) -> subprocess.CompletedProcess:
    argv = [_binary(), "fold", "--in", "-"]
    if mode:
        argv += ["--mode", mode]
    lines = "".join(json.dumps(ev, default=str) + "\n" for ev in events)
    return subprocess.run(argv, input=lines, capture_output=True, text=True, encoding="utf-8")


def test_go_embeds_the_hand_written_rules():
    proc = subprocess.run([sys.executable, os.path.join("SSOT", "utils", "generator", "go_inputs.py"),
                           "--check"], cwd=_REPO, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    with open(os.path.join(_REPO, "go", "internal", "rules", "relationships.json"), encoding="utf-8") as fh:
        assert json.load(fh) == published.relationship_rules()


@pytest.mark.parametrize("case", _DOC["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case):
    proc = _go_fold(case["events"], case["mode"])
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == case["folded"]


def test_binary_refuses_what_the_python_fold_refused():
    for case in _DOC["error_cases"]:
        proc = _go_fold(case["events"], case["mode"])
        assert proc.returncode == 1, case["name"]
        assert "enrich:" in proc.stderr, case["name"]


def _doubled_source(root) -> str:
    """One source whose two files hold the same Sysmon records: every event
    arrives twice, so every row folds."""
    src = root / "doubled"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [port_sources.sysmon(1, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000", "CommandLine": "evil.exe /x",
                                       "User": r"CORP\alice", "ParentProcessId": "4"}),
            port_sources.sysmon(7, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "ImageLoaded": r"C:\x.dll"}),
            port_sources.sysmon(11, 3, {**proc, "UtcTime": "2020-01-01 00:00:03.000",
                                        "TargetFilename": r"C:\Users\alice\a.txt"})]
    text = "\n".join(json.dumps(r) for r in recs) + "\n"
    (src / "Sysmon_EvtxECmd_Output.json").write_text(text, encoding="utf-8")
    (src / "Copy_EvtxECmd_Output.json").write_text(text, encoding="utf-8")
    return str(src)


def test_real_builds_fold_as_recorded(tmp_path):
    sources = port_sources.real_sources(tmp_path) + [("doubled", _doubled_source(tmp_path), None)]
    folded_something = 0
    for n, (name, path, host) in enumerate(sources):
        build = port_sources.build(name, path, host, str(tmp_path / f"car-{n}"))
        given = len(build.parsed.splitlines())
        proc = subprocess.run([_binary(), "fold", "--in", "-"], input=build.parsed, capture_output=True,
                              text=True, encoding="utf-8")
        assert proc.returncode == 0, (name, proc.stderr)
        folded = len(proc.stdout.splitlines())
        golden.check("fold", name, {"given": given, "folded": golden.digest(proc.stdout)})
        folded_something += folded < given
        if name == "doubled":
            # six events arrive, three rows are written: the build folds as the stage does
            assert (given, folded, build.result["events"]) == (6, 3, 3)
            golden.check("fold", "doubled/build", build.record(tmp_path))
    assert folded_something >= 1, "no real build folded anything, so the fold itself went untested"
