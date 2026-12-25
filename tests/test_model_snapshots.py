"""The snapshots under SSOT/model/ that are still generated match their generator.

The superset (`superset/`) and the readable relationship model
(`relationships/declared.yml`, `derived.yml`) are written by
`python -m SSOT.utils.generator.snapshots` from the pinned sources and the
rule files. Its `--check` writes nothing and fails on a snapshot that differs
from what it would write: a hand edit to one is caught here and in
`make drift`.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

from go_engine import _REPO
from SSOT.utils.generator import snapshots

CHECKED = ("superset/model-objects.yml", "superset/relationship-types.yml",
           "relationships/declared.yml", "relationships/derived.yml")


def test_the_committed_snapshots_are_what_the_generator_gives():
    r = subprocess.run([sys.executable, "-m", "SSOT.utils.generator.snapshots", "--check"],
                       capture_output=True, text=True, check=False, cwd=_REPO)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "snapshots OK" in r.stdout


def test_the_check_fails_on_a_snapshot_that_was_edited(tmp_path, monkeypatch, capsys):
    model = os.path.join(_REPO, "SSOT", "model")
    for rel in CHECKED:
        os.makedirs(tmp_path / os.path.dirname(rel), exist_ok=True)
        shutil.copy(os.path.join(model, rel), tmp_path / rel)
    monkeypatch.setattr(snapshots, "_MODEL", str(tmp_path))
    monkeypatch.setattr(snapshots, "_CHECK", False)
    monkeypatch.setattr(snapshots, "_STALE", [])
    assert snapshots.main(["--check"]) == 0          # the copies are the committed files
    capsys.readouterr()

    with open(tmp_path / "relationships" / "declared.yml", "a", encoding="utf-8") as fh:
        fh.write("# edited by hand\n")
    monkeypatch.setattr(snapshots, "_STALE", [])
    assert snapshots.main(["--check"]) == 1
    err = capsys.readouterr().err
    assert "declared.yml differs from what the model gives" in err and "derived.yml" not in err
    # and nothing was written: the edit is still there
    assert (tmp_path / "relationships" / "declared.yml").read_text(encoding="utf-8").endswith("# edited by hand\n")
