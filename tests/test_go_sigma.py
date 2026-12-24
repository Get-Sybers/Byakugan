"""The Go sigma package (go/internal/sigma) against the Python Sigma layer it ports.

- the committed vectors are what byakugan/sigma.py answers today, and the
  embedded field map is the one the maps give;
- a rules directory, read by the standalone rule reader and compiled by the Go
  binary, gives the report `python -m byakugan.sigma` gives for the same
  directory, over the same tree, with hayabusa's lists honoured and not;
- and the same hits, in the same order.

`go test ./internal/sigma` replays the vectors without Python.
"""
from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys

import yaml

import gen_go_sigma_vectors as gen
from byakugan import sigma
from go_engine import _REPO, _binary

READER = os.path.join(_REPO, "SSOT", "utils", "import", "detections_sigma", "rules.py")
FIELDS = os.path.join(_REPO, "SSOT", "utils", "generator", "sigma_fields.py")


def _corpus(tmp_path) -> tuple[str, str, dict]:
    """The vectors' rules as a hayabusa-style directory of YAML, and their rows as a tree."""
    doc = gen.build()
    rules = tmp_path / "hayabusa" / "sigma"
    for n, rule in enumerate(doc["rules"]):
        path = rules / ("builtin" if n % 2 else "sysmon") / f"{n:04d}.yml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(rule, sort_keys=False, allow_unicode=True), encoding="utf-8")
    (rules / "broken.yml").write_text("a: [unclosed", encoding="utf-8")
    (rules / "notes.txt").write_text("not a rule file", encoding="utf-8")
    config = tmp_path / "hayabusa" / "config"
    config.mkdir()
    (config / "noisy_rules.txt").write_text("# noisy rules\n\nnoisy-1 # too broad\n", encoding="utf-8")
    (config / "exclude_rules.txt").write_text("excluded-2\n   \n#excluded-3\n", encoding="utf-8")
    tree = tmp_path / "tree"
    tree.mkdir()
    for obj, rows in doc["rows"].items():
        (tree / f"car_{obj}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    return str(rules), str(tree), doc


def _read_rules(rules: str) -> str:
    proc = subprocess.run([sys.executable, READER, "--rules", rules], capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def _go(lines: str, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "sigma", "--rules-json", "-", *argv], input=lines, capture_output=True, text=True, encoding="utf-8")


def _python(argv: list[str], capsys) -> str:
    capsys.readouterr()
    assert sigma.main(argv) == 0
    return capsys.readouterr().out


def test_committed_vectors_are_what_the_python_module_answers():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_sigma_vectors.py"


def test_the_embedded_field_map_is_the_one_the_maps_give():
    proc = subprocess.run([sys.executable, FIELDS, "--check"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_a_rules_directory_compiles_and_fires_the_same_in_both(tmp_path, capsys):
    rules, tree, doc = _corpus(tmp_path)
    lines = _read_rules(rules)
    assert json.loads(lines.splitlines()[0]) == {"skip_ids": ["excluded-2", "noisy-1"]}
    assert len(lines.splitlines()) == 1 + len(doc["rules"])          # the broken file and the notes are passed over

    for noisy in ([], ["--include-noisy"]):
        compiled = _go(lines, *noisy)
        assert (compiled.returncode, compiled.stdout) == (0, _python(["--rules", rules, *noisy], capsys))
        ran = _go(lines, "--car-dir", tree, *noisy)
        want = _python(["--rules", rules, "--car-dir", tree, *noisy], capsys)
        assert (ran.returncode, ran.stdout) == (0, want)
        report = json.loads(want)
        assert report["runnable"] >= 150 and report["rules_fired"] >= 50 and report["hits"] >= 100

        ans = sigma.load_sigma_analytics(rules, honor_lists=not noisy)
        hits = sigma.flag_store(tree, [a for a in ans if a.runnable])
        printed = _go(lines, "--car-dir", tree, "--hits", *noisy)
        assert printed.returncode == 0, printed.stderr
        assert [json.loads(line) for line in printed.stdout.splitlines()] == json.loads(json.dumps([dataclasses.asdict(h) for h in hits]))


def test_a_pattern_this_engine_cannot_run_is_said_so(tmp_path):
    rule = {"title": "lookahead", "id": "la", "logsource": {"category": "process_creation"}, "tags": ["attack.t1059"],
            "detection": {"selection": {"CommandLine|re": r"cmd(?=\.exe)"}, "condition": "selection"}}
    lines = json.dumps({"skip_ids": []}) + "\n" + json.dumps({"path": "la.yml", "doc": rule}) + "\n"
    proc = _go(lines)
    assert proc.returncode == 0 and json.loads(proc.stdout)["runnable"] == 1
    assert "1 pattern(s)" in proc.stderr and "cmd(?=" in proc.stderr
    assert _go(json.dumps({"skip_ids": []}) + "\n").stderr == ""


def test_the_command_needs_its_rules(tmp_path):
    assert subprocess.run([_binary(), "sigma"], capture_output=True).returncode == 2
    assert _go("", "--hits").returncode == 2                         # hits of what tree?
    assert subprocess.run([_binary(), "sigma", "--rules-json", str(tmp_path / "absent.jsonl")], capture_output=True).returncode == 1
    empty = _go("")
    assert empty.returncode == 0 and json.loads(empty.stdout) == {"rules": 0, "runnable": 0, "by_object": {}, "deferred": {}}
