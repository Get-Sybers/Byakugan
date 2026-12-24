"""The Go timeline package (go/internal/timeline) against the Python timeline it ports.

- the committed vectors are what byakugan/timeline.py answers today;
- the Go binary's timeline command writes, for every recorded tree under
  every recorded set of filters, the lines the Python module writes, and
  stops with the same message where it stops;
- given entries that were made elsewhere (--entries), it puts them in the
  order the Python module puts them in;
- for the trees the Python pipeline builds from every test source, and for
  all of them read as one, the two write the same file and print the same
  summary under a dozen sets of filters.

`go test ./internal/timeline` replays the vectors without Python.
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

import gen_go_timeline_vectors as gen
import port_sources
from byakugan import pipeline, timeline
from go_engine import _binary
from port_trees import ROOT, write_tree

_DOC = gen.build()


def _go(*argv: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "timeline", *argv], capture_output=True, text=True, encoding="utf-8", input=stdin)


def _flags(o: dict) -> list[str]:
    flags = [x for name in ("host", "after", "before") if o[name] is not None for x in (f"--{name}", o[name])]
    return flags + ["--objects-only"] * o["objects_only"] + ["--edges-only"] * o["edges_only"]


def _python(argv: list[str], capsys) -> tuple[int, str, str]:
    """python -m byakugan.timeline ARGV: its exit code and what it printed."""
    capsys.readouterr()
    try:
        code, stopped = timeline.main(argv), ""
    except SystemExit as exc:                 # a message is what the interpreter prints, and exits 1 on
        code, stopped = (exc.code, "") if isinstance(exc.code, int) else (1, f"{exc.code}\n")
    out = capsys.readouterr()
    return code, out.out, out.err + stopped


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", newline="") as fh:
            return fh.read()
    except OSError:
        return None


def _written(lines: list[str]) -> str:
    return "".join(line + "\n" for line in lines)


def test_committed_vectors_are_what_the_python_timeline_answers():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_timeline_vectors.py"


@pytest.mark.parametrize("tree", _DOC["trees"], ids=lambda t: t["name"])
def test_binary_writes_the_recorded_timelines(tree, tmp_path):
    root = str(tmp_path / "tree")
    os.makedirs(root)
    write_tree(root, tree["entries"])
    path = os.path.join(root, tree["path"]) if tree["path"] else root
    for n, run in enumerate(tree["runs"]):
        o, out = run["options"], str(tmp_path / f"out-{n}.jsonl")
        proc = _go(path, "--out", out, *_flags(o))
        if o["objects_only"] and o["edges_only"]:
            assert proc.returncode == 2 and _read(out) is None     # the command line allows one of the two
        elif "stops" in run:
            assert (proc.returncode, proc.stdout, proc.stderr.replace(root, ROOT)) == (1, "", run["stops"] + "\n"), o
        elif "raises" in run:
            assert (proc.returncode, proc.stdout) == (1, ""), o
        else:
            assert _read(out) == _written(run["lines"]), o
            assert proc.returncode == (0 if run["lines"] else 1), proc.stderr
            summary = json.loads(proc.stdout)
            assert (summary["car_dir"], summary["timeline"], summary["entries"]) == (path, out, len(run["lines"]))


@pytest.mark.parametrize("case", _DOC["sorts"], ids=lambda c: c["name"])
def test_binary_orders_entries_made_elsewhere(case, tmp_path):
    entries = str(tmp_path / "entries.jsonl")
    with open(entries, "w", encoding="utf-8") as fh:
        fh.write(_written([json.dumps(e) for e in case["entries"]]))
    out = str(tmp_path / "out.jsonl")
    proc = _go(str(tmp_path), "--entries", entries, "--out", out, *_flags(case["options"]))
    if "raises" in case:
        assert (proc.returncode, proc.stdout) == (1, "")
        assert "cannot be ordered" in proc.stderr
        return
    assert _read(out) == _written(case["lines"])
    assert proc.returncode == (0 if case["lines"] else 1), proc.stderr
    piped = _go(str(tmp_path), "--entries", "-", *_flags(case["options"]), stdin=_read(entries))
    assert _read(str(tmp_path / "timeline.jsonl")) == _written(case["lines"]), piped.stderr


FILTERS = [[], ["--objects-only"], ["--edges-only"], ["--host", "HOST-A"], ["--host", ""],
           ["--after", "2020-01-01T00:00:10Z"], ["--before", "2020-01-01 00:00:10.5"],
           ["--after", "2020-01-01T00:00:05+00:00", "--before", "2020-01-01T00:00:20Z"],
           ["--after", "yesterday"], ["--before", ""], ["--in-range-only"], ["--in-range-only", "--objects-only"]]


def _both(tree: str, flags: list[str], tmp_path, capsys) -> tuple[str | None, dict | None]:
    """Run both on a tree and hold them to each other; return the file and the summary."""
    py_out, go_out = str(tmp_path / "py.jsonl"), str(tmp_path / "go.jsonl")
    for stale in (py_out, go_out):
        if os.path.exists(stale):
            os.remove(stale)
    code, out, err = _python([tree, "--out", py_out, *flags], capsys)
    proc = _go(tree, "--out", go_out, *flags)
    assert proc.returncode == code, (tree, flags, proc.stderr)
    assert proc.stderr == err, (tree, flags)
    assert proc.stdout.replace(go_out, "OUT") == out.replace(py_out, "OUT"), (tree, flags)
    assert _read(go_out) == _read(py_out), (tree, flags)
    return _read(go_out), json.loads(out) if out else None


def test_real_builds_get_the_same_timeline_from_both(tmp_path, monkeypatch, capsys):
    builds = port_sources.python_builds(tmp_path, monkeypatch, derive_pass=True)
    bulk = str(tmp_path / "py-bulk")
    pipeline.process_file(port_sources.bulk_source(tmp_path, 5, records=600), bulk, derive_pass=True)
    trees = [b.car_dir for b in builds] + [bulk, str(tmp_path), str(tmp_path / "absent")]
    entries = objects = edges = 0
    for tree in trees:
        for flags in FILTERS:
            written, summary = _both(tree, flags, tmp_path, capsys)
            if summary and not flags:
                entries += summary["entries"]
                objects += summary["objects"]
                edges += summary["relationships"]
    # the comparison ran on real timelines: every source's, and all of them as one
    assert objects >= 1000 and edges >= 1000 and entries == objects + edges


def test_stamps_no_event_can_carry_are_counted_and_left_out_on_request(tmp_path, capsys):
    stamps = ["1970-01-01T00:00:00Z", "1979-12-31T23:59:59Z", "1980-01-01T00:00:00Z", "2020-06-01T12:00:00Z",
              "2106-02-07T06:28:15Z", "9999-12-31T23:59:59Z", "soon", "12", "2020-13-01T00:00:00Z"]
    tree = str(tmp_path / "tree")
    write_tree(tree, [{"file": "car_process.jsonl", "text": _written(
        [json.dumps({"timestamp": ts, "car_object": "process", "guid": f"p-{n}"}) for n, ts in enumerate(stamps)])}])
    written, summary = _both(tree, [], tmp_path, capsys)
    assert (summary["entries"], summary["first"], summary["last"], summary["out_of_range"]) == (
        9, "1980-01-01T00:00:00Z", "2020-06-01T12:00:00Z", 7)
    kept, summary = _both(tree, ["--in-range-only"], tmp_path, capsys)
    assert (summary["entries"], summary["out_of_range"]) == (2, 7) and len(kept.splitlines()) == 2


def test_the_arguments_come_in_any_order(tmp_path):
    tree = str(tmp_path / "tree")
    write_tree(tree, _DOC["trees"][0]["entries"])
    a, b = str(tmp_path / "a.jsonl"), str(tmp_path / "b.jsonl")
    first = _go(tree, "--out", a, "--host", "HOST", "--objects-only")
    second = _go("--objects-only", "--out", b, tree, "--host", "HOST")
    assert first.returncode == second.returncode == 0
    assert _read(a) == _read(b) and first.stdout.replace(a, "OUT") == second.stdout.replace(b, "OUT")
    default = _go(tree)
    assert default.returncode == 0 and json.loads(default.stdout)["timeline"] == os.path.join(tree, "timeline.jsonl")
    assert _go().returncode == 2 and _go(tree, tree).returncode == 2
