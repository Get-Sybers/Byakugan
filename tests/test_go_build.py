"""The Go build (`byakugan-parse build`) against the Python pipeline it ports.

- the manifests the Go build embeds are the ones the maps imply today;
- for every source (tests/port_sources.py), with and without the derived
  pass, the Go build writes the tree the Python pipeline writes, file for file
  and byte for byte (the object rows, sources.yaml and the relationship
  files), prints the same summary and exits with the same code;
- the same holds with the maps named outright, and with a host given;
- a batch over a processed tree gives the same results and the same trees,
  passes over what is built and builds it again when forced;
- a source that fails does not stop a batch, in either engine.

`go test ./internal/pipeline` replays the discovery and routing vectors; the
build itself has no vectors, because its inputs are files and its outputs
trees: it is held here, on whole builds.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest
import yaml

import port_sources
import test_go_anamnesis
from byakugan import gen_sources, pipeline, sources_model
from go_engine import _binary
from processed_fixtures import write_framework_tree
from test_go_store import _sysmon
from test_pipeline_discovery import _write_tool_tree


@pytest.fixture(autouse=True)
def _reader_beside_the_engine():
    """The build runs the car.db reader it finds beside its own binary."""
    assert os.path.dirname(test_go_anamnesis._binary()) == os.path.dirname(_binary())


def _go_build(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "build", *argv], capture_output=True, text=True, encoding="utf-8")


def _tree(car_dir) -> dict[str, bytes]:
    """Every file of a built tree, by its path below the tree."""
    out = {}
    for cur, _dirs, files in os.walk(str(car_dir)):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as fh:
                out[os.path.relpath(path, str(car_dir))] = fh.read()
    return out


def _summary(result, car_dir) -> str:
    """A build's summary as it is printed, with the tree it names stood in for."""
    return json.dumps(result, default=str).replace(str(car_dir), "OUT")


def _exit_code(result: dict) -> int:
    return 0 if result["events"] or result["artefacts"] else 1


def test_go_embeds_the_manifests_the_maps_imply():
    with open(gen_sources.GO_MANIFESTS, encoding="utf-8") as fh:
        text = fh.read()
    assert text == gen_sources.go_manifests(), "run python -m byakugan.gen_sources --write-go"
    embedded = json.loads(text)
    docs = sources_model.all_source_docs()
    assert sorted(embedded["manifests"]) == sorted(docs)
    for source_id, rendered in embedded["manifests"].items():
        assert yaml.safe_load(rendered) == docs[source_id]
    assert embedded["problems"] == sources_model.validate_against_car_model()


@pytest.mark.parametrize("derive", [False, True], ids=["declared", "derived"])
def test_every_source_builds_the_same_tree(tmp_path, derive):
    files: set[str] = set()
    manifests = 0
    for n, (name, path, host) in enumerate(port_sources.sources(tmp_path)):
        py_dir, go_dir = tmp_path / f"py-{n}", tmp_path / f"go-{n}"
        result = pipeline.process_file(path, str(py_dir), default_host=host, derive_pass=derive)

        argv = ["--in", path, "--out", str(go_dir)]
        argv += ["--host", host] if host is not None else []
        proc = _go_build(*argv, *(["--derive"] if derive else []))
        assert proc.returncode == _exit_code(result), (name, proc.stderr)
        assert proc.stdout.replace(str(go_dir), "OUT") == _summary(result, py_dir) + "\n", name
        assert _tree(go_dir) == _tree(py_dir), name
        files.update(_tree(py_dir))
        manifests += len(result["sources"])
    # the builds between them write every kind of file a build can write
    expected = {"sources.yaml", "car_relationships.jsonl", "car_process.jsonl", "car_file.jsonl", "car_flow.jsonl"}
    expected |= {"car_inferred.jsonl", "car_content.jsonl"} if derive else set()
    assert expected <= files and manifests >= 15


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_large_source_written_at_random_builds_the_same_tree(tmp_path, seed):
    """Thousands of rows that share times, pids, hashes and accounts: whether
    the two engines break ties alike is something no small source shows."""
    path = port_sources.bulk_source(tmp_path, seed)
    py_dir, go_dir = tmp_path / "py", tmp_path / "go"
    result = pipeline.process_file(path, str(py_dir), derive_pass=True)
    proc = _go_build("--in", path, "--out", str(go_dir), "--derive")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.replace(str(go_dir), "OUT") == _summary(result, py_dir) + "\n"
    assert _tree(go_dir) == _tree(py_dir)
    # a source worth the name: rows, links by guid and by pid, derived edges, inferred and content nodes
    assert result["events"] >= 2500 and result["relationships"] >= 3000 and result["derived"] >= 300
    assert result["inferred_nodes"] >= 3 and result["content_nodes"] >= 8
    confidences = {json.loads(line)["link_confidence"] for line in _tree(py_dir)["car_file.jsonl"].splitlines()}
    assert {"definitive", "heuristic"} <= confidences


def _one_file_source(root) -> str:
    src = root / "one"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [_sysmon(1, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000", "CommandLine": "evil.exe"}),
            _sysmon(11, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "TargetFilename": r"C:\a.txt"}),
            port_sources.evtx(4624, 3, "Security", {"TargetUserName": "alice", "TargetLogonId": "0x111"},
                              "2020-01-01T00:00:03Z")]
    for r in recs:
        r.pop("Computer", None)     # no host in the records: the fallback decides
    path = src / "Mixed_EvtxECmd_Output.json"
    path.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("artefacts", [None, ["evtx_sysmon"], ["evtx_security", "evtx_sysmon"], ["nothing_by_this_name"]],
                         ids=["routed", "one-map", "two-maps", "unknown-map"])
@pytest.mark.parametrize("host", [None, "", "FALLBACK"], ids=["no-host", "empty-host", "host"])
def test_maps_and_hosts_named_by_the_caller(tmp_path, artefacts, host):
    path = _one_file_source(tmp_path)
    py_dir, go_dir = tmp_path / "py", tmp_path / "go"
    argv = ["--in", path, "--out", str(go_dir)]
    argv += ["--artefacts", ",".join(artefacts)] if artefacts else []
    argv += ["--host", host] if host is not None else []
    proc = _go_build(*argv, "--derive")
    try:
        result = pipeline.process_file(path, str(py_dir), artefacts=artefacts, default_host=host, derive_pass=True)
    except RuntimeError:
        # the Python pipeline fails where the parser does: a map it does not know
        assert artefacts == ["nothing_by_this_name"] and proc.returncode == 1 and "build:" in proc.stderr
        return
    assert proc.returncode == _exit_code(result), proc.stderr
    assert proc.stdout.replace(str(go_dir), "OUT") == _summary(result, py_dir) + "\n"
    assert _tree(go_dir) == _tree(py_dir)
    hosts = {json.loads(line)["source_host"] for line in _tree(py_dir).get("car_process.jsonl", b"").splitlines()}
    assert hosts <= {host}


def test_a_source_that_holds_nothing_builds_an_empty_tree(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "notes.txt").write_text("not a processor's output\n", encoding="utf-8")
    py_dir, go_dir = tmp_path / "py", tmp_path / "go"
    result = pipeline.process_file(str(empty), str(py_dir))
    proc = _go_build("--in", str(empty), "--out", str(go_dir))
    assert proc.returncode == 1 == _exit_code(result)
    assert proc.stdout.replace(str(go_dir), "OUT") == _summary(result, py_dir) + "\n"
    assert _tree(go_dir) == _tree(py_dir) == {"sources.yaml": b"", "car_relationships.jsonl": b""}


def _processed_trees(root) -> list[str]:
    trees = []
    for name, write in (("framework", write_framework_tree), ("scoped", lambda d: _write_tool_tree(d, "case-7"))):
        tree = root / name
        tree.mkdir()
        write(tree)
        trees.append(str(tree))
    return trees


def _batch_results(results: list[dict], root) -> list[dict]:
    """Batch results with the output root stood in for, and an error reduced
    to its being one: its text is the language's."""
    out = json.loads(json.dumps(results, default=str).replace(str(root), "OUT"))
    for r in out:
        if "error" in r:
            r["error"] = "<error>"
    return out


@pytest.mark.parametrize("derive", [False, True], ids=["declared", "derived"])
def test_a_batch_builds_the_same_trees(tmp_path, derive):
    flag = ["--derive"] if derive else []
    for tree in _processed_trees(tmp_path):
        py_root, go_root = tree + "-py", tree + "-go"
        python = pipeline.run_batch(tree, py_root, derive_pass=derive)
        proc = _go_build("--batch", tree, "--out", go_root, *flag)
        assert proc.returncode == (0 if any("error" not in r for r in python) else 1), proc.stderr
        assert _batch_results(json.loads(proc.stdout), go_root) == _batch_results(python, py_root)
        assert _tree(go_root) == _tree(py_root)
        assert len(python) >= 5 and not any("error" in r for r in python)

        # built already: every source is passed over, and nothing is written
        before = _tree(go_root)
        again = _go_build("--batch", tree, "--out", go_root, *flag)
        assert again.returncode == 0
        assert json.loads(again.stdout) == pipeline.run_batch(tree, py_root, derive_pass=derive)
        assert all(r.get("skipped") == "exists" for r in json.loads(again.stdout)) and _tree(go_root) == before

        # forced: built again, to the same trees
        forced = _go_build("--batch", tree, "--out", go_root, "--force", *flag)
        assert _batch_results(json.loads(forced.stdout), go_root) == _batch_results(
            pipeline.run_batch(tree, py_root, force=True, derive_pass=derive), py_root)
        assert _tree(go_root) == _tree(py_root) == before


def test_a_batch_writes_under_the_tree_unless_told_where(tmp_path, capsys):
    python_tree, go_tree = tmp_path / "py", tmp_path / "go"
    for tree in (python_tree, go_tree):
        tree.mkdir()
        write_framework_tree(tree)
    assert pipeline.main(["--batch", str(python_tree)]) == 0
    python = json.loads(capsys.readouterr().out)
    proc = _go_build("--batch", str(go_tree))
    assert proc.returncode == 0, proc.stderr
    assert _batch_results(json.loads(proc.stdout), go_tree) == _batch_results(python, python_tree)
    assert _tree(go_tree / "car") == _tree(python_tree / "car") and len(_tree(go_tree / "car")) >= 10


def test_a_source_that_fails_does_not_stop_a_batch(tmp_path):
    trees = []
    for name in ("py", "go"):
        tree = tmp_path / name
        tree.mkdir()
        write_framework_tree(tree)
        # a record that is not an object: the parser refuses the file
        bad = tree / "windows_logs" / "BROKEN" / "goevtx.jsonl"
        bad.parent.mkdir(parents=True)
        bad.write_text('{"EventId": 4624}\n[1, 2, 3]\n', encoding="utf-8")
        trees.append(tree)
    python = pipeline.run_batch(str(trees[0]), str(trees[0] / "car"))
    proc = _go_build("--batch", str(trees[1]))
    assert proc.returncode == 0
    go = json.loads(proc.stdout)
    assert _batch_results(go, trees[1]) == _batch_results(python, trees[0])
    failed = [r for r in go if "error" in r]
    assert [r["source"] for r in failed] == ["windows_logs_BROKEN"] and "not a JSON object" in failed[0]["error"]
    assert _tree(trees[1] / "car") == _tree(trees[0] / "car")

    # alone, the same source is an error and exits 1; nothing but its directory is left
    alone = _go_build("--in", str(trees[1] / "windows_logs" / "BROKEN"), "--out", str(tmp_path / "alone"))
    assert alone.returncode == 1 and "not a JSON object" in alone.stderr and alone.stdout == ""


def test_a_batch_in_which_nothing_builds_exits_1(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert pipeline.run_batch(str(empty), str(empty / "car")) == []
    proc = _go_build("--batch", str(empty))
    assert proc.returncode == 1 and json.loads(proc.stdout) == []


def test_a_memory_image_needs_its_reader(tmp_path, monkeypatch):
    car_db = port_sources.memory_source(tmp_path)
    monkeypatch.setenv("BYAKUGAN_ANAMNESIS_BIN", str(tmp_path / "no-such-binary"))
    refused = _go_build("--in", car_db, "--out", str(tmp_path / "refused"))
    assert refused.returncode == 1 and "BYAKUGAN_ANAMNESIS_BIN" in refused.stderr

    # named outright, away from the engine's own directory
    elsewhere = tmp_path / "bin" / "reader"
    elsewhere.parent.mkdir()
    shutil.copy2(test_go_anamnesis._binary(), elsewhere)
    monkeypatch.setenv("BYAKUGAN_ANAMNESIS_BIN", str(elsewhere))
    result = pipeline.process_file(car_db, str(tmp_path / "py"))
    proc = _go_build("--in", car_db, "--out", str(tmp_path / "go"))
    assert proc.returncode == 0, proc.stderr
    assert _tree(tmp_path / "go") == _tree(tmp_path / "py") and result["artefacts"] == ["memory (passthrough)"]


def test_the_command_needs_its_arguments(tmp_path):
    assert _go_build().returncode == 2
    assert _go_build("--in", str(tmp_path)).returncode == 2
    assert _go_build("--out", str(tmp_path)).returncode == 2
