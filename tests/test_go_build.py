"""The Go build against the record of the Python one it replaced.

- the source manifests Go embeds are the ones the maps imply;
- every source (tests/port_sources.py), with and without the derived pass,
  builds the tree the record holds, with the summary it holds: so do large
  sources written at random, a source built with maps and a host the caller
  names, and one that holds nothing;
- a batch builds the trees the record holds, passes over what is built, builds
  it again when forced, and goes on past a source that fails;
- a memory image needs its reader.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess

import pytest
import yaml

import golden
import port_sources
from engine import sibling_binary
from SSOT.utils.generator import gen_sources, sources_model
from go_engine import _binary
from processed_fixtures import write_framework_tree
from test_pipeline_discovery import _write_tool_tree


@pytest.fixture(autouse=True)
def _reader_beside_the_engine():
    """The build runs the car.db reader it finds beside its own binary."""
    assert os.path.dirname(sibling_binary("byakugan-anamnesis", "anamnesis")) == os.path.dirname(_binary())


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


def _built(proc: subprocess.CompletedProcess, out_dir, root) -> dict:
    """A build as the record holds it: its exit code, what it printed with the
    directories it names stood in for, and every file it wrote."""
    return {"code": proc.returncode, "printed": proc.stdout.replace(str(out_dir), "OUT").replace(str(root), "ROOT"),
            "tree": golden.tree(out_dir)}


def test_go_embeds_the_manifests_the_maps_imply():
    with open(gen_sources.GO_MANIFESTS, encoding="utf-8") as fh:
        text = fh.read()
    assert text == gen_sources.go_manifests(), "run python -m SSOT.utils.generator.gen_sources --write-go"
    embedded = json.loads(text)
    docs = sources_model.all_source_docs()
    assert sorted(embedded["manifests"]) == sorted(docs)
    for source_id, rendered in embedded["manifests"].items():
        assert yaml.safe_load(rendered) == docs[source_id]
    assert embedded["problems"] == sources_model.validate_against_car_model()


@pytest.mark.parametrize("derive", [False, True], ids=["declared", "derived"])
def test_every_source_builds_the_tree_recorded(tmp_path, derive):
    files: set[str] = set()
    manifests = 0
    for n, (name, path, host) in enumerate(port_sources.sources(tmp_path)):
        go_dir = tmp_path / f"go-{n}"
        argv = ["--in", path, "--out", str(go_dir)]
        argv += ["--host", host] if host is not None else []
        proc = _go_build(*argv, *(["--derive"] if derive else []))
        golden.check("build", f"{'derived' if derive else 'declared'}/{name}", _built(proc, go_dir, tmp_path))
        files.update(_tree(go_dir))
        manifests += len(json.loads(proc.stdout)["sources"])
    # the builds between them write every kind of file a build can write
    expected = {"sources.yaml", "car_relationships.jsonl", "car_process.jsonl", "car_file.jsonl", "car_flow.jsonl"}
    expected |= {"car_inferred.jsonl", "car_content.jsonl"} if derive else set()
    assert expected <= files and manifests >= 15


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_large_source_written_at_random_builds_the_tree_recorded(tmp_path, seed):
    """Thousands of rows that share times, pids, hashes and accounts: how the
    engine breaks ties is something no small source shows."""
    path = port_sources.bulk_source(tmp_path, seed)
    go_dir = tmp_path / "go"
    proc = _go_build("--in", path, "--out", str(go_dir), "--derive")
    assert proc.returncode == 0, proc.stderr
    golden.check("build", f"bulk/{seed}", _built(proc, go_dir, tmp_path))
    # a source worth the name: rows, links by guid and by pid, derived edges, inferred and content nodes
    result = json.loads(proc.stdout)
    assert result["events"] >= 2500 and result["relationships"] >= 3000 and result["derived"] >= 300
    assert result["inferred_nodes"] >= 3 and result["content_nodes"] >= 8
    confidences = {json.loads(line)["link_confidence"] for line in _tree(go_dir)["car_file.jsonl"].splitlines()}
    assert {"definitive", "heuristic"} <= confidences


def _one_file_source(root) -> str:
    src = root / "one"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [port_sources.sysmon(1, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000", "CommandLine": "evil.exe"}),
            port_sources.sysmon(11, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "TargetFilename": r"C:\a.txt"}),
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
def test_maps_and_hosts_named_by_the_caller(tmp_path, artefacts, host, request):
    path = _one_file_source(tmp_path)
    go_dir = tmp_path / "go"
    argv = ["--in", path, "--out", str(go_dir)]
    argv += ["--artefacts", ",".join(artefacts)] if artefacts else []
    argv += ["--host", host] if host is not None else []
    proc = _go_build(*argv, "--derive")
    golden.check("build", f"named/{request.node.callspec.id}", _built(proc, go_dir, tmp_path))
    hosts = {json.loads(line)["source_host"] for line in _tree(go_dir).get("car_process.jsonl", b"").splitlines()}
    assert hosts <= {host}


def test_a_source_that_holds_nothing_builds_an_empty_tree(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "notes.txt").write_text("not a processor's output\n", encoding="utf-8")
    go_dir = tmp_path / "go"
    proc = _go_build("--in", str(empty), "--out", str(go_dir))
    assert proc.returncode == 1
    golden.check("build", "empty", _built(proc, go_dir, tmp_path))
    assert _tree(go_dir) == {"sources.yaml": b"", "car_relationships.jsonl": b""}


def _processed_trees(root) -> list[str]:
    trees = []
    for name, write in (("framework", write_framework_tree), ("scoped", lambda d: _write_tool_tree(d, "case-7"))):
        tree = root / name
        tree.mkdir()
        write(tree)
        trees.append(str(tree))
    return trees


def _batch(proc: subprocess.CompletedProcess, out_root, root) -> dict:
    """A batch as the record holds it: its exit code, its results with the
    directories they name stood in for and an error reduced to its being one
    (its text is the language's), and every file it wrote."""
    results = json.loads(proc.stdout.replace(str(out_root), "OUT").replace(str(root), "ROOT"))
    for r in results:
        if "error" in r:
            r["error"] = "<error>"
    return {"code": proc.returncode, "results": results, "tree": golden.tree(out_root)}


@pytest.mark.parametrize("derive", [False, True], ids=["declared", "derived"])
def test_a_batch_builds_the_trees_recorded(tmp_path, derive):
    flag = ["--derive"] if derive else []
    for tree in _processed_trees(tmp_path):
        go_root = tree + "-go"
        proc = _go_build("--batch", tree, "--out", go_root, *flag)
        first = _batch(proc, go_root, tmp_path)
        golden.check("build", f"batch/{'derived' if derive else 'declared'}/{os.path.basename(tree)}", first)
        assert proc.returncode == 0 and len(first["results"]) >= 5 and not any("error" in r for r in first["results"])

        # built already: every source is passed over, and nothing is written
        before = _tree(go_root)
        again = _go_build("--batch", tree, "--out", go_root, *flag)
        assert again.returncode == 0
        passed_over = json.loads(again.stdout)
        assert [r["source"] for r in passed_over] == [r["source"] for r in first["results"]]
        assert all(r.get("skipped") == "exists" for r in passed_over) and _tree(go_root) == before

        # forced: built again, to the same trees, with the same results
        forced = _go_build("--batch", tree, "--out", go_root, "--force", *flag)
        assert _batch(forced, go_root, tmp_path) == first and _tree(go_root) == before


def test_a_batch_writes_under_the_tree_unless_told_where(tmp_path):
    go_tree = tmp_path / "go"
    go_tree.mkdir()
    write_framework_tree(go_tree)
    proc = _go_build("--batch", str(go_tree))
    assert proc.returncode == 0, proc.stderr
    golden.check("build", "batch/under-the-tree", _batch(proc, go_tree / "car", tmp_path))
    assert len(_tree(go_tree / "car")) >= 10


def test_a_source_that_fails_does_not_stop_a_batch(tmp_path):
    tree = tmp_path / "go"
    tree.mkdir()
    write_framework_tree(tree)
    # a record that is not an object: the parser refuses the file
    bad = tree / "windows_logs" / "BROKEN" / "goevtx.jsonl"
    bad.parent.mkdir(parents=True)
    bad.write_text('{"EventId": 4624}\n[1, 2, 3]\n', encoding="utf-8")
    proc = _go_build("--batch", str(tree))
    assert proc.returncode == 0
    go = json.loads(proc.stdout)
    golden.check("build", "batch/one-fails", _batch(proc, tree / "car", tmp_path))
    failed = [r for r in go if "error" in r]
    assert [r["source"] for r in failed] == ["windows_logs_BROKEN"] and "not a JSON object" in failed[0]["error"]

    # alone, the same source is an error and exits 1; nothing but its directory is left
    alone = _go_build("--in", str(tree / "windows_logs" / "BROKEN"), "--out", str(tmp_path / "alone"))
    assert alone.returncode == 1 and "not a JSON object" in alone.stderr and alone.stdout == ""


def test_a_batch_in_which_nothing_builds_exits_1(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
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
    shutil.copy2(sibling_binary("byakugan-anamnesis", "anamnesis"), elsewhere)
    monkeypatch.setenv("BYAKUGAN_ANAMNESIS_BIN", str(elsewhere))
    proc = _go_build("--in", car_db, "--out", str(tmp_path / "go"))
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["artefacts"] == ["memory (passthrough)"]
    # the tree the reader beside the engine gives: the record's, under the port sources
    assert golden.tree(tmp_path / "go") == golden.record("build", "declared/links-memory")["tree"]


def test_the_command_needs_its_arguments(tmp_path):
    assert _go_build().returncode == 2
    assert _go_build("--in", str(tmp_path)).returncode == 2
    assert _go_build("--out", str(tmp_path)).returncode == 2
