"""The Go `byakugan` command (go/cmd/byakugan, go/internal/contract) against byakugan/cli.py.

The command is the container contract: a sub-tool named by the first
argument, driven by its BYAKUGAN_<SUBTOOL>_* variables, one JSON summary line
on stdout, an exit code of 0, 1, 2 or 3. For the same variables and the same
input, the two commands print the same summary (but for when it started and
how long it took), write the same files and exit the same way:

- `build`, `timeline` and `verify` from their variables, in each of their
  outcomes: done, skipped, forced, nothing to do, partly done, a check failed,
  a bad variable or mount;
- `car-vocab`, `--version`, `--print-contract`, no sub-tool at all;
- a sub-tool followed by arguments, which is the engine's own command;
- the sub-tools that are Python tools, which the Go command starts.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

import pytest

import gen_go_verify_vectors
from byakugan import cli, pipeline
from go_engine import _REPO, _binary
from port_trees import write_tree
from processed_fixtures import write_framework_tree

VERSION = {"BYAKUGAN_VERSION": "9.9.9", "BYAKUGAN_REF": "abc1234"}
_command_path: str | None = None


def _byakugan() -> str:
    """A built Go `byakugan`, rebuilt once per session like the engine's stage
    binary (tests/go_engine.py), beside which it sits."""
    global _command_path
    _binary()
    if _command_path is not None:
        return _command_path
    binary = os.path.join(_REPO, "go", "bin", "byakugan")
    if shutil.which("go") is not None:
        proc = subprocess.run(["go", "build", "-o", os.path.join("bin", "byakugan"), "./cmd/byakugan"],
                              cwd=os.path.join(_REPO, "go"), capture_output=True, text=True)
        if proc.returncode != 0:
            pytest.fail(f"go build byakugan failed:\n{proc.stdout}\n{proc.stderr}", pytrace=False)
    elif not os.path.isfile(binary):
        pytest.skip("Go toolchain not installed and no prebuilt byakugan")
    _command_path = binary
    return binary


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("BYAKUGAN_")}
    return {**env, **VERSION, "BYAKUGAN_PYTHON": sys.executable}


def _go(argv: list[str], env: dict[str, str], cwd: str | None = None) -> tuple[int, str, str]:
    proc = subprocess.run([_byakugan(), *argv], env={**_clean_env(), **env}, capture_output=True, text=True,
                          encoding="utf-8", cwd=cwd)
    return proc.returncode, proc.stdout, proc.stderr


def _python(argv: list[str], env: dict[str, str], monkeypatch, capfd) -> tuple[int, str, str]:
    """byakugan/cli.py with the same arguments and variables, in this process."""
    with monkeypatch.context() as m:
        for key in [k for k in os.environ if k.startswith("BYAKUGAN_")]:
            m.delenv(key)
        for key, value in {**VERSION, **env}.items():
            m.setenv(key, value)
        capfd.readouterr()
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
            if isinstance(exc.code, str):
                sys.stderr.write(exc.code + "\n")
        sys.stdout.flush()
        sys.stderr.flush()
        out = capfd.readouterr()
    return code, out.out, out.err


def _summary(stdout: str, *roots) -> dict:
    """The summary line, without when it ran and for how long, with each
    engine's own directory stood in for, and a failure's text reduced to its
    being one: that is the language's."""
    text = stdout.strip().splitlines()[-1]
    for root in roots:
        text = text.replace(str(root), "ROOT")
    summary = json.loads(text)
    assert isinstance(summary.pop("duration_s"), float) and len(summary.pop("started")) == 20
    for row in summary.get("engine") if isinstance(summary.get("engine"), list) else []:
        if isinstance(row, dict) and "error" in row:
            row["error"] = "<error>"
    for failure in summary.get("failures", []):
        if summary["subtool"] == "build":
            failure["error"] = "<error>"
    return summary


class Both:
    """The two commands side by side: each has a directory of its own to
    write under, and reads what the other reads."""

    def __init__(self, tmp_path, monkeypatch, capfd):
        self.py, self.go = tmp_path / "py", tmp_path / "go"
        self.py.mkdir()
        self.go.mkdir()
        self.monkeypatch, self.capfd = monkeypatch, capfd

    def run(self, argv: list[str], env: dict[str, str], logs: bool = False) -> dict:
        """Run both with `{root}` in a value standing for each one's own
        directory; hold them to each other and return the summary."""
        fill = lambda root: ({k: v.replace("{root}", str(root)) for k, v in env.items()},      # noqa: E731
                             [a.replace("{root}", str(root)) for a in argv])
        py_env, py_argv = fill(self.py)
        go_env, go_argv = fill(self.go)
        py_code, py_out, py_err = _python(py_argv, py_env, self.monkeypatch, self.capfd)
        go_code, go_out, go_err = _go(go_argv, go_env)
        assert go_code == py_code, (go_err, py_err)
        want, got = _summary(py_out, self.py), _summary(go_out, self.go)
        assert got == want
        assert len(go_out.strip().splitlines()) == len(py_out.strip().splitlines()) == 1
        if logs:
            assert go_err.replace(str(self.go), "ROOT") == py_err.replace(str(self.py), "ROOT")
        return got

    def files(self, below: str) -> dict[str, bytes]:
        """What each wrote under its directory, which has to be the same."""
        found = []
        for root in (self.py, self.go):
            tree = {}
            for cur, _dirs, names in os.walk(root / below):
                for name in names:
                    with open(os.path.join(cur, name), "rb") as fh:
                        tree[os.path.relpath(os.path.join(cur, name), root)] = fh.read().replace(str(root).encode(), b"ROOT")
            found.append(tree)
        assert found[0] == found[1], sorted(set(found[0]) ^ set(found[1]))
        return found[1]


@pytest.fixture
def both(tmp_path, monkeypatch, capfd):
    return Both(tmp_path, monkeypatch, capfd)


@pytest.fixture
def processed(tmp_path):
    tree = tmp_path / "processed"
    tree.mkdir()
    write_framework_tree(tree)
    return tree


@pytest.fixture
def car(tmp_path, processed):
    """A built tree both commands read: every source of the processed tree."""
    out = tmp_path / "car"
    assert pipeline.run_batch(str(processed), str(out), derive_pass=True)
    return out


def test_build_from_its_variables(both, processed):
    env = {"BYAKUGAN_BUILD_INPUT_DIR": str(processed), "BYAKUGAN_BUILD_OUT_DIR": "{root}/car"}
    first = both.run(["build"], env, logs=True)
    assert (first["status"], first["exit"]) == ("ok", 0) and first["processed"] >= 5 and first["records"] > 0
    built = both.files("car")
    assert any(name.endswith("car_relationships.jsonl") for name in built)

    again = both.run(["build"], env, logs=True)
    assert (again["skipped"], again["processed"], again["records"]) == (first["inputs"], 0, 0)

    forced = both.run(["build"], {**env, "BYAKUGAN_BUILD_FORCE": "yes", "BYAKUGAN_BUILD_DERIVE": "1",
                                  "BYAKUGAN_BUILD_LOG_LEVEL": "DEBUG"}, logs=True)
    assert forced["processed"] == first["inputs"] and forced["skipped"] == 0
    assert both.files("car").keys() >= built.keys()

    quiet = both.run(["build"], {**env, "BYAKUGAN_BUILD_LOG_LEVEL": "error"}, logs=True)
    assert quiet["status"] == "ok"


def test_build_that_does_part_or_nothing(both, processed, tmp_path):
    bad = processed / "windows_logs" / "BROKEN" / "goevtx.jsonl"      # a record that is not an object
    bad.parent.mkdir(parents=True)
    bad.write_text('{"EventId": 4624}\n[1, 2, 3]\n', encoding="utf-8")
    partial = both.run(["build"], {"BYAKUGAN_BUILD_INPUT_DIR": str(processed), "BYAKUGAN_BUILD_OUT_DIR": "{root}/car"})
    assert (partial["status"], partial["exit"], partial["failed"]) == ("partial", 3, 1)
    assert partial["failures"] == [{"item": "windows_logs_BROKEN", "error": "<error>"}]
    both.files("car")

    empty = tmp_path / "empty"
    empty.mkdir()
    nothing = both.run(["build"], {"BYAKUGAN_BUILD_INPUT_DIR": str(empty), "BYAKUGAN_BUILD_OUT_DIR": "{root}/none"})
    assert (nothing["status"], nothing["exit"], nothing["outputs"]) == ("nothing", 1, ["ROOT/none"])


@pytest.mark.parametrize("env", [
    {"BYAKUGAN_BUILD_LOG_LEVEL": "loud"},
    {"BYAKUGAN_BUILD_FORCE": "maybe"},
    {"BYAKUGAN_BUILD_INPUT_DIR": "{root}/absent"},
    {"BYAKUGAN_BUILD_OUT_DIR": "{root}/a-file"},
    {"BYAKUGAN_BUILD_OUT_DIR": "{root}/a-file/below"},
    {"BYAKUGAN_BUILD_ARGS": "--no-such-flag"},
    {"BYAKUGAN_BUILD_ARGS": "stray"},
], ids=lambda e: " ".join(f"{k[15:]}={v}" for k, v in e.items()))
def test_a_bad_variable_or_mount_is_a_config_error(both, processed, env):
    for root in (both.py, both.go):
        (root / "a-file").write_text("in the way", encoding="utf-8")
    summary = both.run(["build"], {"BYAKUGAN_BUILD_INPUT_DIR": str(processed), "BYAKUGAN_BUILD_OUT_DIR": "{root}/car", **env})
    assert (summary["status"], summary["exit"]) == ("config_error", 2) and summary["error"]


def test_timeline_from_its_variables(both, car, tmp_path):
    env = {"BYAKUGAN_TIMELINE_INPUT_DIR": str(car), "BYAKUGAN_TIMELINE_OUT_DIR": "{root}/out"}
    first = both.run(["timeline"], env, logs=True)
    assert (first["status"], first["processed"]) == ("ok", 1) and first["records"] >= 5
    assert first["engine"]["entries"] == first["records"]
    assert list(both.files("out")) == ["out/timeline.jsonl"]

    kept = both.run(["timeline"], env, logs=True)
    assert (kept["skipped"], kept["processed"], kept["records"]) == (1, 0, 0)

    host = first["engine"]["first"] and json.loads((both.go / "out" / "timeline.jsonl").read_text().splitlines()[0]).get("source_host")
    narrowed = both.run(["timeline"], {**env, "BYAKUGAN_TIMELINE_FORCE": "1", "BYAKUGAN_TIMELINE_HOST": host or "nobody",
                                       "BYAKUGAN_TIMELINE_AFTER": "2000-01-01T00:00:00Z", "BYAKUGAN_TIMELINE_BEFORE": "2100-01-01 00:00:00",
                                       "BYAKUGAN_TIMELINE_ARGS": "--objects-only --in-range-only", "BYAKUGAN_TIMELINE_LOG_LEVEL": "debug"},
                        logs=True)
    assert 0 < narrowed["records"] < first["records"] and narrowed["engine"]["relationships"] == 0
    both.files("out")

    empty = tmp_path / "empty"
    empty.mkdir()
    nothing = both.run(["timeline"], {"BYAKUGAN_TIMELINE_INPUT_DIR": str(empty), "BYAKUGAN_TIMELINE_OUT_DIR": "{root}/none"}, logs=True)
    assert (nothing["status"], nothing["exit"]) == ("nothing", 1) and nothing["error"].startswith("no materialised CAR under ")

    for bad in ({"BYAKUGAN_TIMELINE_AFTER": "yesterday"}, {"BYAKUGAN_TIMELINE_ARGS": "--no-such-flag"},
                {"BYAKUGAN_TIMELINE_ARGS": "--objects-only --edges-only"}):
        refused = both.run(["timeline"], {**env, "BYAKUGAN_TIMELINE_FORCE": "1", **bad})
        assert (refused["status"], refused["exit"]) == ("config_error", 2)


def test_verify_from_its_variables(both, car, tmp_path):
    clean = tmp_path / "clean"                    # a tree in which every check passes
    clean.mkdir()
    write_tree(str(clean), gen_go_verify_vectors._every_object())                # noqa: SLF001
    env = {"BYAKUGAN_VERIFY_INPUT_DIR": str(clean)}
    passed = both.run(["verify"], {**env, "BYAKUGAN_VERIFY_OUT_DIR": "{root}/out"}, logs=True)
    assert (passed["status"], passed["exit"], passed["failed"]) == ("ok", 0, 0) and passed["records"] >= 13
    assert passed["inputs"] == 1 and passed["engine"]["passed"] > 40
    assert list(both.files("out")) == ["out/verify.txt"]

    # no output directory named, and no /output mounted: the gate still runs, on stderr only
    if not os.path.isdir("/output"):
        bare = both.run(["verify"], env, logs=True)
        assert bare["outputs"] == [] and bare["status"] == "ok"

    # a real build, of several sources: whatever the gate makes of it, both make the same
    real = both.run(["verify"], {"BYAKUGAN_VERIFY_INPUT_DIR": str(car), "BYAKUGAN_VERIFY_OUT_DIR": "{root}/real",
                                 "BYAKUGAN_VERIFY_LOG_LEVEL": "debug"}, logs=True)
    assert real["inputs"] >= 3 and real["records"] >= 5 and real["processed"] == real["inputs"]

    broken = tmp_path / "broken"
    shutil.copytree(clean, broken)
    target = broken / "car_process.jsonl"
    target.write_text(target.read_text(encoding="utf-8") + json.dumps({"car_action": "exploded", "pid": "four"}) + "\n", encoding="utf-8")
    failed = both.run(["verify"], {"BYAKUGAN_VERIFY_INPUT_DIR": str(broken), "BYAKUGAN_VERIFY_OUT_DIR": "{root}/failed"}, logs=True)
    assert (failed["status"], failed["exit"]) == ("failed", 1) and failed["failed"] == len(failed["failures"]) >= 2
    both.files("failed")

    empty = tmp_path / "empty"
    empty.mkdir()
    nothing = both.run(["verify"], {"BYAKUGAN_VERIFY_INPUT_DIR": str(empty), "BYAKUGAN_VERIFY_OUT_DIR": "{root}/none"}, logs=True)
    assert (nothing["status"], nothing["exit"], nothing["inputs"]) == ("nothing", 1, 0)


def test_the_small_commands(both, tmp_path, monkeypatch, capfd):
    for argv in (["car-vocab"], ["--version"], ["version"], ["-version"]):
        assert _go(argv, {}) == _python(argv, {}, monkeypatch, capfd)
    assert _go(["--version"], {})[1] == "byakugan 9.9.9 (abc1234)\n"
    assert _go(["--version"], {"BYAKUGAN_REF": ""})[1] == "byakugan 9.9.9 (unpinned)\n"

    contract = tmp_path / "contract.yml"
    contract.write_text("tool: byakugan\nsubtools: [build]\n", encoding="utf-8")
    for env in ({"BYAKUGAN_CONTRACT": str(contract)}, {"BYAKUGAN_CONTRACT": str(tmp_path / "absent.yml")}):
        for argv in (["--print-contract"], ["print-contract"]):
            assert _go(argv, env) == _python(argv, env, monkeypatch, capfd)
    assert _go(["--print-contract"], {"BYAKUGAN_CONTRACT": str(contract)})[:2] == (0, contract.read_text(encoding="utf-8"))

    # no sub-tool: the usage, and a summary that says so
    py_code, py_out, py_err = _python([], {}, monkeypatch, capfd)
    go_code, go_out, go_err = _go([], {})
    assert (go_code, go_err) == (py_code, py_err) == (2, py_err) and "usage: byakugan" in go_err
    assert _summary(go_out) == _summary(py_out)
    assert _go(["car-vocab", "extra"], {}) == _python(["car-vocab", "extra"], {}, monkeypatch, capfd)


def test_a_subtool_with_arguments_is_the_engines_own_command(both, car, processed, tmp_path, monkeypatch, capfd):
    source = sorted(p for p in car.iterdir() if p.is_dir())[0]
    for argv in (["timeline", str(source), "--out", "{root}/t.jsonl"],
                 ["timeline", "--objects-only", str(car), "--out", "{root}/all.jsonl", "--host", "nobody"],
                 ["timeline", str(tmp_path / "absent"), "--out", "{root}/none.jsonl"],
                 ["verify", str(source)], ["verify", str(tmp_path / "absent")],
                 ["build", "--batch", str(processed), "--out", "{root}/car"],
                 ["--batch", str(processed), "--out", "{root}/car", "--force", "--derive"],
                 ["build", "--batch", str(processed), "--out", "{root}/car"]):
        py_argv = [a.replace("{root}", str(both.py)) for a in argv]
        go_argv = [a.replace("{root}", str(both.go)) for a in argv]
        py_code, py_out, py_err = _python(py_argv, {}, monkeypatch, capfd)
        go_code, go_out, go_err = _go(go_argv, {})
        assert go_code == py_code, (argv, go_err, py_err)
        assert go_out.replace(str(both.go), "ROOT") == py_out.replace(str(both.py), "ROOT"), argv
    both.files("")
    for argv in (["build"], ["timeline"], ["build", "--in", "only"], ["timeline", "a", "b"]):
        assert _go(argv + (["--bogus"] if len(argv) == 1 else []), {})[0] == 2, argv


def test_the_python_tools_are_started_by_the_command(both, car, monkeypatch, capfd):
    # `load` is the Elastic loader: the Go command starts the Python one, and what it prints is that command's
    env = {"BYAKUGAN_LOAD_INPUT_DIR": str(car), "BYAKUGAN_LOAD_OUT_DIR": "{root}/load", "BYAKUGAN_LOAD_NAMESPACE": "Case 7"}
    loaded = both.run(["load"], env)
    assert (loaded["subtool"], loaded["status"]) == ("load", "ok") and loaded["records"] >= 5
    assert any(name.startswith("load/elastic/") for name in both.files("load"))

    # a timeline from Elasticsearch is the loader's too; nothing answers on this port, in either
    refused = both.run(["timeline"], {"BYAKUGAN_TIMELINE_INPUT_DIR": str(car), "BYAKUGAN_TIMELINE_OUT_DIR": "{root}/es",
                                      "BYAKUGAN_TIMELINE_ARGS": "--elastic http://127.0.0.1:9"})
    assert (refused["status"], refused["exit"]) == ("config_error", 2) and refused["error"].startswith("--elastic")

    # with no interpreter to start one with, it says so, in a summary of its own
    code, out, err = _go(["load"], {**{k: v.replace("{root}", str(both.go)) for k, v in env.items()},
                                    "BYAKUGAN_PYTHON": str(both.go / "no-python")})
    summary = _summary(out)
    assert (code, summary["status"], summary["subtool"]) == (2, "config_error", "load") and "no-python" in summary["error"]


def test_a_build_with_the_stix_step(both, processed):
    env = {"BYAKUGAN_BUILD_INPUT_DIR": str(processed), "BYAKUGAN_BUILD_OUT_DIR": "{root}/car", "BYAKUGAN_BUILD_STIX": "1"}
    built = both.run(["build"], env)
    assert built["status"] == "ok" and all("stix" in row for row in built["engine"])
    assert any(name.endswith("stix_bundle.json") for name in both.files("car"))


def test_a_bad_switch_inside_a_subtool_is_a_config_error_too(processed, tmp_path):
    """cli.py stops on a traceback here; its own contract says exit 2 and never one."""
    code, out, _err = _go(["build"], {"BYAKUGAN_BUILD_INPUT_DIR": str(processed), "BYAKUGAN_BUILD_OUT_DIR": str(tmp_path / "car"),
                                      "BYAKUGAN_BUILD_DERIVE": "perhaps"})
    summary = _summary(out)
    assert (code, summary["status"]) == (2, "config_error") and "BYAKUGAN_BUILD_DERIVE" in summary["error"]
