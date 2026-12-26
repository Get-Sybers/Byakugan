"""No generated file is changed but by what generates it.

`.gitattributes` lists the generated files (`linguist-generated`). `make drift` makes each of them again from
the SSOT and fails when one is not the same, and CI runs it for every pull request. This holds the three
together: a file that is generated is on the list, a change by hand to any file on the list is found, and
nothing in CI can skip the check."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys

import pytest
import yaml

from go_engine import _REPO, _binary
from SSOT.utils.generator import (build, evidence_files, evidence_pages, gen_sources, go_inputs, l1physical_ddl, model_pages,
                                  relationship_pages, sigma_fields)

IR = "go/internal/ir/ir.json"
# what a file says in its first lines when a program wrote it
SAYS_SO = re.compile(r"do not edit|\"generated_by\"", re.I)
# Programs write these too, but not from the SSOT: what an engine answered once, which the tests compare it
# with, and what an importer took from elsewhere, which is part of the SSOT.
RECORDED = ("tests/golden/", "SSOT/model/sources/")


def _git(*args: str, given: str | None = None) -> list[str]:
    out = subprocess.run(["git", *args], cwd=_REPO, input=given, capture_output=True, text=True, check=True).stdout
    return out.split("\0")[:-1]


@pytest.fixture(scope="module")
def tracked() -> list[str]:
    return _git("ls-files", "-z")


@pytest.fixture(scope="module")
def listed(tracked) -> set[str]:
    said = _git("check-attr", "-z", "--stdin", "linguist-generated", given="\0".join(tracked) + "\0")
    return {path for path, value in zip(said[0::3], said[2::3], strict=True) if value == "set"}


def _written() -> set[str]:
    """Every file that a generator writes, by what the generators say."""
    inputs = [target for _, target in (go_inputs.NODES, go_inputs.ANALYTICS)]
    whole = [os.path.relpath(path, _REPO) for path in (gen_sources.GO_MANIFESTS, l1physical_ddl.DDL_PATH)]
    return {IR, sigma_fields.TARGET, *inputs, *whole, *build.outputs(build.Model()), *evidence_pages.pages(evidence_files.Lists()),
            *relationship_pages.pages(), *model_pages.pages()}


def test_the_list_is_the_files_that_the_generators_write(listed):
    written = _written()
    assert sorted(written - listed) == [], "a generator writes these: add them to .gitattributes"
    assert sorted(listed - written) == [], "nothing generates these: take them off .gitattributes"


def test_a_file_that_says_it_is_generated_is_on_the_list(tracked, listed):
    unlisted = []
    for path in tracked:
        if path in listed or path.startswith(RECORDED) or "/testdata/" in path or not path.endswith((".json", ".go", ".md", ".sql", ".py")):
            continue
        with open(os.path.join(_REPO, path), encoding="utf-8") as fh:
            if SAYS_SO.search("".join(line for _, line in zip(range(4), fh, strict=False))):
                unlisted.append(path)
    assert unlisted == [], "these say that they are generated: something has to make them again in `make drift`"


def _recipe(target: str) -> str:
    with open(os.path.join(_REPO, "Makefile"), encoding="utf-8") as fh:
        return re.search(rf"^{target}:.*\n((?:\t.*\n)+)", fh.read(), re.M)[1]


def test_a_change_by_hand_to_any_of_them_is_found(tmp_path, listed):
    """In a copy, with a harmless line at the end of each file, by the commands of `make drift` themselves."""
    drift, root = _recipe("drift"), tmp_path / "copy"
    for folder in ("SSOT", "go", "elastic", "stix", "docs/ingest-sources", "docs/datamodel", "docs/authoritative-sources"):
        shutil.copytree(os.path.join(_REPO, folder), root / folder,
                        ignore=shutil.ignore_patterns(".git", "__pycache__", "bin", "docs", "scripts"))
    for file in ("pyproject.toml", ".gitmodules"):
        shutil.copy(os.path.join(_REPO, file), root)
    comment = {".go": "// by hand\n", ".py": "# by hand\n", ".sql": "-- by hand\n", ".md": "\nby hand\n"}
    for path in listed:
        with open(root / path, "a", encoding="utf-8") as fh:
            fh.write(comment.get(os.path.splitext(path)[1], " \n"))
    commands = [[sys.executable, *args.split()] for args in re.findall(r"^\t\$\(PYTHON\) (.*generator.* --check\S*)$", drift, re.M)]
    assert "gen-ir-check" in drift and "ddl-check" in drift        # these two are targets of the Go modules' own Makefiles
    commands += [[_binary(), "gen-ir", "--check", IR], [sys.executable, "-m", "SSOT.utils.generator.l1physical_ddl", "--check"]]
    index = subprocess.run(["git", "rev-parse", "--absolute-git-dir"], cwd=_REPO, capture_output=True, text=True, check=True)
    env = {**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1", "GIT_DIR": index.stdout.strip()}
    running = [subprocess.Popen(c, cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True) for c in commands]
    said = ""
    for command, process in zip(commands, running, strict=True):
        output = process.communicate()[0]
        assert process.returncode == 1, (command, output)
        said += output
    missed = sorted(path for path in listed if path not in said)
    assert missed == [], f"nothing found the change to these:\n{said}"


def test_ci_makes_them_again_for_every_change():
    with open(os.path.join(_REPO, ".github", "workflows", "ci.yml"), encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    pull_request, job = doc[True]["pull_request"], doc["jobs"]["generated"]      # YAML 1.1 reads `on` as true
    assert job["steps"][-1]["run"] == "make drift"
    assert not {"if", "needs", "continue-on-error"} & {*job, *(key for step in job["steps"] for key in step)}
    assert not {"paths", "paths-ignore"} & {*pull_request}
    verdict = doc["jobs"]["verdict"]
    assert "generated" in verdict["needs"] and "generated" not in verdict["with"]["not-needed"]
