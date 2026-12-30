"""What the check of the versions finds between two releases (SSOT/utils/generator/compat.py).

Each change is made in a copy of the schema as it is, or of what is made from it, and has to be told for what it is to
those who use a release.
"""
import json
import os
import shutil
import subprocess

import pytest

from SSOT.utils import tree
from SSOT.utils.generator import compat
from SSOT.utils.generator.compat import ADDS, BREAKS, ELASTIC, ROWS, STIX, Change

PROCESS, TYPES = "SSOT/model/car/objects/process.yaml", "SSOT/model/car/types.yaml"


@pytest.fixture(scope="module")
def released() -> compat.Release:
    return compat.Release(tree.REPO)


@pytest.fixture
def copy(tmp_path):
    """The schema and the two projections, to be changed."""
    shutil.copytree(os.path.join(tree.REPO, "SSOT", "model"), tmp_path / "SSOT" / "model", ignore=shutil.ignore_patterns("sources", "vendor"))
    for path in compat.GOES.values():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(os.path.join(tree.REPO, path), tmp_path / path)
    return tmp_path


def _edit(root, path: str, *pairs: tuple[str, str]) -> None:
    text = (root / path).read_text(encoding="utf-8")
    for old, new in pairs:
        assert text.count(old) == 1, (path, old)
        text = text.replace(old, new)
    (root / path).write_text(text, encoding="utf-8")


def _said(old: compat.Release, new: compat.Release) -> dict[str, tuple[str, str]]:
    return {change.what: (change.kind, change.text) for change in compat.changes(old, new)}


def test_nothing_has_changed_in_a_copy(released, copy):
    assert compat.changes(released, compat.Release(str(copy))) == []


def test_each_change_of_the_schema_is_told(released, copy):
    _edit(copy, PROCESS,
          ("      command_line:\n", "      command_text:\n"),                                    # another name
          ("      current_working_directory:\n", "      started_by:\n        description: Who started it.\n"
                                                 "      current_working_directory:\n        required: true\n"),
          ("      env_vars:\n", "      env_vars:\n        range: integer\n"),
          ("        range: md5\n", ""))
    _edit(copy, TYPES, ("    pattern: ^[0-9a-f]{40}$\n", "    pattern: ^[0-9a-fA-F]{40}$\n"), ("      dash: ':'\n", ""))
    said = _said(released, compat.Release(str(copy)))
    assert said.pop("Process.command_line") == (BREAKS, "is gone")
    assert said.pop("Process.command_text") == (ADDS, "is new")
    assert said.pop("Process.started_by") == (ADDS, "is new")
    assert said.pop("Process.current_working_directory") == (BREAKS, "is required now")
    assert said.pop("Process.env_vars") == (BREAKS, "its values are integer now, string before")
    assert said.pop("Process.md5_hash") == (ADDS, "its values are string now, md5 before")         # any text: it was one kind of it
    assert said.pop("sha1") == (BREAKS, "its values match ^[0-9a-fA-F]{40}$ now, ^[0-9a-f]{40}$ before")
    assert said.pop("mac_address") == (BREAKS, "its `dash` is not said now, : before")
    assert said == {}


def test_a_class_a_closed_set_and_a_word_that_go_or_come(released, copy):
    _edit(copy, PROCESS, ("      terminate:\n", "      end:\n"))
    _edit(copy, "SSOT/model/byakugan.yaml", ("- car/objects/driver\n", ""))
    new = compat.Release(str(copy))
    said = _said(released, new)
    assert said == {"ProcessAction.terminate": (BREAKS, "is gone"), "ProcessAction.end": (ADDS, "is new"),
                    "Driver": (BREAKS, "is gone"), "DriverAction": (BREAKS, "is gone")}              # and not each of their fields
    assert {what: kind for what, (kind, _text) in _said(new, released).items()} == {
        "ProcessAction.terminate": ADDS, "ProcessAction.end": BREAKS, "Driver": ADDS, "DriverAction": ADDS}


def test_a_new_field_that_is_required_breaks_whoever_fills_a_row(released, copy):
    _edit(copy, PROCESS, ("      command_line:\n", "      started_by:\n        required: true\n      command_line:\n"))
    assert _said(released, compat.Release(str(copy))) == {"Process.started_by": (BREAKS, "is new, and required")}


def test_where_a_value_goes_is_told_for_each_target(released, copy):
    path = copy / compat.GOES[ELASTIC]
    doc = json.loads(path.read_text(encoding="utf-8"))
    fields = {field["car"]: field for field in doc["objects"]["process"]["fields"]}
    fields["command_line"]["ecs"] = "process.args"
    fields["exe"]["also"] = [*fields["exe"].get("also", []), "file.name"]
    fields["sid"]["fallback"] = True
    doc["header"]["guid"]["note"] = "Other words."
    doc["contract"]["version"] += 1
    path.write_text(json.dumps(doc), encoding="utf-8")
    path = copy / compat.GOES[STIX]
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["observation"][0] == {"from": "timestamp", "to": ["first_observed"], "as": "timestamp"}
    doc["observation"][0]["to"] = ["x_car_seen"]
    path.write_text(json.dumps(doc), encoding="utf-8")
    new = compat.Release(str(copy))
    assert [(c.kind, c.where, c.what, c.text) for c in compat.changes(released, new)] == [
        (BREAKS, ELASTIC, "objects.process.fields.command_line.ecs", "is process.args now, process.command_line before"),
        (BREAKS, ELASTIC, "objects.process.fields.sid.fallback", "is True now, not said before"),
        (ADDS, ELASTIC, "objects.process.fields.exe.also", "has file.name now"),
        (BREAKS, STIX, "observation.timestamp to first_observed", "is gone"),               # the time has other homes there, too
        (ADDS, STIX, "observation.timestamp to x_car_seen", "is new")]
    # that of Elasticsearch went up with it, and that of STIX did not
    assert compat.problems(released, new, "v1.2.3", "2.0.0") == [
        f"SSOT/model/stix/conventions.yml has contract version {doc['contract']['version']}, as in v1.2.3, "
        "and something in STIX is not where it was"]


REGISTRY = "SSOT/model/spindle/l1_physical.yaml"


@pytest.mark.parametrize("edit, what", [
    (("      host_label:\n", "      bios_uuid:\n        description: The id in its firmware.\n      host_label:\n"), "EvidenceSpindle.bios_uuid"),
    (("        - asset_id\n", "        - asset_id\n        - registered_at\n"), "EvidenceSpindle"),
    (("idx_spindle_host (case_id, host_id)", "idx_spindle_host (host_id)"), "EvidenceSpindle"),
])
def test_another_table_of_the_registry_has_another_version(released, copy, edit, what):
    _edit(copy, REGISTRY, edit)
    new = compat.Release(str(copy))
    assert list(_said(released, new)) == [what]
    still = "the table of EvidenceSpindle is not the one of v1.2.3, and its `sqlite_version` is still 1"
    assert compat.problems(released, new, "v1.2.3", "2.0.0") == [still]
    _edit(copy, REGISTRY, ("sqlite_version: 1\n", "sqlite_version: 2\n"))
    new = compat.Release(str(copy))
    assert _said(released, new)["EvidenceSpindle"][0] == BREAKS                 # a file that is there has the table of version 1
    assert compat.problems(released, new, "v1.2.3", "2.0.0") == []


@pytest.mark.parametrize("released_as, kinds, needs", [
    ((0, 4, 1), [], (0, 4, 1)), ((0, 4, 1), [ADDS], (0, 4, 2)), ((0, 4, 1), [ADDS, BREAKS], (0, 5, 0)),
    ((1, 4, 1), [], (1, 4, 1)), ((1, 4, 1), [ADDS], (1, 5, 0)), ((1, 4, 1), [BREAKS], (2, 0, 0)),
])
def test_the_least_version(released_as, kinds, needs):
    assert compat.least(released_as, [Change(kind, ROWS, "x", "") for kind in kinds]) == needs


def test_a_version_that_is_too_low_is_named(released, copy):
    _edit(copy, PROCESS, ("      command_line:\n", "      command_text:\n"))
    new = compat.Release(str(copy))
    assert compat.problems(released, new, "v0.4.1", "0.4.2") == ["pyproject.toml has version 0.4.2, and the changes since v0.4.1 need 0.5.0"]
    assert compat.problems(released, new, "v0.4.1", "0.5.0") == compat.problems(released, new, "v0.4.1", "1.0.0") == []


def test_the_last_release_is_the_highest_tag(monkeypatch):
    said = {"ls-remote": "".join(f"{'0' * 40}\trefs/tags/{tag}\n" for tag in ("v0.9.0", "v0.10.0", "v0.10.0-rc1", "vendor"))}
    monkeypatch.setattr(compat, "_git", lambda command, *_args, **_kw: said.get(command))
    assert compat.last_release() == "v0.10.0"
    said.clear()
    said["tag"] = "v0.2.0\nv0.3.0\n"                                    # no network
    assert compat.last_release() == "v0.3.0"
    said.clear()
    with pytest.raises(SystemExit, match="no release"):
        compat.last_release()


def test_a_release_is_fetched_when_it_is_not_here(tmp_path, monkeypatch):
    """Without the history of a clone that has none, as in CI, and without cutting that of one that has."""
    def git(at, *args):
        return subprocess.run(["git", "-C", str(at), "-c", "user.name=x", "-c", "user.email=x@example.com", "-c", "commit.gpgsign=false",
                               "-c", "tag.gpgsign=false", *args], check=True, capture_output=True, text=True).stdout
    origin = tmp_path / "origin"
    shutil.copytree(os.path.join(tree.REPO, "SSOT", "model"), origin / "SSOT" / "model", ignore=shutil.ignore_patterns("sources", "vendor"))
    git(tmp_path, "init", "--quiet", "--initial-branch=main", "origin")
    for n in range(3):
        (origin / "n").write_text(str(n))
        git(origin, "add", ".")
        git(origin, "commit", "--quiet", "--message", str(n))
    git(origin, "tag", "v0.1.0", "HEAD~1")
    for name, depth in (("whole", []), ("shallow", ["--depth=1"])):
        git(tmp_path, "clone", "--quiet", "--no-tags", *depth, origin.as_uri(), name)
        monkeypatch.setattr(compat.tree, "REPO", str(tmp_path / name))
        assert compat.last_release() == "v0.1.0"
        old = compat.released("v0.1.0", str(tmp_path / f"of-{name}"))
        assert old.goes == {} and ("Process", "pid") in old.facts
        assert git(tmp_path / name, "rev-list", "--count", "HEAD").strip() == ("1" if depth else "3")
        with pytest.raises(SystemExit, match="cannot be fetched"):
            compat.released("v0.0.9", str(tmp_path / "none"))
