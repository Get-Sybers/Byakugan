"""Every address of a file of ours that a STIX bundle carries leads to that file.

A bundle keeps its addresses for good. Three of them named files on the branch `main` and gave a 404 when
the files had moved, and no test noticed. They name a release now (contract v8, SSOT/model/stix/changelog/v8.md),
and each is held here to the file it leads to.
"""

import json
import os
import re
import subprocess

import pytest

from SSOT.utils.generator.schema_gen import SCHEMA_DIR
from SSOT.utils.stix_export.exchange import export, objects
from go_engine import _REPO

with open(os.path.join(_REPO, "pyproject.toml"), encoding="utf-8") as _fh:
    THIS_RELEASE = "v" + re.search(r'(?m)^version = "(.+)"$', _fh.read()).group(1)
_OURS = re.compile(r"https://(?:raw\.githubusercontent|github)\.com/Get-Sybers/Byakugan/(?:blob/|raw/|tree/)?([^/]+)/(.+)", re.I)
_PRODUCER = "identity--00000000-0000-5000-8000-000000000000"


def _texts(value):
    """Every text in a STIX object."""
    if isinstance(value, str):
        yield value
    for item in value.values() if isinstance(value, dict) else value if isinstance(value, list) else ():
        yield from _texts(item)


def _published(release: str, path: str) -> bytes | None:
    """The file as its release has it, None when it has none. A release without a tag is the one this tree
    becomes."""
    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", _REPO, *args], capture_output=True, check=False)

    if git("rev-parse", "-q", "--verify", f"refs/tags/{release}").returncode == 0:
        found = git("cat-file", "blob", f"{release}:{path}")
        return None if found.returncode else found.stdout
    if release != THIS_RELEASE:
        pytest.skip(f"this checkout does not have the tag {release}")
    file = os.path.join(_REPO, path)
    if not os.path.isfile(file):
        return None
    with open(file, "rb") as fh:
        return fh.read()


@pytest.mark.parametrize("definition", [objects.extension_definition, objects.evidence_extension_definition], ids=["dxdfir", "dxdfir-evidence"])
def test_an_extension_names_files_of_a_release(definition):
    made = definition(_PRODUCER)
    addresses = [text for text in _texts(made) if _OURS.match(text)]
    assert len(addresses) == 2 and made["schema"] in addresses            # its schema, and its documentation
    for address in addresses:
        release, path = _OURS.fullmatch(address).groups()
        assert re.fullmatch(r"v\d+\.\d+\.\d+", release), f"{address} names a branch: a file there moves"
        assert _published(release, path) is not None, f"{address}: the release has no such file"


def _own_address(file: str) -> tuple[str, str]:
    with open(file, encoding="utf-8") as fh:
        return _OURS.fullmatch(json.load(fh)["$id"]).groups()


@pytest.mark.parametrize("file", [
    os.path.join(os.path.dirname(objects.__file__), "extension", "dxdfir-extension.schema.json"),
    os.path.join(SCHEMA_DIR, "extensions", "dxdfir-evidence.schema.json")], ids=os.path.basename)
def test_an_extensions_schema_is_the_one_at_its_address(file):
    """Its `$id` is where it is published. A schema that changes names the next release, with the versions
    and `modified` of the definition that carries it."""
    release, path = _own_address(file)
    with open(file, "rb") as fh:
        assert fh.read() == _published(release, path), f"{os.path.basename(file)} is not the one {release} has: name the next release"


def test_the_schemas_a_bundle_is_held_to_are_this_releases():
    wire = os.path.join(SCHEMA_DIR, "wire")
    assert sorted(os.listdir(wire)) == ["bundle.schema.json", "objects.schema.json", "relationship.schema.json"]
    for name in os.listdir(wire):
        assert _own_address(os.path.join(wire, name)) == (THIS_RELEASE, f"SSOT/model/schema/wire/{name}")


def test_an_indicator_leads_to_its_rule():
    """The one address on `main`: a rule's page is the rule as it is today."""
    rules = [name[:-4] for name in os.listdir(os.path.join(_REPO, "rules")) if name.endswith(".yml")]
    assert rules
    for rule in rules:
        branch, path = _OURS.fullmatch(export.RULE_URL.format(id=rule)).groups()
        assert branch == "main" and os.path.isfile(os.path.join(_REPO, path)), path
