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


def _in_release(release: str, path: str) -> bool:
    """Whether the release has the file: this tree, when it is the one this tree becomes, else git."""
    if release == THIS_RELEASE:
        return os.path.isfile(os.path.join(_REPO, path))
    known = subprocess.run(["git", "-C", _REPO, "rev-parse", "-q", "--verify", f"refs/tags/{release}"], capture_output=True, check=False)
    if known.returncode:
        pytest.skip(f"this checkout does not have the tag {release}")
    return not subprocess.run(["git", "-C", _REPO, "cat-file", "-e", f"{release}:{path}"], capture_output=True, check=False).returncode


@pytest.mark.parametrize("definition", [objects.extension_definition, objects.evidence_extension_definition], ids=["dxdfir", "dxdfir-evidence"])
def test_an_extension_names_files_of_a_release(definition):
    made = definition(_PRODUCER)
    addresses = [text for text in _texts(made) if _OURS.match(text)]
    assert len(addresses) == 2 and made["schema"] in addresses            # its schema, and its documentation
    for address in addresses:
        release, path = _OURS.fullmatch(address).groups()
        assert re.fullmatch(r"v\d+\.\d+\.\d+", release), f"{address} names a branch: a file there moves"
        assert _in_release(release, path), f"{address}: the release has no such file"


def test_a_schema_says_its_own_address():
    """The `$id` of each schema of ours is the address it is published at."""
    exchange = os.path.join(os.path.dirname(objects.__file__), "extension")
    found = [os.path.join(folder, name) for top in (exchange, os.path.join(SCHEMA_DIR, "extensions"), os.path.join(SCHEMA_DIR, "wire"))
             for folder, _, names in os.walk(top) for name in names if name.endswith(".json")]
    assert len(found) == 5
    for file in found:
        with open(file, encoding="utf-8") as fh:
            release, path = _OURS.fullmatch(json.load(fh)["$id"]).groups()
        if release == THIS_RELEASE:
            assert path == os.path.relpath(file, _REPO).replace(os.sep, "/")
        assert _in_release(release, path)


def test_an_indicator_leads_to_its_rule():
    """The one address on `main`: a rule's page is the rule as it is today."""
    rules = [name[:-4] for name in os.listdir(os.path.join(_REPO, "rules")) if name.endswith(".yml")]
    assert rules
    for rule in rules:
        branch, path = _OURS.fullmatch(export.RULE_URL.format(id=rule)).groups()
        assert branch == "main" and os.path.isfile(os.path.join(_REPO, path)), path
