"""The schemas of a STIX bundle (SSOT/model/schema/): the rules that hold them
(SSOT/utils/generator/conform.py), the vendored OASIS files, and the ids that
are published. The lists in the same folder have tests/test_layers.py."""

import json
import os
import subprocess
import sys

from SSOT.utils.generator import conform
from SSOT.utils.stix_export.exchange.objects import EVIDENCE_EXTENSION_VERSION

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_conform_rules_all_green():
    findings = conform.run()
    assert findings == [], [f.as_dict() for f in findings]


def test_conform_strict_cli_green():
    out = subprocess.run([sys.executable, "-m", "SSOT.utils.generator.conform", "--strict"],
                         capture_output=True, text=True, cwd=_ROOT)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "0 findings" in out.stdout


def test_a_finding_leaves_out_an_empty_path():
    found = conform.Finding(object_id="o", rule="r", message="m", path="p")
    assert found.as_dict() == {"object_id": "o", "rule": "r", "message": "m", "path": "p"}
    assert conform.Finding(object_id="o", rule="r", message="m").as_dict() == {"object_id": "o", "rule": "r", "message": "m"}


def test_the_ids_of_the_extensions_never_change():
    """They are published: a bundle of any version names its extension by one."""
    from SSOT.utils.stix_export.exchange.objects import EVIDENCE_EXTENSION_ID, EXTENSION_ID
    assert EXTENSION_ID == "extension-definition--0a37fc5b-cf2b-5ae9-84aa-933110a32190"
    assert EVIDENCE_EXTENSION_ID == "extension-definition--b8c68e7b-701a-5c99-897d-a1c674311493"


def test_vendored_oasis_untouched_shape():
    """Every vendored OASIS schema parses and VENDOR.md records the pin."""
    base = os.path.join(conform.SCHEMA_DIR, "vendor", "oasis")
    n = 0
    for root, _dirs, files in os.walk(base):
        for f in files:
            if f.endswith(".json"):
                json.load(open(os.path.join(root, f)))
                n += 1
    assert n >= 50
    vendor = open(os.path.join(base, "VENDOR.md")).read()
    assert "9af1db41b7b86c06324f899649ae83480134f66e" in vendor


def test_an_id_scope_under_no_namespace_is_found(tmp_path, monkeypatch):
    """identity/object-ids.yaml says under which namespace each kind of object id
    is made: one of the model's, or the one made for a case."""
    import shutil
    assert list(conform._RULES["identity-object-ids"]()) == []     # noqa: SLF001
    assert list(conform._RULES["schema-version-lockstep"]()) == []     # noqa: SLF001
    fake = tmp_path / "schema"
    shutil.copytree(conform.SCHEMA_DIR, fake)
    path = fake / "identity" / "object-ids.yaml"
    text = path.read_text(encoding="utf-8")
    version = f'schema_version: "{EVIDENCE_EXTENSION_VERSION}"'
    assert text.count("    namespace: CATALOGUE_NS\n") == 1 and text.count(version) == 1
    path.write_text(text.replace("    namespace: CATALOGUE_NS\n", "    namespace: OTHER_NS\n")
                    .replace(version, 'schema_version: "6.0.0"'), encoding="utf-8")
    monkeypatch.setattr(conform, "SCHEMA_DIR", str(fake))
    assert [f.path for f in conform._RULES["identity-object-ids"]()] == ["scopes.catalogue.namespace"]     # noqa: SLF001
    # one version for the evidence extension, its schema and these scopes
    assert [f.object_id for f in conform._RULES["schema-version-lockstep"]()] == [     # noqa: SLF001
        "SSOT/model/schema/identity/object-ids.yaml"]
