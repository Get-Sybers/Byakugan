"""What is published of the STIX contract, and what is vendored: the ids of the two extensions, and
OASIS's schemas. The lists in SSOT/model/schema/ have tests/test_evidence.py."""

import json
import os

from SSOT.utils.stix_validator import wirecheck


def test_a_finding_leaves_out_an_empty_path():
    found = wirecheck.Finding(object_id="o", rule="r", message="m", path="p")
    assert found.as_dict() == {"object_id": "o", "rule": "r", "message": "m", "path": "p"}
    assert wirecheck.Finding(object_id="o", rule="r", message="m").as_dict() == {"object_id": "o", "rule": "r", "message": "m"}


def test_the_ids_of_the_extensions_never_change():
    """They are published: a bundle of any version names its extension by one."""
    from SSOT.utils.stix_export.exchange.objects import EVIDENCE_EXTENSION_ID, EXTENSION_ID
    assert EXTENSION_ID == "extension-definition--0a37fc5b-cf2b-5ae9-84aa-933110a32190"
    assert EVIDENCE_EXTENSION_ID == "extension-definition--b8c68e7b-701a-5c99-897d-a1c674311493"


def test_vendored_oasis_untouched_shape():
    """Every vendored OASIS schema parses and VENDOR.md records the pin."""
    base = wirecheck.VENDOR
    n = 0
    for root, _dirs, files in os.walk(base):
        for f in files:
            if f.endswith(".json"):
                json.load(open(os.path.join(root, f)))
                n += 1
    assert n >= 50
    vendor = open(os.path.join(base, "VENDOR.md")).read()
    assert "9af1db41b7b86c06324f899649ae83480134f66e" in vendor
