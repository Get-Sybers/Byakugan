"""The loader checks every row against its class in the schema
(elastic/loader/car_rows.schema.json, generated): a row that does not conform is
counted, and loaded all the same."""

import json
import os

import pytest

from SSOT.utils.generator import conform as c
from test_schema import _fixtures, _rows_of

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_the_schema_has_one_path_and_nothing_packages_a_copy():
    # byakugan/_schema was a link to the schema, and the wheel carried what it
    # pointed at: a second path to the one authority. Both are gone.
    assert not os.path.lexists(os.path.join(_ROOT, "byakugan"))
    assert os.path.isdir(os.path.join(c.SCHEMA_DIR, "wire"))
    pyproject = open(os.path.join(_ROOT, "pyproject.toml"), encoding="utf-8").read()
    assert "_schema" not in pyproject and "SSOT/model" not in pyproject.split("[tool.setuptools.package-data]")[1]


def test_load_gate_tallies_nonconforming_rows(tmp_path):
    from elastic.loader import load as elload
    src = tmp_path / "case" / "host"
    src.mkdir(parents=True)
    rows = [
        {"car_object": "process", "car_action": "create", "guid": "P1",
         "timestamp": "2020-01-01T00:00:00Z", "source_host": "h",
         "source_artefact": "evtx_sysmon", "exe": "a.exe"},
        # outside the closed vocabulary: tallied, still loaded
        {"car_object": "process", "car_action": "frobnicate", "guid": "P2",
         "timestamp": "2020-01-01T00:00:01Z", "source_host": "h",
         "source_artefact": "evtx_sysmon", "exe": "b.exe"},
    ]
    with open(src / "car_process.jsonl", "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    out = elload.project_tree(str(tmp_path / "case"), [str(src)], "default")
    stats = out["per_source"]["host"]
    assert stats["records"] == 2                    # count-and-carry: both load
    assert stats["nonconforming"] == 1
    # the bucket key is the CONSTRAINT (path + keyword), never the value —
    # a thousand distinct bad values stay one bucket
    (key,) = out["nonconforming"]
    assert "car_action" in key and key.endswith("enum")
    assert "frobnicate" not in key


@pytest.mark.parametrize(("column", "value", "found"), [
    ("pid", "0x64", "$.pid: type"),                    # a tree of an engine that kept a source's text
    ("file_path", "C:\\a", "$: additionalProperties"),   # a column of another object
    ("link_confidence", "sure", "$.link_confidence: enum"),
    ("car_object", "file", "$.car_object: const"),     # a row in the wrong file
])
def test_a_row_is_held_to_every_column_of_its_class(column, value, found):
    from elastic.loader import load as elload
    row = {"car_object": "process", "car_action": "create", "guid": "P1", "timestamp": "2020-01-01T00:00:00Z",
           "source_host": "h", "source_artefact": "evtx_sysmon", "pid": 100, "native": {"any": ["thing"]}}
    check = elload._row_validator("car_process.jsonl")
    assert elload.jsonschema_first_error(check, row) is None
    assert elload.jsonschema_first_error(check, {**row, column: value}) == found


def test_the_check_and_the_schema_agree_on_the_fixtures():
    """The generated check leaves out LinkML's references and prose. It still takes
    the rows the schema takes, and finds something in each of the others."""
    from elastic.loader import load as elload
    for kind in ("valid", "invalid"):
        for name, row in _fixtures(kind):
            if _rows_of(name) is None and "car_object" not in row:
                continue
            check = elload._row_validator(f"car_{_rows_of(name) or name.split('.', 1)[0]}.jsonl")
            assert (elload.jsonschema_first_error(check, row) is None) == (kind == "valid"), name
