"""Elasticsearch takes every document the loader makes.

It refuses a whole document for one value: a number that is text, an address
that is none, or a value written to a name the template made an alias. The
load then says `partial`, and the row is not there. The live gate
(scripts/e2e_elastic.py) asks a real Elasticsearch, over a few rows; this holds
every document to the generated templates, over all the rows the engine builds
from the test sources and over rows made to be awkward: each object with every
field filled, with only the fields that share another's home, and with a value
in each typed field that its type cannot hold.
"""
from __future__ import annotations

import ipaddress
import json
import os

import yaml

import port_sources
from SSOT.utils import tree
from elastic.loader import projection

COMPONENTS = os.path.join(tree.REPO, "elastic", "elasticsearch", "templates", "component")
GOOD = {"date": "2024-01-01T00:00:00Z", "long": 7, "boolean": True}
with open(os.path.join(tree.REPO, "SSOT", "fixtures", "forms.yaml"), encoding="utf-8") as _fh:
    # a value of each form, as it is written
    WRITTEN = {form: next(written for _, written in pairs if written) for form, pairs in yaml.safe_load(_fh).items()}


def _flat(properties: dict, at: str = "") -> dict[str, dict]:
    out = {}
    for name, spec in properties.items():
        path = f"{at}.{name}" if at else name
        out.update(_flat(spec["properties"], path) if "properties" in spec else {path: spec})
    return out


def _mapping(obj: str) -> dict[str, dict]:
    """{path: its mapping} of an object's stream: the header's component, then the object's."""
    out = {}
    for name in ("header", obj):
        with open(os.path.join(COMPONENTS, f"logs-car@{name}.json"), encoding="utf-8") as fh:
            out.update(_flat(json.load(fh)["template"]["mappings"]["properties"]))
    return out


MAPPINGS = {obj: _mapping(obj) for obj in tree.objects()}


def _fits(es_type: str, v) -> bool:
    if isinstance(v, list) and es_type != "flattened":
        return all(_fits(es_type, x) for x in v)
    if es_type == "long":
        return isinstance(v, int) and not isinstance(v, bool) and -2**63 <= v < 2**63
    if es_type in ("float", "double"):
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if es_type == "boolean":
        return isinstance(v, bool)
    if es_type == "ip":
        try:
            return bool(ipaddress.ip_address(v))
        except ValueError:
            return False
    if es_type == "date":
        return isinstance(v, str) and "T" in v and tree.parse_ts(v) is not None
    if es_type == "flattened":
        return isinstance(v, dict)
    return isinstance(v, (str, int, float, bool))            # keyword, constant_keyword, text


def refusals(obj: str, doc: dict) -> list[str]:
    """What Elasticsearch would refuse the document for."""
    mapping, out = MAPPINGS[obj], []

    def walk(node: dict, at: str) -> None:
        for name, v in node.items():
            path = f"{at}.{name}" if at else name
            spec = mapping.get(path)
            if spec is None:
                if isinstance(v, dict):
                    walk(v, path)
            elif spec["type"] == "alias":
                out.append(f"{path} is an alias of {spec['path']}: no document may write to it")
            elif not _fits(spec["type"], v):
                out.append(f"{path} is a {spec['type']}, and {v!r} is not")

    walk(doc, "")
    return out


def _document(row: dict) -> dict:
    got = projection.project_event(row, "case")
    assert got is not None, row
    return got[2]


def _row(obj: str, **fields) -> dict:
    return {"timestamp": "2024-01-01T00:00:00Z", "car_action": tree.actions(obj)[0], "guid": f"{obj}-1",
            "source_host": "H", "source_artefact": "a", "native": {"k": 1}, **fields, "car_object": obj}


def _fields(obj: str, fallbacks: bool = False) -> dict[str, object]:
    """{field: a value it takes} of an object, or of its fallbacks alone."""
    types = tree.projection_types()
    return {f["car"]: WRITTEN[f["form"]] if "form" in f else
            GOOD.get(f["type"] if f.get("native") else types.get(f["ecs"], {}).get("type"), f"{f['car']}-value")
            for f in tree.projection_objects()[obj]["fields"] if f.get("fallback") or not fallbacks}


def _refuses_a_star(field: str, value) -> bool:
    return value in GOOD.values() if tree.form_of(field) is None else tree.as_written(tree.form_of(field), "*") is None


def test_a_row_with_every_field_filled_is_taken():
    for obj in tree.objects():
        assert refusals(obj, _document(_row(obj, **_fields(obj)))) == [], obj


def test_a_field_that_shares_its_home_is_taken_with_the_owner_and_without():
    shared = 0
    for obj in tree.objects():
        only = _fields(obj, fallbacks=True)
        shared += len(only)
        doc = _document(_row(obj, **only))
        assert refusals(obj, doc) == [], obj
        # its value is under its own name, whichever field its home went to
        assert {field: doc["car"][obj][field] for field in only} == only
    assert shared >= 15


def test_a_value_its_field_cannot_hold_does_not_cost_the_row():
    typed = 0
    for obj in tree.objects():
        odd = {field: "*" for field, value in _fields(obj).items() if _refuses_a_star(field, value)}
        typed += len(odd)
        doc = _document(_row(obj, **odd))
        assert refusals(obj, doc) == [], obj
        kept = {**doc["car"].get("unconverted", {}), **doc["car"].get(obj, {})}
        assert {field: kept[field] for field in odd} == odd, obj
    assert typed >= 60


def test_every_row_the_engine_builds_is_taken(tmp_path):
    builds = port_sources.builds(tmp_path, derive_pass=False)
    rows, objects = 0, set()
    for b in builds:
        for obj in tree.objects():
            for row in tree.read_jsonl(os.path.join(b.car_dir, f"car_{obj}.jsonl")):
                got = projection.project_event(row, "case")
                if got is None:
                    continue                                  # no time: not a document
                rows += 1
                objects.add(obj)
                assert refusals(obj, got[2]) == [], (b.name, row["guid"])
    # the logons among them: each has a subject and a target, who share one home
    assert rows >= 40 and "authentication" in objects and len(objects) >= 9, (rows, sorted(objects))


def test_this_test_can_fail():
    """The two faults this file was written for, as they were."""
    logon = _document(_row("authentication", user="SYSTEM", target_user="alice"))
    logon["car"]["authentication"]["target_user"] = "alice"
    assert refusals("authentication", logon) == [
        "car.authentication.target_user is an alias of user.name: no document may write to it"]
    udp = _document(_row("socket", remote_address="*"))
    udp["destination"] = {"ip": "*"}
    assert refusals("socket", udp) == ["destination.ip is a ip, and '*' is not"]
