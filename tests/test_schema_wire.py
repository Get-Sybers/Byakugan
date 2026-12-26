"""What a STIX bundle is held to: the generated schemas (stix/schemas/) allow what
the exporter makes and nothing else, and wirecheck finds what is wrong in a bundle.
"""

import copy
import json
import os
import re

import jsonschema

from SSOT.utils.stix_export import stix

from SSOT.utils.stix_validator import wirecheck
from SSOT.utils.generator import build, stix_files
from SSOT.utils.stix_export.exchange.attack_index import load_attack_index
from SSOT.utils.stix_export.exchange.objects import EVIDENCE_PROPERTIES

from test_stix import _H, _ev, _proc

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_EXPORTERS = [os.path.join(_ROOT, "SSOT", "utils", "stix_export", *name) for name in (("stix.py",), ("exchange", "objects.py"))]


def _load(name):
    with open(os.path.join(wirecheck.SCHEMAS, name), encoding="utf-8") as fh:
        return json.load(fh)


def _written(pattern: str, *files: str) -> set[str]:
    """What the code of the exporters writes out, by a pattern."""
    out = set()
    for path in files:
        with open(path, encoding="utf-8") as fh:
            out |= set(re.findall(pattern, fh.read()))
    return out


def _small_bundle():
    events = [_proc("P1", image_path=r"C:\a.exe"),
              _ev("file", "create", "F1", ts="2020-01-01T00:00:01Z",
                  file_path=r"C:\a.exe", pid=100)]
    bundle, _stats = stix.project(events, case="c")
    return bundle


# --------------------------------------------------------------------------- #
# the generated relationship schema (D3)
# --------------------------------------------------------------------------- #
def test_relationship_enum_is_closed_and_excludes_generics():
    rel = _load("relationship.schema.json")
    enum = rel["allOf"][1]["properties"]["relationship_type"]["enum"]
    assert len(enum) == 56 and enum[-1] == "indicates"      # 55 verbs + indicates
    for generic in ("related-to", "duplicate-of", "derived-from"):
        assert generic not in enum
    assert "attempted-to-authenticate" in enum              # hyphenation is a MUST


def test_relationship_pair_constraints_are_pair_wise_and_grounded():
    rel = _load("relationship.schema.json")
    by_verb = {b["if"]["properties"]["relationship_type"]["const"]: b["then"]
               for b in rel["allOf"][2:]}
    # a verb with no wire grounding can never appear (then: false), but it
    # stays in the vocabulary enum
    assert False in by_verb.values()
    # byakugan's own extension-typed edge grounds even though the catalogue
    # pair (command, script) does not: process --executed--> file
    executed = by_verb["executed"]
    assert any("^(file|x-car-inferred-node)--" == b["properties"]["target_ref"]["pattern"]
               and "process" in b["properties"]["source_ref"]["pattern"]
               for b in executed["anyOf"])
    # indicates is the airway edge: indicator -> attack-pattern (referenced)
    ind = by_verb["indicates"]
    assert ind["properties"]["source_ref"]["pattern"] == "^indicator--"
    assert ind["properties"]["target_ref"]["pattern"] == "^attack-pattern--"


def test_wire_type_inventory_is_the_emitted_surface():
    objs = _load("objects.schema.json")
    types = objs["properties"]["type"]["enum"]
    assert "attack-pattern" not in types and "marking-definition" not in types
    assert {"x-car-thread", "x-car-record", "x-car-inferred-node",
            "observed-data", "relationship", "sighting", "indicator",
            "extension-definition"} <= set(types)
    # what the schema gives the rows, and what the exporters make besides: every type their code names is one of them
    assert types == sorted({*stix_files.types_of_rows(build.Model()), *stix.MADE})
    made = _written(r'"type": "([a-z0-9-]+)"', *_EXPORTERS) | _written(r'_sdo\(\s*"([a-z0-9-]+)"', *_EXPORTERS)
    assert made - set(types) == {"bundle", "marking-definition"} and len(made) > 10


# --------------------------------------------------------------------------- #
# wirecheck: count-and-carry over produced bundles
# --------------------------------------------------------------------------- #
def test_produced_bundle_carries_zero_findings():
    assert wirecheck.run(_small_bundle()) == []


def test_wirecheck_rules_fire_on_doctored_content():
    b = copy.deepcopy(_small_bundle())
    sco = next(o for o in b["objects"] if o["type"] == "file")
    sco["x_car_bogus"] = 1                                  # outside the closed list
    b["objects"].append({"type": "attack-pattern",
                         "id": "attack-pattern--00000000-0000-4000-8000-000000000000"})
    b["objects"].append({"type": "marking-definition",
                         "id": "marking-definition--00000000-0000-4000-8000-000000000001"})
    b["objects"].append({"type": "x-car-unknown",
                         "id": "x-car-unknown--00000000-0000-4000-8000-000000000002"})
    sco2 = next(o for o in b["objects"] if o["type"] == "process")
    sco2["object_marking_refs"] = ["marking-definition--00000000-0000-4000-8000-000000000001"]
    tally = wirecheck.tally(wirecheck.run(b))
    assert tally["airway"] == 1
    assert tally["third-party-marking"] == 2                # member + the ref
    assert tally["wire-type"] == 1
    assert tally["x-property"] == 2                         # bogus prop + x- type
    assert "wire-schema" in tally                           # the bogus prop also
    #                                       fails the composed unevaluated gate


def test_wirecheck_id_namespace_gate_recomputes_catalogue_ids():
    b = copy.deepcopy(_small_bundle())
    b["objects"].append({"type": "indicator", "spec_version": "2.1",
                         "id": "indicator--00000000-0000-4000-8000-000000000009",
                         "created": stix.EPOCH, "modified": stix.EPOCH,
                         "pattern": "x", "pattern_type": "car",
                         "valid_from": stix.EPOCH,
                         "x_car_analytic": "CAR-2013-02-003"})
    tally = wirecheck.tally(wirecheck.run(b))
    assert tally["id-namespace"] == 1


def test_related_to_is_rejected_by_the_closed_enum():
    b = copy.deepcopy(_small_bundle())
    b["objects"].append({
        "type": "relationship", "spec_version": "2.1",
        "id": "relationship--00000000-0000-4000-8000-000000000003",
        "created": "2020-01-01T00:00:00.000Z", "modified": "2020-01-01T00:00:00.000Z",
        "relationship_type": "related-to",
        "source_ref": next(o["id"] for o in b["objects"] if o["type"] == "process"),
        "target_ref": next(o["id"] for o in b["objects"] if o["type"] == "file")})
    findings = wirecheck.run(b)
    assert any(f.rule == "wire-schema" and f.object_id.startswith("relationship--")
               for f in findings)


# --------------------------------------------------------------------------- #
# R5: an unmappable verb is tallied, never emitted as a generic
# --------------------------------------------------------------------------- #
def test_unmapped_verb_is_tallied_never_emitted():
    events = [_proc("P1", image_path=r"C:\a.exe"),
              _proc("P2", image_path=r"C:\b.exe")]
    edge = {"class": "declared", "relationship": "", "source_host": _H,
            "source_object": "process", "source_guid": "P1",
            "target_object": "process", "target_guid": "P2",
            "confidence": "definitive", "method": "test"}
    bundle, stats = stix.project(events, edges=[edge], case="c")
    assert stats["relationships_unmapped"] == 1
    assert [o for o in bundle["objects"] if o["type"] == "relationship"] == []


# --------------------------------------------------------------------------- #
# R3: catalogue `modified` folds BOTH pins
# --------------------------------------------------------------------------- #
def test_catalogue_modified_is_the_later_of_both_pins():
    index = load_attack_index()
    got = stix.catalogue_modified(index)
    assert got == max(stix.CAR_CORPUS["modified"], index.modified)

    class _Stale:
        modified = "2000-01-01T00:00:00.000Z"

    class _Newer:
        modified = "2099-01-01T00:00:00.000Z"

    assert stix.catalogue_modified(_Stale()) == stix.CAR_CORPUS["modified"]
    assert stix.catalogue_modified(_Newer()) == "2099-01-01T00:00:00.000Z"


# --------------------------------------------------------------------------- #
# one list of properties, and schemas that hold together
# --------------------------------------------------------------------------- #
def test_the_properties_of_ours_are_one_list():
    """The extension's schema declares them, and the exporter's definition of it lists them. Each is where the
    schema puts a column, or one that the exporter writes by itself, and there is no other."""
    declared = set(EVIDENCE_PROPERTIES)
    overlay = _load("objects.schema.json")["$defs"]["overlay"]["properties"]
    assert {k for k in overlay if k.startswith("x_car_")} == declared and len(declared) == 47
    with open(os.path.join(_ROOT, "stix", "car_projection.json"), encoding="utf-8") as fh:
        given = set(re.findall(r'"(x_car_[a-z0-9_]+)"', fh.read()))
    made = _written(r"\bx_car_[a-z0-9_]+\b", _EXPORTERS[0])
    assert given | made == declared and len(given) > 30


def _leading_nowhere(registry, doc: dict) -> list[str]:
    """Each `$ref` of a schema, and of every schema it leads to, that leads to none."""
    def refs(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield from [value] if key == "$ref" and isinstance(value, str) else refs(value)
        elif isinstance(node, list):
            for item in node:
                yield from refs(item)

    lost, seen, queue = [], set(), [(registry.resolver(doc["$id"]), doc)]
    while queue:
        resolver, node = queue.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        for ref in refs(node):
            try:
                found = resolver.lookup(ref)
            except Exception:  # noqa: BLE001 - what it raises depends on where the reference breaks
                lost.append(ref)
                continue
            queue.append((found.resolver, found.contents))
    return lost


def test_the_schemas_are_schemas_and_every_reference_leads_to_one():
    v = wirecheck._load_validators()  # noqa: SLF001
    for doc in v["schemas"].values():
        jsonschema.Draft202012Validator.check_schema(doc)
        assert _leading_nowhere(v["registry"], doc) == []
    # the crawl goes into every type: one wrong path in one of them is found
    broken = copy.deepcopy(v["schemas"]["objects"])
    broken["$defs"]["process"]["allOf"][0]["$ref"] = "../../SSOT/model/schema/vendor/oasis/observables/no-such.json"
    assert _leading_nowhere(v["registry"], broken) == ["../../SSOT/model/schema/vendor/oasis/observables/no-such.json"]


def test_full_bundle_validates_against_the_composed_bundle_schema():
    v = wirecheck._load_validators()  # noqa: SLF001 — the consumers' entry point
    assert list(v["bundle"].iter_errors(_small_bundle())) == []


def test_unmapped_verb_with_inferred_end_strands_no_node():
    """Review follow-up: the verb gate runs BEFORE end resolution, so a
    dropped edge never leaves a dangling x-car-inferred-node on the wire."""
    events = [_proc("P1", image_path=r"C:\a.exe")]
    edge = {"class": "derived", "relationship": "", "source_host": _H,
            "source_object": "process", "source_guid": "GHOST",
            "inferred_end": "source",
            "target_object": "process", "target_guid": "P1",
            "confidence": "inferred", "method": "test"}
    bundle, stats = stix.project(events, edges=[edge], case="c")
    assert stats["relationships_unmapped"] == 1
    assert [o for o in bundle["objects"] if o["type"] == "x-car-inferred-node"] == []
