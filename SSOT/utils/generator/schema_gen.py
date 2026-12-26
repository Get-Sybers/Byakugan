"""The schemas of a STIX bundle, and of what is in it: OASIS's own, composed with what Byakugan adds.

    SSOT/model/schema/wire/{objects,relationship,bundle}.schema.json

`SSOT/utils/stix_validator/wirecheck.py` holds a bundle to them. They are made from the vendored OASIS
schemas, ATT&CK's relationships and the model's own (edges.py), SSOT/model/stix/ and the code that writes
a bundle.

    python -m SSOT.utils.generator.schema_gen            # write them
    python -m SSOT.utils.generator.schema_gen --check    # exit 1 if one is out of step
"""

from __future__ import annotations

import argparse
import json
import os
import re

import yaml

from SSOT.utils.generator import build
from SSOT.utils.generator.edges import ACCOUNT, Edges

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(_HERE)))          # SSOT/utils/generator -> the repository
SCHEMA_DIR = os.path.join(_ROOT, "SSOT", "model", "schema")


# --------------------------------------------------------------------------- #
# the Object Model wire layer (epic &1 phase 4 — #133): composed OASIS +
# overlay schemas for what byakugan actually emits. Everything below is
# GENERATED — the closed x_car_* property list is harvested from the emitted
# surface (Ratification F1), the relationship vocabulary from the pinned
# superset, the type inventory from the projection source.
# --------------------------------------------------------------------------- #
STIX_OBJECTS_PATH = os.path.join(_ROOT, "SSOT", "model", "stix", "objects.yml")
VENDOR_DIR = os.path.join(SCHEMA_DIR, "vendor", "oasis")
# x_car_* names ride the wire from exactly these files (F1: conventions.yml
# alone is not a complete registry — the emitted surface is the authority)
HARVEST_SOURCES = ("SSOT/utils/stix_export/stix.py", "SSOT/model/stix/conventions.yml",
                   "SSOT/model/stix/objects.yml")
# the wire type inventory is harvested from these emitters' string literals
TYPE_SOURCES = ("SSOT/utils/stix_export/stix.py", "SSOT/utils/stix_export/exchange/objects.py")
# never bundle members, whatever the source mentions: attack-patterns ride the
# airway (referenced only) and marking-definitions are spec singletons
_NEVER_MEMBERS = {"attack-pattern", "marking-definition"}
_X_CAR_SDOS = {"x-car-inferred-node"}          # new-sdo; the rest are new-sco


def _address(name: str) -> str:
    """The `$id` of a wire schema: its address in the release this tree becomes (pyproject.toml, `version`)."""
    from ..stix_export.exchange.objects import RELEASE_FILE
    with open(os.path.join(_ROOT, "pyproject.toml"), encoding="utf-8") as fh:
        version = re.search(r'(?m)^version = "(.+)"$', fh.read()).group(1)
    return RELEASE_FILE.format(release=f"v{version}", path=f"SSOT/model/schema/wire/{name}")


def harvest_x_car() -> list[str]:
    """The closed x_car_* property list, harvested from the emitted surface —
    the R6 standing gate compares this against exchange.objects
    EVIDENCE_PROPERTIES and the generated wire overlay."""
    names: set[str] = set()
    for rel in HARVEST_SOURCES:
        text = open(os.path.join(_ROOT, *rel.split("/")), encoding="utf-8").read()
        names |= set(re.findall(r"\bx_car_[a-z0-9_]+\b", text))
    return sorted(names)


def harvest_wire_types() -> list[str]:
    """Every STIX type the projection emits as a bundle member, harvested from
    the emitters' construction idioms (`"type": …`, `_value_sco(…)`, `_sdo(…)`)
    — never from loose string literals, so a column name can't become a wire
    type."""
    idioms = (r'"type": "([a-z0-9-]{3,})"',
              r'_value_sco\(\s*"([a-z0-9-]{3,})"',
              r'_value_sco\("[a-z0-9-]+" if [^)]+ else "([a-z0-9-]{3,})"',
              r'_sdo\(\s*"([a-z0-9-]{3,})"')
    seen: set[str] = set()
    for rel in TYPE_SOURCES:
        text = open(os.path.join(_ROOT, *rel.split("/")), encoding="utf-8").read()
        for pat in idioms:
            seen |= set(re.findall(pat, text))
    return sorted(seen - _NEVER_MEMBERS - {"bundle"})


def _end(obj: str) -> str:
    """The type of the STIX object at the end of an edge that is an object, or an account
    (SSOT/model/stix/objects.yml: sco / sro_end; stix.py _end)."""
    if obj == ACCOUNT:
        return "user-account"
    with open(STIX_OBJECTS_PATH, encoding="utf-8") as fh:
        decl = yaml.safe_load(fh)["objects"][obj]
    return decl["sco"] if decl.get("sro_end") == "sco" else "observed-data"


def _element_ends(edges: Edges) -> dict[str, set[str]]:
    """{a data element of ATT&CK: the types a wire end of it may have}, by the objects that say they are
    it (`attack_elements` in the schema)."""
    out: dict[str, set[str]] = {}
    for obj in edges.model.objects:
        for element in edges.model.attack_elements(obj):
            out.setdefault(element, set()).add(_end(obj))
    return out


def _leg_pattern(prefixes: set[str]) -> str:
    """A leg is an id-prefix check (§2.9: ids carry their type); a derived
    edge's missing end is legally an inferred node on either leg."""
    return "^(" + "|".join(sorted(prefixes | {"x-car-inferred-node"})) + ")--"


def _slug(verb: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", verb.lower()).strip("-")


def _wire_overlay() -> dict:
    """The shared overlay every composed wire schema carries: the closed,
    harvested x_car_* top-level properties and the evidence extension entry.
    `extensions` stays OPEN inside (predefined STIX extensions ride the
    vendored dictionary rules). The x_ gate is an explicit generated
    patternProperties regime — the vendored common/properties.json admits
    ANY lowercase custom property (its catch-all pattern), so
    unevaluatedProperties alone cannot close the x_ surface."""
    from ..stix_export.exchange.objects import EVIDENCE_EXTENSION_ID
    names = harvest_x_car()
    suffixes = "|".join(n[len("x_car_"):] for n in names)
    return {
        "properties": {
            **{name: True for name in names},
            "extensions": {
                "type": "object",
                "properties": {EVIDENCE_EXTENSION_ID: {
                    "type": "object",
                    "properties": {"extension_type": {
                        "enum": ["toplevel-property-extension", "new-sco", "new-sdo"]}},
                    "required": ["extension_type"],
                }},
            },
        },
        "patternProperties": {f"^x_(?!car_(?:{suffixes})$)": False},
    }


def render_wire_relationship() -> str:
    """relationship.schema.json (D3): verbatim OASIS core + the closed
    generated verb enum + pair-wise if/then leg constraints: those ATT&CK's 243
    relationships have, and those of the model's own edges, whose ends can be
    finer-grained than ATT&CK's elements (process --executed--> file is legal
    wire). Pairs whose element has no wire grounding contribute no branch; a
    verb with NO groundable pair gets `then: false` — in the vocabulary, never
    on byakugan's wire."""
    edges = Edges(build.Model())
    ends = _element_ends(edges)
    pairs: dict[str, list] = {}
    for source, verb, target in sorted(edges.catalogue):
        pairs.setdefault(_slug(verb), []).append((ends.get(source), ends.get(target)))
    for edge in edges.all():
        # every verb of the rules is one of ATT&CK's (tests/test_relationship_rules.py)
        pairs[_slug(edge.verb)].append(({_end(edge.source)}, {_end(edge.target)}))
    constraints = []
    for verb in sorted(pairs):
        branches = []
        for source_ends, target_ends in pairs[verb]:
            if not source_ends or not target_ends:
                continue                      # no wire grounding for this element
            branch = {"properties": {"source_ref": {"pattern": _leg_pattern(source_ends)},
                                     "target_ref": {"pattern": _leg_pattern(target_ends)}}}
            if branch not in branches:
                branches.append(branch)
        constraints.append({
            "if": {"properties": {"relationship_type": {"const": verb}},
                   "required": ["relationship_type"]},
            "then": {"anyOf": branches} if branches else False,
        })
    constraints.append({
        "if": {"properties": {"relationship_type": {"const": "indicates"}},
               "required": ["relationship_type"]},
        "then": {"properties": {"source_ref": {"pattern": "^indicator--"},
                                "target_ref": {"pattern": "^attack-pattern--"}}},
    })
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": _address("relationship.schema.json"),
        "title": "Wire relationship — GENERATED from ATT&CK's relationships and the model's own",
        "description": ("Never hand-edited: python -m SSOT.utils.generator.schema_gen regenerates it "
                        "(conform class-regen gates drift). Composed over the verbatim "
                        "vendored OASIS core; the closed relationship_type enum means an "
                        "undeclared verb cannot pass vacuously (generics like related-to "
                        "are excluded by construction — doubt is tallied, never modeled)."),
        "allOf": [
            {"$ref": "../vendor/oasis/sros/relationship.json"},
            {"properties": {
                "relationship_type": {"enum": sorted(pairs) + ["indicates"]},
                **_wire_overlay()["properties"],
            }, "patternProperties": _wire_overlay()["patternProperties"]},
            *constraints,
        ],
        "unevaluatedProperties": False,
    }
    return json.dumps(schema, indent=1, ensure_ascii=False) + "\n"


# type -> vendored OASIS schema path (relative to wire/)
def _vendor_ref(t: str) -> str | None:
    for sub in ("observables", "sdos", "sros", "common"):
        if os.path.isfile(os.path.join(VENDOR_DIR, sub, t + ".json")):
            return f"../vendor/oasis/{sub}/{t}.json"
    return None


def render_wire_objects() -> str:
    """objects.schema.json: one composed schema per emitted bundle-member type
    (allOf: verbatim vendored OASIS + the closed overlay, unevaluatedProperties
    false), the x-car-* extension objects on their category cores (§7.3), and
    a type-dispatch root over the closed inventory."""
    overlay = _wire_overlay()
    types = harvest_wire_types()
    defs: dict[str, dict] = {"overlay": overlay}
    for t in types:
        if t == "relationship":
            defs[t] = {"$ref": "relationship.schema.json"}
            continue
        vendor = _vendor_ref(t)
        if vendor:
            defs[t] = {"allOf": [{"$ref": vendor}, {"$ref": "#/$defs/overlay"}],
                       "unevaluatedProperties": False}
            continue
        if not t.startswith("x-car-"):
            raise SystemExit(f"schema_gen: emitted type {t!r} has no vendored "
                             f"OASIS schema and is not a declared x-car-* object")
        core = ("../vendor/oasis/common/core.json" if t in _X_CAR_SDOS
                else "../vendor/oasis/common/cyber-observable-core.json")
        defs[t] = {"allOf": [{"$ref": core}, {"$ref": "#/$defs/overlay"},
                             {"properties": {"type": {"const": t}}}],
                   "unevaluatedProperties": False}
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": _address("objects.schema.json"),
        "title": "Wire bundle members — GENERATED type-dispatched composition",
        "description": ("Never hand-edited: python -m SSOT.utils.generator.schema_gen regenerates it "
                        "(conform class-regen gates drift). The closed type inventory is "
                        "harvested from the projection source; attack-pattern and "
                        "marking-definition are excluded by design (the airway / spec "
                        "singletons — wirecheck tallies them, the schema never admits them)."),
        "type": "object",
        "required": ["type"],
        "properties": {"type": {"enum": types}},
        "allOf": [{"if": {"properties": {"type": {"const": t}}, "required": ["type"]},
                   "then": {"$ref": f"#/$defs/{t}"}} for t in types],
        "$defs": defs,
    }
    return json.dumps(schema, indent=1, ensure_ascii=False) + "\n"


def render_wire_bundle() -> str:
    """bundle.schema.json: the §8 envelope with every member dispatched
    through objects.schema.json. NOT composed over the vendored bundle.json —
    its `objects.items` dispatches to the 2.1 standard types only, which
    would reject the declared x-car-* extension objects; the envelope shape
    (type/id/objects, nothing else) is restated, the identifier grammar is
    still the vendored file's."""
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": _address("bundle.schema.json"),
        "title": "Wire bundle — GENERATED envelope",
        "description": ("Never hand-edited: python -m SSOT.utils.generator.schema_gen regenerates it "
                        "(conform class-regen gates drift)."),
        "type": "object",
        "required": ["type", "id", "objects"],
        "properties": {
            "type": {"const": "bundle"},
            "id": {"allOf": [{"$ref": "../vendor/oasis/common/identifier.json"},
                             {"pattern": "^bundle--"}]},
            "objects": {"type": "array", "minItems": 1,
                        "items": {"$ref": "objects.schema.json"}},
        },
        "unevaluatedProperties": False,
    }
    return json.dumps(schema, indent=1, ensure_ascii=False) + "\n"


def render_all() -> dict[str, str]:
    return {"wire/relationship.schema.json": render_wire_relationship(),
            "wire/objects.schema.json": render_wire_objects(),
            "wire/bundle.schema.json": render_wire_bundle()}


def check() -> list[str]:
    """Byte-exact drift findings ([] when in sync)."""
    problems: list[str] = []
    for rel, content in sorted(render_all().items()):
        path = os.path.join(SCHEMA_DIR, rel)
        have = open(path, encoding="utf-8").read() if os.path.isfile(path) else None
        if have != content:
            problems.append(f"{rel}: {'missing' if have is None else 'out of date'} — regenerate")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="SSOT.utils.generator.schema_gen", description=__doc__)
    ap.add_argument("--check", action="store_true", help="byte-exact drift gate")
    if ap.parse_args(argv).check:
        problems = check()
        print("\n".join(f"OUT OF DATE: {p}" for p in problems) or "OK: the wire schemas match what they are made from")
        return 1 if problems else 0
    for rel, content in sorted(render_all().items()):
        path = os.path.join(SCHEMA_DIR, rel)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        print("wrote", os.path.relpath(path, _ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
