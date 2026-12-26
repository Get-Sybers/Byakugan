"""The schemas of a STIX bundle, and of what is in it: OASIS's own, composed with what Byakugan adds.

    SSOT/model/schema/wire/{objects,relationship,bundle}.schema.json

`SSOT/utils/stix_validator/wirecheck.py` holds a bundle to them. They are made from the vendored OASIS
schemas, the relationship vocabulary (SSOT/model/superset/), SSOT/model/stix/ and the code that writes a
bundle.

    python -m SSOT.utils.generator.schema_gen            # write them
    python -m SSOT.utils.generator.schema_gen --check    # exit 1 if one is out of step
"""

from __future__ import annotations

import argparse
import json
import os
import re

import yaml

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
RELTYPES_PATH = os.path.join(_ROOT, "SSOT", "model", "superset", "relationship-types.yml")
STIX_OBJECTS_PATH = os.path.join(_ROOT, "SSOT", "model", "stix", "objects.yml")
VENDOR_DIR = os.path.join(SCHEMA_DIR, "vendor", "oasis")
_GITHUB_RAW = "https://raw.githubusercontent.com/Get-Sybers/Byakugan/main/model/schema/"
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


def _element_prefixes() -> dict[str, set[str]]:
    """ATT&CK vocabulary element -> the id prefixes a wire end may carry,
    resolved through SSOT/model/stix/objects.yml (sco / sro_end) and the element
    aliasing in SSOT/utils/generator/snapshots.py — one aliasing table, imported, never
    retyped."""
    from SSOT.utils.generator import snapshots as gen
    stix_objects = yaml.safe_load(open(STIX_OBJECTS_PATH, encoding="utf-8"))["objects"]
    out: dict[str, set[str]] = {}
    for car_obj, decl in stix_objects.items():
        end = decl["sco"] if decl.get("sro_end") == "sco" else "observed-data"
        for element in gen._ELEMENT_ALIASES.get(car_obj, {car_obj}):
            out.setdefault(element, set()).add(end)
    return out


def _declared_edge_prefixes() -> dict[str, list]:
    """slugged verb -> [(source prefixes, target prefixes)] for every concrete
    `form: <car_obj> --<verb>--> <car_obj>` in SSOT/model/relationships/ (templates
    with placeholders are the spoke_owner table, already covered pair-wise)."""
    stix_objects = yaml.safe_load(open(STIX_OBJECTS_PATH, encoding="utf-8"))["objects"]

    def end_of(car_obj: str) -> set[str] | None:
        if car_obj == "user_account":
            return {"user-account"}   # actor-edge end: the global SID SCO
        decl = stix_objects.get(car_obj)                # (stix.py _end)
        if decl is None:
            return None
        return {decl["sco"] if decl.get("sro_end") == "sco" else "observed-data"}

    forms: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "form" and isinstance(v, str):
                    forms.append(v)
                else:
                    walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for name in ("declared.yml", "derived.yml"):
        walk(yaml.safe_load(open(os.path.join(_ROOT, "SSOT", "model", "relationships", name),
                                 encoding="utf-8")))
    out: dict[str, list] = {}
    for form in forms:
        m = re.fullmatch(r"(\w+) --(.+?)--> (\w+)", form.strip())
        if not m:
            continue                          # a template form, not a concrete edge
        s_pre, t_pre = end_of(m.group(1)), end_of(m.group(3))
        if s_pre is None or t_pre is None:
            raise SystemExit(f"schema_gen: form {form!r} names an object outside "
                             f"SSOT/model/stix/objects.yml")
        pair = (s_pre, t_pre)
        rows = out.setdefault(_slug(m.group(2)), [])
        if pair not in rows:
            rows.append(pair)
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
    generated verb enum + pair-wise if/then leg constraints from the pinned
    243-edge vocabulary. Pairs whose element has no wire grounding contribute
    no branch; a verb with NO groundable pair gets `then: false` — in the
    vocabulary, never on byakugan's wire."""
    doc = yaml.safe_load(open(RELTYPES_PATH, encoding="utf-8"))["relationship_types"]
    prefixes = _element_prefixes()
    pairs: dict[str, list] = {}
    for source_el, rows in doc.items():
        for row in rows:
            pairs.setdefault(_slug(row["relationship"]), []).append(
                (source_el, row["target"]))
    # byakugan's own materialised edges (SSOT/model/relationships/ `form:` lines,
    # CAR-object legs): the catalogue verb applied where our evidence is
    # finer-grained than ATT&CK's elements (typing: extension) still needs a
    # groundable branch — process --executed--> file is legal wire.
    own_pairs = _declared_edge_prefixes()
    for verb, legs in own_pairs.items():
        if verb not in pairs:
            raise SystemExit(f"schema_gen: SSOT/model/relationships verb {verb!r} is "
                             f"outside the pinned catalogue vocabulary")
    constraints = []
    for verb in sorted(pairs):
        branches = []
        for s_el, t_el in pairs[verb]:
            s_pre, t_pre = prefixes.get(s_el), prefixes.get(t_el)
            if not s_pre or not t_pre:
                continue                      # no wire grounding for this element
            branch = {"properties": {"source_ref": {"pattern": _leg_pattern(s_pre)},
                                     "target_ref": {"pattern": _leg_pattern(t_pre)}}}
            if branch not in branches:
                branches.append(branch)
        for s_pre, t_pre in own_pairs.get(verb, []):
            branch = {"properties": {"source_ref": {"pattern": _leg_pattern(s_pre)},
                                     "target_ref": {"pattern": _leg_pattern(t_pre)}}}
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
        "$id": _GITHUB_RAW + "wire/relationship.schema.json",
        "title": "Wire relationship — GENERATED from SSOT/model/superset/relationship-types.yml",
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
        "$id": _GITHUB_RAW + "wire/objects.schema.json",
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
        "$id": _GITHUB_RAW + "wire/bundle.schema.json",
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
