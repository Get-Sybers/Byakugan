"""The rules that hold the schemas of a STIX bundle (SSOT/model/schema/).

A rule finds, and never stops at the first: every failure is a finding,

    {object_id, rule, path, message}

and strict mode fails when there is one. `SSOT/utils/stix_validator/wirecheck.py`
says what it finds in a bundle the same way.

    python -m SSOT.utils.generator.conform            # run, print findings + tally
    python -m SSOT.utils.generator.conform --strict   # exit 1 on any finding
"""

from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Callable, Iterable, Iterator

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(_HERE)))          # SSOT/utils/generator -> the repository
SCHEMA_DIR = os.path.join(_ROOT, "SSOT", "model", "schema")


@dataclass(frozen=True)
class Finding:
    """One thing that is wrong, and where."""
    object_id: str
    rule: str
    message: str
    path: str = ""

    def as_dict(self) -> dict:
        d = asdict(self)
        if not d["path"]:
            del d["path"]
        return d


Rule = Callable[[], Iterator[Finding]]
_RULES: dict[str, Rule] = {}


def rule(rule_id: str) -> Callable[[Rule], Rule]:
    """Register a conformance rule; its findings carry rule=rule_id."""
    def deco(fn: Rule) -> Rule:
        _RULES[rule_id] = fn
        return fn
    return deco


def run(rule_ids: Iterable[str] | None = None) -> list[Finding]:
    """Run the registered rules (all by default); findings, never raises."""
    out: list[Finding] = []
    for rid in (rule_ids or sorted(_RULES)):
        try:
            out.extend(_RULES[rid]())
        except Exception as exc:  # a broken rule is itself a finding
            out.append(Finding(object_id=rid, rule="rule-error", message=str(exc)))
    return out


def tally(findings: Iterable[Finding]) -> Counter:
    return Counter(f.rule for f in findings)


@rule("schema-json")
def _schema_files_parse() -> Iterator[Finding]:
    """Every JSON file under SSOT/model/schema/ parses."""
    for base, _dirs, files in os.walk(SCHEMA_DIR):
        for name in sorted(files):
            if not name.endswith(".json"):
                continue
            p = os.path.join(base, name)
            rel = os.path.relpath(p, _ROOT)
            try:
                json.load(open(p, encoding="utf-8"))
            except Exception as exc:
                yield Finding(object_id=rel, rule="schema-json", message=str(exc))


@rule("schema-version-lockstep")
def _version_lockstep() -> Iterator[Finding]:
    """ONE version: the evidence extension's definition == its schema file == the
    id scopes of the objects it is on."""
    import yaml
    from ..stix_export.exchange.objects import EVIDENCE_EXTENSION_VERSION
    ext, scopes = "extensions/dxdfir-evidence.schema.json", "identity/object-ids.yaml"
    for rel, key in ((ext, "version"), (scopes, "schema_version")):
        with open(os.path.join(SCHEMA_DIR, *rel.split("/")), encoding="utf-8") as fh:
            said = yaml.safe_load(fh).get(key)
        if str(said) != EVIDENCE_EXTENSION_VERSION:
            yield Finding(object_id=f"SSOT/model/schema/{rel}", rule="schema-version-lockstep", path=key,
                          message=f"{said!r} != EVIDENCE_EXTENSION_VERSION")


@rule("wire-regen")
def _wire_in_sync() -> Iterator[Finding]:
    """The wire schemas regenerate byte-identically."""
    from . import schema_gen
    for problem in schema_gen.check():
        rel, _, msg = problem.partition(": ")
        yield Finding(object_id=f"SSOT/model/schema/{rel}", rule="wire-regen", message=msg)


@rule("identity-object-ids")
def _identity_object_ids() -> Iterator[Finding]:
    """identity/object-ids.yaml (the R1-R5 scope table) names exactly the five
    scopes, each under a namespace of SSOT/model/spindle/namespaces.yml or the
    one made for a case."""
    import yaml
    from .. import tree
    rel = "SSOT/model/schema/identity/object-ids.yaml"
    doc = yaml.safe_load(open(os.path.join(SCHEMA_DIR, "identity", "object-ids.yaml"),
                              encoding="utf-8"))
    scopes = doc.get("scopes") or {}
    want = {"global-content", "case", "catalogue", "smo", "row"}
    if set(scopes) != want:
        yield Finding(object_id=rel, rule="identity-object-ids", path="scopes",
                      message=f"scopes {sorted(scopes)} != {sorted(want)}")
    known = {"case_ns", *tree.namespaces()}
    for name, spec in scopes.items():
        ns = (spec or {}).get("namespace")
        if ns not in known:
            yield Finding(object_id=rel, rule="identity-object-ids",
                          path=f"scopes.{name}.namespace",
                          message=f"{ns!r} is not a namespace")


@rule("wire-schemas")
def _wire_schemas() -> Iterator[Finding]:
    """Every generated wire schema is a valid 2020-12 schema whose $refs all
    resolve against the vendored OASIS set — the crawl is TRANSITIVE over
    every branch (a typo'd vendor path in any type leg is a finding), not a
    single-instance probe that only exercises one dispatch arm."""
    import jsonschema
    from ..stix_validator.wirecheck import _load_validators
    registry = _load_validators()["registry"]

    def refs_in(node) -> Iterator[str]:
        if isinstance(node, dict):
            for k, v in node.items():
                if k == "$ref" and isinstance(v, str):
                    yield v
                else:
                    yield from refs_in(v)
        elif isinstance(node, list):
            for item in node:
                yield from refs_in(item)

    for name in ("relationship.schema.json", "objects.schema.json",
                 "bundle.schema.json"):
        rel = f"SSOT/model/schema/wire/{name}"
        doc = json.load(open(os.path.join(SCHEMA_DIR, "wire", name), encoding="utf-8"))
        try:
            jsonschema.Draft202012Validator.check_schema(doc)
        except jsonschema.SchemaError as exc:
            yield Finding(object_id=rel, rule="wire-schemas",
                          message=f"not a valid 2020-12 schema: {exc.message[:160]}")
        visited: set[int] = set()
        queue = [(registry.resolver(doc["$id"]), doc)]
        while queue:
            resolver, node = queue.pop()
            if id(node) in visited:
                continue
            visited.add(id(node))
            for ref in refs_in(node):
                try:
                    resolved = resolver.lookup(ref)
                except Exception as exc:
                    yield Finding(object_id=rel, rule="wire-schemas", path=ref,
                                  message=f"unresolvable $ref: "
                                          f"{type(exc).__name__}: {exc}"[:200])
                    continue
                queue.append((resolved.resolver, resolved.contents))


@rule("x-property-registry")
def _x_property_registry() -> Iterator[Finding]:
    """The R6 standing harvest gate: the emitted surface (harvested), the
    declared EVIDENCE_PROPERTIES tuple and the generated wire overlay are ONE
    closed list — a new x_car_* emission or a stale declaration is a finding
    the moment it lands, not at the next review."""
    from ..stix_export.exchange.objects import EVIDENCE_PROPERTIES
    from .schema_gen import harvest_x_car
    harvested, declared = set(harvest_x_car()), set(EVIDENCE_PROPERTIES)
    for name in sorted(harvested - declared):
        yield Finding(object_id="SSOT/utils/stix_export/exchange/objects.py",
                      rule="x-property-registry", path=name,
                      message="emitted but not declared in EVIDENCE_PROPERTIES")
    for name in sorted(declared - harvested):
        yield Finding(object_id="SSOT/utils/stix_export/exchange/objects.py",
                      rule="x-property-registry", path=name,
                      message="declared but no longer on the emitted surface")
    wire = json.load(open(os.path.join(SCHEMA_DIR, "wire", "objects.schema.json"),
                          encoding="utf-8"))
    overlay = {k for k in wire["$defs"]["overlay"]["properties"]
               if k.startswith("x_car_")}
    if overlay != harvested:
        yield Finding(object_id="SSOT/model/schema/wire/objects.schema.json",
                      rule="x-property-registry", path="$defs.overlay",
                      message="overlay list != harvested list — regenerate")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="SSOT.utils.generator.conform",
                                 description="count-and-carry conformance: run the registered rules")
    ap.add_argument("--strict", action="store_true", help="exit 1 on any finding")
    args = ap.parse_args(argv)
    findings = run()
    for f in findings:
        print(json.dumps(f.as_dict(), ensure_ascii=False))
    counts = tally(findings)
    total = sum(counts.values())
    print(f"conform: {len(_RULES)} rules, {total} finding{'s' if total != 1 else ''}"
          + (f" {dict(sorted(counts.items()))}" if counts else ""))
    return 1 if (args.strict and findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
