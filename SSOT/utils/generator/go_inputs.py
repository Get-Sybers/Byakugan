#!/usr/bin/env python3
"""Write the model files the Go engine embeds, in the form it can read.

    python SSOT/utils/generator/go_inputs.py          # write
    python SSOT/utils/generator/go_inputs.py --check  # exit 1 on drift

The Go engine embeds its inputs, so each one has to sit beside the Go code
that reads it. The module has no dependencies, so it has no YAML reader: a
YAML file is written as JSON with the same content and the same key order.
A JSON file is copied as it is.

    SSOT/model/relationships/relationships.yml         -> go/internal/rules/relationships.json
    SSOT/model/relationships/cascade_relationships.yml -> go/internal/rules/cascade_relationships.json
    SSOT/model/sources/wellknown_guid_nodes.json                 -> go/internal/nativeids/wellknown_guid_nodes.json
    SSOT/model/sources/car/analytics/*.yaml            -> go/internal/analytics/car_analytics.json

The last is the pinned MITRE CAR analytics, one entry a file, each cut down
to what the behaviour layer reads: the id, the title, the ATT&CK coverage and
the implementations' type and code.

This script stands alone (pyyaml only): it imports nothing from the engine.
"""
from __future__ import annotations

import glob
import json
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# (source, the copy the Go engine embeds)
INPUTS = [
    (os.path.join("SSOT", "model", "relationships", "relationships.yml"),
     os.path.join("go", "internal", "rules", "relationships.json")),
    (os.path.join("SSOT", "model", "relationships", "cascade_relationships.yml"),
     os.path.join("go", "internal", "rules", "cascade_relationships.json")),
    (os.path.join("SSOT", "model", "sources", "wellknown_guid_nodes.json"),
     os.path.join("go", "internal", "nativeids", "wellknown_guid_nodes.json")),
]


def _check_keys(node, where: str) -> None:
    """JSON object keys are strings. A YAML key that is not one would be
    rewritten silently by json.dumps, so refuse it instead."""
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                raise SystemExit(f"{where}: the key {k!r} is not a string; quote it in the YAML")
            _check_keys(v, f"{where}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            _check_keys(v, f"{where}[{i}]")


ANALYTICS = (os.path.join("SSOT", "model", "sources", "car", "analytics"),
             os.path.join("go", "internal", "analytics", "car_analytics.json"))


def render_analytics(source: str) -> str:
    """The pinned CAR analytics as the Go engine embeds them."""
    files = sorted(glob.glob(os.path.join(ROOT, source, "*.yaml")))
    if not files:
        raise SystemExit("car analytics submodule not checked out — run: "
                         "git submodule update --init --recursive SSOT/model/sources/car")
    entries = []
    for path in files:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        if isinstance(doc, dict):
            _check_keys(doc, os.path.basename(path))
            kept = {k: doc[k] for k in ("id", "title", "coverage") if k in doc}
            if "implementations" in doc:
                kept["implementations"] = [
                    {k: impl[k] for k in ("type", "code") if k in impl} if isinstance(impl, dict) else impl
                    for impl in doc["implementations"] or []]
            doc = kept
        entries.append({"file": os.path.basename(path), "doc": doc})
    return json.dumps({"generated_by": "python SSOT/utils/generator/go_inputs.py", "analytics": entries},
                      indent=1, default=str) + "\n"


def render(source: str) -> str:
    """What the Go engine embeds for one source."""
    with open(os.path.join(ROOT, source), encoding="utf-8") as fh:
        if source.endswith(".json"):
            return fh.read()
        doc = yaml.safe_load(fh)
    _check_keys(doc, source)
    return json.dumps(doc, indent=1) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    check = "--check" in argv
    drifted = False
    for source, target in [*INPUTS, ANALYTICS]:
        text = render_analytics(source) if (source, target) == ANALYTICS else render(source)
        path = os.path.join(ROOT, target)
        if check:
            try:
                with open(path, encoding="utf-8") as fh:
                    current = fh.read()
            except OSError:
                current = None
            if current != text:
                print(f"{target} has drifted from {source}: run python SSOT/utils/generator/go_inputs.py")
                drifted = True
            else:
                print(f"go input OK: {target}")
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("wrote", target)
    return 1 if drifted else 0


if __name__ == "__main__":
    raise SystemExit(main())
