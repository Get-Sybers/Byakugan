#!/usr/bin/env python3
"""Write the model files the Go engine embeds, in the form it can read.

    python SSOT/utils/generator/go_inputs.py          # write
    python SSOT/utils/generator/go_inputs.py --check  # exit 1 on drift

The Go engine module has no dependencies, so it has no YAML reader. Each
hand-written YAML rule file it needs is therefore written beside the Go code
that reads it, as JSON with the same content and the same key order:

    SSOT/model/relationships/relationships.yml -> go/internal/rules/relationships.json

This script stands alone (pyyaml only): it imports nothing from the engine.
"""
from __future__ import annotations

import json
import os
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# (hand-written source, the copy the Go engine embeds)
INPUTS = [
    (os.path.join("SSOT", "model", "relationships", "relationships.yml"),
     os.path.join("go", "internal", "rules", "relationships.json")),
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


def render(source: str) -> str:
    """The JSON the Go engine embeds for one YAML source."""
    with open(os.path.join(ROOT, source), encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    _check_keys(doc, source)
    return json.dumps(doc, indent=1) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    check = "--check" in argv
    drifted = False
    for source, target in INPUTS:
        text = render(source)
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
