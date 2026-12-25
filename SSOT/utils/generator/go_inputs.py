#!/usr/bin/env python3
"""Write the model files the Go engine embeds, in the form it can read.

    python SSOT/utils/generator/go_inputs.py          # write
    python SSOT/utils/generator/go_inputs.py --check  # exit 1 on drift

The Go engine embeds its inputs, so each one has to sit beside the Go code
that reads it. These two come from the pinned sources; what comes from the
schema and the relationship rules is written by SSOT/utils/generator/build.py.

    SSOT/model/sources/wellknown_guid_nodes.json -> go/internal/nativeids/wellknown_guid_nodes.json
    SSOT/model/sources/car/analytics/*.yaml      -> go/internal/analytics/car_analytics.json

The first is copied as it is. The second is the pinned MITRE CAR analytics, one
entry a file, each cut down to what the behaviour layer reads: the id, the
title, the ATT&CK coverage and the implementations' type and code. The engine's
module has no dependencies, so it has no YAML reader: they are written as JSON.

This script stands alone (pyyaml only): it imports nothing from the engine.
"""
from __future__ import annotations

import glob
import json
import os
import sys
from collections.abc import Iterator

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# (source, the copy the Go engine embeds)
NODES = (os.path.join("SSOT", "model", "sources", "wellknown_guid_nodes.json"),
         os.path.join("go", "internal", "nativeids", "wellknown_guid_nodes.json"))


def odd_keys(node, where: str) -> Iterator[str]:
    """The keys of a YAML document that are not text, such as an unquoted `on`,
    which YAML reads as true. JSON has only text, so json.dumps would write
    another key without a word."""
    if isinstance(node, dict):
        for k, v in node.items():
            if not isinstance(k, str):
                yield f"{where}: the key {k!r} is not a string; quote it in the YAML"
            yield from odd_keys(v, f"{where}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from odd_keys(v, f"{where}[{i}]")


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
            for problem in odd_keys(doc, os.path.basename(path)):
                raise SystemExit(problem)
            kept = {k: doc[k] for k in ("id", "title", "coverage") if k in doc}
            if "implementations" in doc:
                kept["implementations"] = [
                    {k: impl[k] for k in ("type", "code") if k in impl} if isinstance(impl, dict) else impl
                    for impl in doc["implementations"] or []]
            doc = kept
        entries.append({"file": os.path.basename(path), "doc": doc})
    return json.dumps({"generated_by": "python SSOT/utils/generator/go_inputs.py", "analytics": entries},
                      indent=1, default=str) + "\n"


def render_nodes(source: str) -> str:
    with open(os.path.join(ROOT, source), encoding="utf-8") as fh:
        return fh.read()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    check = "--check" in argv
    drifted = False
    for (source, target), render in ((NODES, render_nodes), (ANALYTICS, render_analytics)):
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
