#!/usr/bin/env python3
# Ingest the well-known-GUID corpora into the committed node set
# SSOT/model/sources/wellknown_guid_nodes.json (docs/research/guid-sources.md, F1).
# Refresh-time only: engines and tests read the committed file, never the
# corpora, so a refresh is the one moment a checkout of each is needed.
#
#   python SSOT/utils/import/wellknown_guids.py --guidmapping DIR --win32json DIR
#   python SSOT/utils/import/wellknown_guids.py --guidmapping DIR --win32json DIR --check
"""Build the node set of the well-known version-1 GUIDs."""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.normpath(os.path.join(_HERE, "..", "..", ".."))
_OUT = os.path.join(_ROOT, "SSOT", "model", "sources", "wellknown_guid_nodes.json")
_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
FORMAT = 1


def _commit(path: str) -> str:
    out = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"],
                         capture_output=True, text=True, check=True)
    return out.stdout.strip()


def guidmapping_guids(root: str) -> set[str]:
    """EricZimmerman/GuidMapping: one `guid|display name` row per line."""
    path = os.path.join(root, "GuidMapping", "Resources", "GuidToName.txt")
    found: set[str] = set()
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = _GUID.search(line.split("|", 1)[0])
            if match:
                found.add(match.group(0).lower())
    return found


def _walk(node, found: set[str]) -> None:
    if isinstance(node, dict):
        guid = node.get("Guid")
        if isinstance(guid, str) and _GUID.fullmatch(guid):
            found.add(guid.lower())
        kind = node.get("Type")
        value = node.get("Value")
        if isinstance(kind, dict) and kind.get("Name") == "Guid" \
                and isinstance(value, str) and _GUID.fullmatch(value):
            found.add(value.lower())
        for child in node.values():
            _walk(child, found)
    elif isinstance(node, list):
        for child in node:
            _walk(child, found)


def win32json_guids(root: str) -> set[str]:
    """marlersoft/win32json: `Guid`-typed constants and type-attached GUIDs."""
    found: set[str] = set()
    for path in sorted(glob.glob(os.path.join(root, "api", "*.json"))):
        with open(path, encoding="utf-8-sig") as handle:
            _walk(json.load(handle), found)
    return found


def build(guidmapping: str, win32json: str) -> dict:
    sources = [
        ("EricZimmerman/GuidMapping", guidmapping, "GuidMapping/Resources/GuidToName.txt",
         guidmapping_guids(guidmapping)),
        ("marlersoft/win32json", win32json, "api/*.json", win32json_guids(win32json)),
    ]
    union: set[str] = set()
    for _name, _root, _path, guids in sources:
        union |= guids
    # the version nibble opens the third group; the node is the last 12 hex digits
    v1 = sorted(g for g in union if g[14] == "1")
    return {
        "format": FORMAT,
        "generated_by": "SSOT/utils/import/wellknown_guids.py",
        "what": "the node (last 12 hex digits) of every version-1-shaped GUID in the "
                "well-known corpora: a node listed here minted a published constant, "
                "so it is never an evidence host's hardware MAC",
        "generated_from": [
            {"repository": "https://github.com/" + name, "commit": _commit(root),
             "path": path, "licence": "MIT", "guids": len(guids)}
            for name, root, path, guids in sources
        ],
        "guids": len(union),
        "v1_guids": len(v1),
        "nodes": sorted({g[24:] for g in v1}),
    }


def render(doc: dict) -> str:
    return json.dumps(doc, indent=1) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--guidmapping", required=True, help="a checkout of EricZimmerman/GuidMapping")
    ap.add_argument("--win32json", required=True, help="a checkout of marlersoft/win32json")
    ap.add_argument("--check", action="store_true",
                    help="fail if the committed file differs from what these checkouts yield")
    args = ap.parse_args(argv)
    text = render(build(args.guidmapping, args.win32json))
    if args.check:
        with open(_OUT, encoding="utf-8") as handle:
            if handle.read() != text:
                sys.exit(f"{os.path.relpath(_OUT, _ROOT)} is stale: regenerate without --check")
        print("OK:", os.path.relpath(_OUT, _ROOT), "in sync")
        return 0
    with open(_OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    doc = json.loads(text)
    print(f"wrote {os.path.relpath(_OUT, _ROOT)}: {len(doc['nodes'])} nodes from "
          f"{doc['v1_guids']} version-1 GUIDs of {doc['guids']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
