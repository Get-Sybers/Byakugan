"""Trees described as data, for the parity vectors of the stages that read a
written tree. A recorder writes a tree from its entries, asks the Python
engine about it, and stores the entries with the answer; the Go test writes
the same tree (go/internal/treetest) and asks the Go engine.

An entry is one of:

    {"dir": path}
    {"file": path, "text": content}
    {"file": path, "hex": content as hex}     bytes that are not text
    {"link": path, "to": target}
"""
from __future__ import annotations

import json
import os

ROOT = "ROOT"   # stands for the directory a tree was written under


def write_tree(root: str, entries: list[dict]) -> None:
    for e in entries:
        path = os.path.join(root, e.get("file") or e.get("dir") or e["link"])
        if "dir" in e:
            os.makedirs(path, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if "link" in e:
            os.symlink(e["to"], path)
        elif "hex" in e:
            with open(path, "wb") as fh:
                fh.write(bytes.fromhex(e["hex"]))
        else:
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(e["text"])


def jsonl(*rows) -> str:
    """Rows as the lines of a JSONL file."""
    return "".join(json.dumps(r) + "\n" for r in rows)


def text(path: str, *rows) -> dict:
    return {"file": path, "text": jsonl(*rows)}
