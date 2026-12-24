#!/usr/bin/env python3
"""Read a directory of Sigma rules into the form the engine takes.

    python SSOT/utils/import/detections_sigma/rules.py --rules DIR [--config DIR] [--out FILE]

Sigma rules are YAML, and the engine reads no YAML. This reads every `*.yml`
under a rules directory (hayabusa's layout, or any other) and writes them as
JSON, one object a line, for `byakugan-parse sigma --rules-json`:

    {"skip_ids": [...]}             the rules hayabusa itself does not run
    {"path": "...", "doc": {...}}   one rule, as written, in path order

The first line lists the ids in hayabusa's `config/noisy_rules.txt` and
`exclude_rules.txt` (the `config` directory beside the rules, or the one
`--config` names). The engine puts those rules off unless it is told to run
the whole corpus. A file that is not YAML is passed over.

This script stands alone (pyyaml only): it imports nothing from the engine.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

import yaml


def skip_ids(rules_dir: str, config_dir: str | None = None) -> set[str]:
    """The rule ids hayabusa ships as noisy or excluded. Each line is
    `<id> # comment`; blank lines and comments are skipped."""
    cfg = config_dir or os.path.join(os.path.dirname(os.path.normpath(rules_dir)), "config")
    ids: set[str] = set()
    for name in ("noisy_rules.txt", "exclude_rules.txt"):
        try:
            with open(os.path.join(cfg, name), encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    head = line.split("#", 1)[0].strip()
                    if head:
                        ids.add(head.split()[0])
        except OSError:
            continue
    return ids


def rules(rules_dir: str):
    """(path below the directory, the rule as written) for every rule that reads."""
    for path in sorted(glob.glob(os.path.join(rules_dir, "**", "*.yml"), recursive=True)):
        try:
            with open(path, encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
        except (yaml.YAMLError, OSError):
            continue
        yield os.path.relpath(path, rules_dir), doc


def lines(rules_dir: str, config_dir: str | None = None):
    """The lines the engine takes: the skip list, then each rule."""
    yield json.dumps({"skip_ids": sorted(skip_ids(rules_dir, config_dir))})
    for path, doc in rules(rules_dir):
        yield json.dumps({"path": path, "doc": doc}, default=str)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Sigma rules as JSON lines for byakugan-parse sigma --rules-json")
    ap.add_argument("--rules", required=True, help="a Sigma rules directory (walked for *.yml)")
    ap.add_argument("--config", help="hayabusa's config directory (default: `config` beside the rules)")
    ap.add_argument("--out", help="write here (default: standard output)")
    args = ap.parse_args(argv)
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout   # noqa: SIM115
    try:
        for line in lines(args.rules, args.config):
            out.write(line + "\n")
    finally:
        if args.out:
            out.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
