"""Export the CAR source (sensor) definitions the maps imply (epic #86).

    python -m SSOT.utils.generator.gen_sources --out DIR      # export, one <source_id>.yaml per source
    python -m SSOT.utils.generator.gen_sources --check DIR    # verify an exported tree against the live maps
    python -m SSOT.utils.generator.gen_sources --write-go     # write what the Go build embeds
    python -m SSOT.utils.generator.gen_sources --check-go     # exit 1 if that file has drifted

Each file is a CAR-schema sensor document EXTENDED with end-to-end provenance
(``derived_from`` / ``extractor`` / ``input_pattern``), all derived by
introspecting :data:`SSOT.utils.generator.mappings.MAPPINGS` (decoded from the IR), the
routing table and :data:`SSOT.utils.generator.sources_model.DERIVATIONS`. Output is
deterministic (sorted keys, stable field order), so an export is idempotent.

Nothing is committed: the manifests are built from the IR on demand — every
build writes its own ``<out>/sources.yaml`` (go/internal/pipeline), the schema
generator reads them in memory (SSOT.utils.generator.schema_gen) and the tests validate
them against ``car_source_schema.yaml``. This exporter is for reading them.

The Go build cannot introspect the maps as this module does, and has no YAML
writer. ``--write-go`` gives it each source's manifest as the YAML the
pipeline writes into ``sources.yaml``, in one file it embeds
(go/internal/pipeline/source_manifests.json); ``make drift`` holds that file
in step with the maps.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import yaml

from . import sources_model

_HEADER = ("# EXPORTED by `python -m SSOT.utils.generator.gen_sources --out` — a reading copy, never committed.\n"
           "# Source: SSOT.utils.generator.mappings (coverage) + pipeline routing\n"
           "# (extractor/input_pattern). Regenerate after any map change.\n")


def _dump(doc: dict) -> str:
    """A stable, human-readable YAML rendering (keys kept in insertion order)."""
    body = yaml.safe_dump(doc, sort_keys=False, default_flow_style=False,
                          allow_unicode=True, width=100)
    return _HEADER + body


_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
GO_MANIFESTS = os.path.join(_ROOT, "go", "internal", "pipeline", "source_manifests.json")


def go_manifests() -> str:
    """What the Go build embeds (GO_MANIFESTS): each source's manifest as one
    YAML document, rendered the way pipeline._write_source_manifests renders
    it, and the problems validate_against_car_model reports."""
    doc = {"generated_by": "python -m SSOT.utils.generator.gen_sources --write-go",
           "manifests": {sid: yaml.safe_dump(d, sort_keys=False, allow_unicode=True)
                         for sid, d in sorted(sources_model.all_source_docs().items())},
           "problems": sources_model.validate_against_car_model()}
    return json.dumps(doc, indent=1) + "\n"


def _go(check: bool) -> int:
    text = go_manifests()
    rel = os.path.relpath(GO_MANIFESTS, _ROOT)
    if not check:
        with open(GO_MANIFESTS, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote", rel)
        return 0
    try:
        with open(GO_MANIFESTS, encoding="utf-8") as fh:
            current = fh.read()
    except OSError:
        current = None
    if current != text:
        print(f"{rel} has drifted from the maps: run python -m SSOT.utils.generator.gen_sources --write-go")
        return 1
    print("go source manifests OK:", rel)
    return 0


def write_all(out_dir: str) -> list[str]:
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for source_id, doc in sorted(sources_model.all_source_docs().items()):
        path = os.path.join(out_dir, f"{source_id}.yaml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(_dump(doc))
        written.append(path)
    return written


def check(out_dir: str) -> list[str]:
    """All the ways the generated tree can be wrong; [] means good."""
    problems = sources_model.verify_registry()
    problems += sources_model.validate_against_car_model()
    problems += sources_model.verify_coverage(out_dir)
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="SSOT.utils.generator.gen_sources",
                                 description=__doc__.splitlines()[0])
    ap.add_argument("--out", metavar="DIR", help="export the source manifests into DIR")
    ap.add_argument("--check", metavar="DIR",
                    help="verify a previously exported DIR against the live maps; write nothing")
    ap.add_argument("--write-go", action="store_true",
                    help="write the manifests the Go build embeds (go/internal/pipeline/source_manifests.json)")
    ap.add_argument("--check-go", action="store_true",
                    help="exit 1 if the manifests the Go build embeds have drifted from the maps")
    args = ap.parse_args(argv)
    if sum(map(bool, (args.out, args.check, args.write_go, args.check_go))) != 1:
        ap.error("exactly one of --out DIR, --check DIR, --write-go or --check-go")
    if args.write_go or args.check_go:
        return _go(check=args.check_go)

    reg = sources_model.verify_registry() + sources_model.validate_against_car_model()
    if reg:
        for p in reg:
            print(f"INVALID: {p}", file=sys.stderr)
        return 1

    if args.check:
        out_dir = os.path.abspath(args.check)
        problems = sources_model.verify_coverage(out_dir)
        if problems:
            for p in problems:
                print(f"OUT OF DATE: {p}", file=sys.stderr)
            print("run: python -m SSOT.utils.generator.gen_sources --out DIR", file=sys.stderr)
            return 1
        print(f"OK: {len(sources_model.source_ids())} sources in sync ({out_dir})")
        return 0

    out_dir = os.path.abspath(args.out)
    written = write_all(out_dir)
    print(f"wrote {len(written)} source definitions to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
