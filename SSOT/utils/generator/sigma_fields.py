#!/usr/bin/env python3
"""Write the Sigma field map the Go engine embeds.

    python SSOT/utils/generator/sigma_fields.py          # write
    python SSOT/utils/generator/sigma_fields.py --check  # exit 1 on drift

A Sigma rule names the fields of the event a tool recorded (`CommandLine`,
`Image`). The engine's own maps say which CAR column each of those lands in,
for each object, so that is how a rule's field is resolved over CAR rows. The
map is derived from the maps, never written by hand:

    go/internal/ir/ir.json (the maps, read back by SSOT.utils.generator.mappings) -> go/internal/sigma/sigma_fields.json

A field like `ProcessId` lands in `pid` on a process event but in
`owning_pid` or `src_pid` elsewhere, so the map is kept by CAR object: the
rule's logsource names the object and that settles it.
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from SSOT.utils.generator.mappings import MAPPINGS  # noqa: E402

TARGET = os.path.join("go", "internal", "sigma", "sigma_fields.json")


def _marker_fields(marker):
    """The source event field name(s) a map's marker reads (recursively
    through first/basename/map_value/… wrappers). A bare string is a System
    field name; anything else contributes nothing."""
    if isinstance(marker, str):
        yield marker
        return
    if not isinstance(marker, tuple) or not marker:
        return
    tag = marker[0]
    arg = marker[1] if len(marker) > 1 else None
    if tag in ("payload", "userdata"):
        yield arg[1]                                  # (field, key) -> the key
    elif tag == "const":
        return
    elif tag == "first" or tag == "concat":
        for sub in arg or ():
            yield from _marker_fields(sub)
    elif tag == "map_value" or tag == "regex1":
        yield from _marker_fields(arg[0])
    else:                                             # basename/ext/lower/domain_of/exe_path/host_label/…
        yield from _marker_fields(arg)


def fields_by_object() -> dict[str, dict[str, list[str]]]:
    """{CAR object: {Sigma/source field: [CAR columns]}} from every artefact map."""
    out: dict[str, dict[str, set]] = {}
    for entry in MAPPINGS.values():
        variants = entry["variants"] if isinstance(entry.get("variants"), list) else [(None, entry)]
        for item in variants:
            v = item[1] if isinstance(item, tuple) else item
            if not isinstance(v, dict):
                continue
            obj = v.get("object")
            if not obj:
                continue
            table = out.setdefault(obj, {})
            for car_col, marker in (v.get("props") or {}).items():
                for field in _marker_fields(marker):
                    table.setdefault(field, set()).add(car_col)
    return {obj: {f: sorted(cols) for f, cols in fields.items()} for obj, fields in out.items()}


def render() -> str:
    doc = {"generated_by": "python SSOT/utils/generator/sigma_fields.py",
           "fields": {obj: dict(sorted(fields.items())) for obj, fields in sorted(fields_by_object().items())}}
    return json.dumps(doc, indent=1) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    text, path = render(), os.path.join(ROOT, TARGET)
    if "--check" in argv:
        try:
            with open(path, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != text:
            print(f"{TARGET} has drifted from the maps: run python SSOT/utils/generator/sigma_fields.py")
            return 1
        print(f"go input OK: {TARGET}")
        return 0
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", TARGET)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
