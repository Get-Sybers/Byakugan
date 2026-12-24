#!/usr/bin/env python3
"""Write the Sigma field map the Go engine embeds.

    python SSOT/utils/generator/sigma_fields.py          # write
    python SSOT/utils/generator/sigma_fields.py --check  # exit 1 on drift

A Sigma rule names the fields of the event a tool recorded (`CommandLine`,
`Image`). The engine's own maps say which CAR column each of those lands in,
for each object, so that is how a rule's field is resolved over CAR rows. The
map is derived from the maps, never written by hand:

    go/internal/ir/ir.json (through byakugan.sigma) -> go/internal/sigma/sigma_fields.json
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from byakugan import sigma  # noqa: E402

TARGET = os.path.join("go", "internal", "sigma", "sigma_fields.json")


def render() -> str:
    doc = {"generated_by": "python SSOT/utils/generator/sigma_fields.py",
           "fields": {obj: dict(sorted(fields.items())) for obj, fields in sorted(sigma._FIELDS_BY_OBJECT.items())}}  # noqa: SLF001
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
