"""The one resolution seam for `SSOT/model/schema/` (epic &1 phase 7 — #136).

Every READER of the schema authority goes through :func:`schema_dir`, so the
Python tools are provably gated against one schema wherever they run:

1. ``BYAKUGAN_SCHEMA_DIR`` — an explicit override (a pinned copy, a test
   fixture);
2. the repo checkout (``SSOT/model/schema``, three folders up from this file)
   — where the generators WRITE.

There is no packaged copy: the tools run from a checkout.
"""

from __future__ import annotations

import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(_HERE))), "SSOT", "model", "schema")


def schema_dir() -> str:
    """The live SSOT/model/schema directory (see module docstring for the order)."""
    override = os.environ.get("BYAKUGAN_SCHEMA_DIR")
    if override:
        if not os.path.isdir(os.path.join(override, "wire")):
            raise SystemExit(f"BYAKUGAN_SCHEMA_DIR={override!r} is not a schema "
                             "directory (missing a wire/ subdirectory)")
        return override
    if os.path.isdir(os.path.join(_REPO, "wire")):
        return _REPO
    raise SystemExit("SSOT/model/schema not found: no repo checkout, no BYAKUGAN_SCHEMA_DIR")
