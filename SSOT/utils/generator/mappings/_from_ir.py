"""Reconstruct the Python MAPPINGS table from the Go-generated ir.json.

Go is now the source of truth for the map DATA (authored in
go/internal/authoring, serialized to ir.json by `byakugan-parse gen-ir`). The
Python side no longer HAND-MAINTAINS the maps — it decodes them from ir.json,
the exact inverse of the encoding `byakugan-parse gen-ir` writes (and that the
retired byakugan.export_ir once wrote). The predicate FUNCTIONS are Go too
(go/internal/predicates): nothing on the Python side runs a map any more.

`load_from_ir()` returns the table in the shape the hand-written Python MAPPINGS
once had, so its consumers — sources_model, spindle, sigma, the tests — read it
unchanged.
"""
from __future__ import annotations

import json
import os

# the marker envelope key + per-kind argument signatures — the mirror of
# the Go authoring layer's marker signatures (go/internal/authoring/authoring.go;
# kept in lockstep — a drift fails the tests).
_MARKER_KEY = "!"
_VARIADIC = {"first", "concat"}
_UNARY = {"basename", "ext", "lower", "domain_of", "epoch_ts", "exe_path",
          "host_label", "hex_int", "hex_str", "unescape_backslashes",
          "win_program_path", "win_program_name", "user_canon"}
# True = a (recursively decoded) source; False = a verbatim literal
_FIXED = {
    "regex1": (True, False),
    "payload": (False, False),
    "userdata": (False, False),
    "map_value": (True, False, False),
    "replace": (True, False, False),
    "at": (True, False),
    "ts_before": (True, True),
}


def _ir_path() -> str:
    """The committed ir.json. Byakugan runs from a checkout (not a distributed
    wheel — the GoDFIR-toolz image pins it by commit via BYAKUGAN_REF), so the
    default is repo-relative; $BYAKUGAN_IR overrides it for any other layout."""
    env = os.environ.get("BYAKUGAN_IR")
    if env:
        return env
    here = os.path.dirname(os.path.realpath(__file__))         # SSOT/utils/generator/mappings
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(here))))
    return os.path.join(repo, "go", "internal", "ir", "ir.json")


def _decode_src(v):
    """A resolver source: a field-name string stays a string; a marker envelope
    {"!":[kind, arg...]} becomes the (kind, arg) tuple the constructors build.
    An unknown kind or wrong arity is a corrupt/incompatible ir.json — fail loud
    rather than raise an opaque KeyError or silently truncate via zip()."""
    if not (isinstance(v, dict) and _MARKER_KEY in v):
        return v
    env = v[_MARKER_KEY]
    if not env:
        raise ValueError(f"malformed marker envelope (empty): {v!r}")
    kind, rest = env[0], env[1:]
    if kind == "const":
        if len(rest) != 1:
            raise ValueError(f"const marker takes 1 arg, got {len(rest)}: {v!r}")
        return ("const", rest[0])
    if kind in _VARIADIC:
        return (kind, tuple(_decode_src(a) for a in rest))
    if kind in _UNARY:
        if len(rest) != 1:
            raise ValueError(f"unary marker {kind!r} takes 1 arg, got {len(rest)}: {v!r}")
        return (kind, _decode_src(rest[0]))
    if kind in _FIXED:
        sig = _FIXED[kind]
        if len(rest) != len(sig):
            raise ValueError(f"marker {kind!r} takes {len(sig)} args, got {len(rest)}: {v!r}")
        return (kind, tuple(_decode_src(a) if is_src else a for is_src, a in zip(sig, rest)))
    raise ValueError(f"unknown marker kind {kind!r} in ir.json (incompatible IR?)")


def _decode_guid(g):
    if g is None:
        return None
    if g.get("none"):
        return {"none": True}
    if "spindle" in g:
        return {"spindle": g["spindle"]}
    if "marker" in g:
        return {"marker": _decode_src(g["marker"])}
    if "field" in g:
        return {"field": g["field"]}
    return {"fields": list(g["fields"])}


def _decode_leaf(leaf: dict) -> dict:
    m = {
        "object": leaf["object"],
        "action": _decode_src(leaf["action"]),
        "ts": None if leaf["ts"] is None else _decode_src(leaf["ts"]),
        "guid": _decode_guid(leaf["guid"]),
        "props": {car: _decode_src(sp) for car, sp in leaf["props"]},
        "keep": list(leaf["keep"]),
        "native_extract": {name: _decode_src(sp) for name, sp in leaf["native_extract"]},
    }
    for k in ("host", "owning_pid", "owning_guid", "parent_pid"):
        if leaf.get(k) is not None:
            m[k] = _decode_src(leaf[k])
    return m


def _decode_entry(e: dict) -> dict:
    if "variants" not in e:
        return _decode_leaf(e)
    return {
        "variants": [(pred, None if sub is None else _decode_leaf(sub))
                     for pred, sub in e["variants"]],
        "default": None if e["default"] is None else _decode_leaf(e["default"]),
    }


def load_from_ir(path: str | None = None) -> dict:
    """The full MAPPINGS table, decoded from ir.json."""
    p = path or _ir_path()
    try:
        with open(p, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError as e:
        raise FileNotFoundError(
            f"byakugan map registry: ir.json not found at {p!r}. Byakugan runs from "
            "a checkout; run from the repo (it lives at go/internal/ir/ir.json, "
            "generated by `byakugan-parse gen-ir`) or set $BYAKUGAN_IR to its path."
        ) from e
    return {k: _decode_entry(v) for k, v in doc["mappings"].items()}


# --------------------------------------------------------------------------- #
# The static sections the Python side reads back from the same IR
# --------------------------------------------------------------------------- #
_ir_cache: dict | None = None


def load_ir() -> dict:
    """The whole committed ir.json, parsed once per process."""
    global _ir_cache
    if _ir_cache is None:
        with open(_ir_path(), encoding="utf-8") as fh:
            _ir_cache = json.load(fh)
    return _ir_cache


def load_routes() -> list[tuple[str, list[str]]]:
    """The filename-pattern -> map-keys table, first match wins, exactly as
    the Go authoring layer declares it (go/internal/authoring/ir_sections.go
    `irRoutes`): one home for a routing fact, read by go/internal/pipeline."""
    return [(pattern, list(keys)) for pattern, keys in load_ir()["routes"]]


def load_evtx_maps() -> list[str]:
    """The content-routed EVTX map family (`irEvtxMaps`), in its declared order."""
    return list(load_ir()["evtx_maps"])
