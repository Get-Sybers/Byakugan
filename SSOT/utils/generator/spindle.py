"""The identity registry against the maps.

SSOT/model/spindle/spindle.yml says which fields identify the rows of each map that makes its own guids
(docs/Spindle-Identity.md). The build holds that file to the schema and to the model (identity_files.py).
What is left is that the registry and the maps fit together. The maps are written in Go, so this reads
them back from go/internal/ir/ir.json:

- every map of a Plaso source makes its guids from the registry, and no map of an event log does;
- a map names its own entry, for its own object, and the entry reads what the map emits;
- a guid that is not made here has one of the external forms, and only one;
- every entry and every form is used, but for a form that comes in with a producer's rows.

    python -m SSOT.utils.generator.spindle      # say what does not fit, and exit 1
"""
from __future__ import annotations

import functools
import os
import sys

import yaml

from .. import tree

REGISTRY = os.path.join(tree.MODEL, "spindle", "spindle.yml")
# an identity reads a field of the object, or a key of its native record
NATIVE = "native."
# the scope of every entry, as a row says it (native.spindle_scope). A row whose identity is not
# complete is `positional` instead
INTRINSIC = "intrinsic"


# --------------------------------------------------------------------------- #
# the registry
# --------------------------------------------------------------------------- #
@functools.lru_cache(maxsize=None)
def registry() -> dict:
    """The registry, as it is written."""
    with open(REGISTRY, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def identities() -> dict[str, dict]:
    return registry()["identities"]


def externals() -> dict[str, dict]:
    return registry()["external"]


def entry(name: str) -> dict:
    """The entry a map names. One that is not there is an error: a row would lose its identity."""
    try:
        return identities()[name]
    except KeyError:
        raise KeyError(f"no identity {name!r} in SSOT/model/spindle/spindle.yml") from None


# --------------------------------------------------------------------------- #
# the maps
# --------------------------------------------------------------------------- #
def _leaf_refs():
    """(map key, variant predicate | 'default' | None, leaf) for every concrete map."""
    from . import mappings
    for key in sorted(mappings.MAPPINGS):
        e = mappings.MAPPINGS[key]
        if "variants" not in e:
            yield key, None, e
            continue
        for pred, sub in e["variants"]:
            if sub:
                yield key, pred, sub
        if e.get("default"):
            yield key, "default", e["default"]


def _spindle_name(leaf: dict) -> str | None:
    guid = leaf.get("guid")
    return guid.get("spindle") if isinstance(guid, dict) else None


def _form_of(e: dict) -> dict:
    """An external form in the shape a map's leaf has it in, as the IR reader decodes it."""
    form = e["form"]
    return {"marker": ("payload", ("Payload", form["marker"]["payload"]))} if "marker" in form else form


def _leaf_form(spec: dict) -> dict:
    """A leaf's guid, when it is not made from the registry, in the same shape."""
    return {"fields": list(spec["fields"])} if "fields" in spec else spec


def _external_of(leaf: dict) -> list[str]:
    """The external forms a leaf's guid has: one, when the registry is right. Two may differ only in
    their object, which goes into the guid when it is made of several fields."""
    form = _leaf_form(leaf["guid"])
    hits = [name for name, e in externals().items() if _form_of(e) == form]
    return hits if len(hits) < 2 else [name for name in hits if externals()[name]["object"] == leaf["object"]]


def identity_of_map(key: str) -> tuple[list[str], list[str]]:
    """(entries of the registry, external forms) of a map's guids: what a source manifest says is the
    identity of its rows (sources_model)."""
    from . import mappings, sources_model
    entries, external = set(), set()
    for leaf in sources_model._leaves(mappings.MAPPINGS[key]):   # noqa: SLF001
        name = _spindle_name(leaf)
        if name is not None:
            entries.add(name)
        else:
            external |= {n for n, e in externals().items() if _form_of(e) == _leaf_form(leaf["guid"])}
    return sorted(entries), sorted(external)


def _emits(leaf: dict, source: str) -> bool:
    """Whether a leaf emits what an identity reads."""
    if source == "timestamp":
        return leaf.get("ts") is not None
    if source == "owning_pid":
        return leaf.get("owning_pid") is not None
    if source.startswith(NATIVE):
        name = source.removeprefix(NATIVE)
        return name in (leaf.get("native_extract") or {}) or name in (leaf.get("keep") or [])
    return source in (leaf.get("props") or {})


def problems() -> list[str]:
    """Where the registry and the maps do not fit together."""
    from . import sources_model
    from .mappings import _from_ir
    found: list[str] = []
    event_logs, named, used = set(_from_ir.load_evtx_maps()), set(), set()
    for key, pred, leaf in _leaf_refs():
        where, name = key + (f"[{pred}]" if pred else ""), _spindle_name(leaf)
        source = sources_model.DERIVATIONS.get(key)
        if name is None:
            if source is not None and source.tool == sources_model.PLASO_TOOL:
                found.append(f"{where}: a map of a Plaso source makes its guid from the registry")
            if not isinstance(leaf.get("guid"), dict) or leaf["guid"].get("none"):
                found.append(f"{where}: a map says how its guid is made: no row is without one")
                continue
            forms = _external_of(leaf)
            used.update(forms)
            if len(forms) != 1:
                found.append(f"{where}: its guid {leaf['guid']!r} has {len(forms)} of the registry's external forms, not one")
            continue
        if key in event_logs:
            found.append(f"{where}: a map of an event log keeps the log's own id, and makes none")
        if name not in identities():
            found.append(f"{where}: {name} is not an identity of the registry")
            continue
        named.add(name)
        if name != key and not name.startswith(key + "/"):
            found.append(f"{where}: it names {name}: an entry has the name of its map, or <map>/<variant>")
        if entry(name)["object"] != leaf["object"]:
            found.append(f"{where}: {name} is for {entry(name)['object']}, and the map makes a {leaf['object']}")
            continue
        found += [f"{where}: {name} reads {path} for its {part}, which the map does not emit"
                  for part, path in entry(name)["identity"].items() if not _emits(leaf, path)]
    found += [f"{name}: no map names this identity" for name in identities() if name not in named]
    # a memory image's offsets have the forms the derived links write (relationships.yml)
    derived = {e["guid_form"] for e in tree.relationship_rules()["derived"]["identities"].values() if "guid_form" in e}
    found += [f"external {name}: no map has a guid of this form, and it is not `carried_by` a producer"
              for name, e in externals().items()
              if name not in used and "carried_by" not in e and e["form"].get("form") not in derived]
    return found


def main() -> int:
    found = problems()
    for problem in found:
        print(f"INVALID: {problem}", file=sys.stderr)
    if not found:
        print(f"OK: {len(identities())} identities and {len(externals())} external forms fit the maps")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
