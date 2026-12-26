"""The recipe that every made id comes from: the uuid5 of the canonical JSON of what the id is made of, as STIX 2.1
(section 2.9) does it. docs/Spindle-Identity.md has it, and what is in a row's identity key and why. The engine's own is
go/internal/ids.
"""
from __future__ import annotations

import json
import uuid

from .. import tree

# the namespaces are the model's: SSOT/model/spindle/namespaces.yml
STIX_NS, CAR_NS, SPINDLE_NS = map(tree.namespace, ("STIX_NS", "CAR_NS", "SPINDLE_NS"))

# what an identity key says besides its fields: the CAR object, and the version of the registry's entry
OBJECT_KEY, VERSION_KEY = "_obj", "_v"
RESERVED_KEYS = (OBJECT_KEY, VERSION_KEY)
# how a value is written in it: as text, unless its field asks for JSON
RENDER_STR, RENDER_JSON = "str", "json"
RENDERINGS = (RENDER_STR, RENDER_JSON)


def canonical_json(props: dict) -> str:
    """Sorted keys, no white space, UTF-8: RFC 8785, for the texts that an id is made of."""
    return json.dumps(props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def render(value, mode: str = RENDER_STR) -> str:
    """A value as it is in a key. As text, 843 and "843" are the same, which two parsers may write for one file
    reference; as JSON they are not. A list or an object is its canonical JSON either way."""
    if mode == RENDER_JSON:
        return canonical_json(list(value) if isinstance(value, tuple) else value)
    if mode != RENDER_STR:
        raise ValueError(f"unknown rendering {mode!r}: one of {RENDERINGS}")
    if isinstance(value, (list, tuple, dict)):
        return canonical_json(list(value) if isinstance(value, tuple) else value)
    return str(value)


def guid_of(key: dict) -> str:
    """The guid of an identity key, as a row has it at native.spindle_key."""
    return str(uuid.uuid5(SPINDLE_NS, canonical_json(key)))


def mint(obj: str, identity: dict, version: int, normalize: dict | None = None) -> tuple[str, dict]:
    """(guid, key) of an object's identity values, by their names in the registry's entry. `normalize` names those
    written as JSON. None may be missing: a row whose identity is not complete gets its place in its source instead."""
    key = {OBJECT_KEY: obj, VERSION_KEY: int(version)}
    modes = normalize or {}
    for name, value in identity.items():
        if name in RESERVED_KEYS:
            raise ValueError(f"identity name {name!r} is reserved")
        if value is None:
            raise ValueError(f"spindle identity {name!r} is missing for {obj!r}")
        key[name] = render(value, modes.get(name, RENDER_STR))
    return guid_of(key), key
