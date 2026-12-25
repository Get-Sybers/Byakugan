"""A row that got its guid from the identity registry, checked by hand.

The engine makes the guid (go/internal/spindle). This makes it again from what the
row itself carries, with the recipe the tools have (SSOT/utils/generator/ids.py), and
holds the row to the entry of the registry it was made by. docs/Spindle-Identity.md
says what such a row carries.
"""
from __future__ import annotations

import uuid

from SSOT.utils.generator import ids, spindle

INTRINSIC, POSITIONAL = "intrinsic", "positional"
SCOPES = (INTRINSIC, POSITIONAL)
POSITIONAL_FIELDS = spindle.registry()["positional"]["fields"]
POSITIONAL_VERSION = spindle.registry()["positional"]["version"]
NATIVE_KEY, NATIVE_SCOPE, NATIVE_REF = "spindle_key", "spindle_scope", "spindle_ref"


def _native_of(ev: dict) -> dict:
    nat = ev.get("_native") if "_native" in ev else ev.get("native")
    return nat if isinstance(nat, dict) else {}


def entry_of(ev: dict) -> dict | None:
    """The registry entry a minted row was minted under: the entry of the
    row's artefact, for its object, whose identity names and version are the
    key's — None for a positional row, an external-form row, or a key that
    matches no entry."""
    key = _native_of(ev).get(NATIVE_KEY)
    if not isinstance(key, dict):
        return None
    names = set(key) - set(ids.RESERVED_KEYS)
    version, obj, art = key.get(ids.VERSION_KEY), ev.get("car_object"), str(ev.get("source_artefact"))
    for n, e in spindle.identities().items():
        if (n == art or n.startswith(art + "/")) and e["object"] == obj \
                and set(e["identity"]) == names and e["version"] == version:
            return e
    return None


def validate_record(ev: dict) -> list[str]:
    """Every way a row fails to be a well-formed spindle; [] means it is one:
    the guid re-mints from its own native.spindle_key, the key names the row's
    object, carries the entry's version and the entry's identity names (or the
    positional fields at the positional version), the scope is in the vocabulary."""
    problems: list[str] = []
    nat = _native_of(ev)
    obj, guid = ev.get("car_object"), ev.get("guid")
    key, scope = nat.get(NATIVE_KEY), nat.get(NATIVE_SCOPE)
    if not isinstance(key, dict) or ids.OBJECT_KEY not in key:
        return [f"native.{NATIVE_KEY}: missing, or not a dict carrying {ids.OBJECT_KEY!r}"]
    if key[ids.OBJECT_KEY] != obj:
        problems.append(f"native.{NATIVE_KEY}.{ids.OBJECT_KEY} {key[ids.OBJECT_KEY]!r} != car_object {obj!r}")
    version = key.get(ids.VERSION_KEY)
    if not isinstance(version, int) or isinstance(version, bool):
        problems.append(f"native.{NATIVE_KEY}.{ids.VERSION_KEY}: missing or not an int (the identity-key version)")
    if any(not isinstance(v, str) for k, v in key.items() if k not in ids.RESERVED_KEYS):
        problems.append(f"native.{NATIVE_KEY}: every value contributes in its string rendering")
    if scope not in SCOPES:
        problems.append(f"native.{NATIVE_SCOPE} {scope!r} is not one of {list(SCOPES)}")
    ref = nat.get(NATIVE_REF)
    if not isinstance(ref, dict) or set(ref) != set(POSITIONAL_FIELDS):
        problems.append(f"native.{NATIVE_REF}: missing, or not the positional fields {POSITIONAL_FIELDS} "
                        "(the record's provenance, outside the key)")
    try:
        minted = isinstance(guid, str) and uuid.UUID(guid).version == 5
    except ValueError:
        minted = False
    if not minted:
        problems.append("guid: not a version-5 UUID string")
    elif guid != ids.guid_of(key):
        problems.append(f"guid: does not re-mint from native.{NATIVE_KEY}")
    names = set(key) - set(ids.RESERVED_KEYS)
    if scope == POSITIONAL:
        if names != set(POSITIONAL_FIELDS):
            problems.append(f"a positional key carries exactly the positional fields {POSITIONAL_FIELDS}")
        if version != POSITIONAL_VERSION:
            problems.append(f"a positional key carries the positional version {POSITIONAL_VERSION}, not {version!r}")
    if scope == INTRINSIC and entry_of(ev) is None:
        problems.append(f"native.{NATIVE_KEY} names {sorted(names)} at version {version!r} match no "
                        f"registry entry of {ev.get('source_artefact')!r} for {obj!r}")
    return problems
