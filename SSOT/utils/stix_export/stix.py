"""A STIX 2.1 bundle of a built tree.

It is made from what the tree holds and from nothing else: the rows of the objects
(car_<object>.jsonl), the relationships (car_relationships.jsonl) and the nodes no
record shows (car_inferred.jsonl), and, from the engine, the content that the rows
share and the analytics that they match.

Where each column goes is written in the schema (`stix_path`), and this makes the
objects by what is generated from there (stix/car_projection.json). What is here is
what a type asks for besides its columns, how an id is made, and how the parts of a
bundle hang together: SSOT/model/stix/README.md describes them.

    python -m SSOT.utils.stix_export.stix export <car-dir> [--out FILE] [--case ID]
"""
from __future__ import annotations

import argparse
import functools
import glob
import json
import os
import re
import sys
import uuid
from collections import Counter, defaultdict

# the built tree and the published model, and what only the engine computes
# (content entities, the analytics, behaviour hits), asked of its binary
from .. import tree
# the ATT&CK airway: techniques are REFERENCED by MITRE's authoritative
# attack-pattern ids (revoked-by substitution included), never minted here
from .exchange.attack_index import load_attack_index
# the CAR evidence extension (contract v6): the definition object every bundle
# carries, its id for the per-object `extensions` entries, and the closed
# top-level property list
from .exchange.objects import EVIDENCE_EXTENSION_ID, EVIDENCE_EXTENSION_OBJECTS, evidence_extension_definition

_parse_ts = tree.parse_ts  # the one tolerant ISO-8601 parser

# The id recipe: a namespace of the model's (SSOT/model/spindle/namespaces.yml) and
# canonical JSON. The engine mints the CAR row identity the same way (go/internal/ids).
# STIX_NS is the one STIX 2.1 §2.9 gives, for an SCO whose id the spec determines; a
# case's ids hang off CAR_NS (case_ns = uuid5(CAR_NS, "case|<case>")).
STIX_NS, CAR_NS = tree.namespace("STIX_NS"), tree.namespace("CAR_NS")


def canonical_json(props: dict) -> str:
    """The ID-contributing properties as §2.9 canonical JSON (sorted keys, no
    whitespace, UTF-8): RFC 8785 for the string values this export contributes."""
    return json.dumps(props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


SPEC = "2.1"
EPOCH = "1970-01-01T00:00:00.000Z"
# The producer identity is a wire-format constant: seed and name only move
# with a major version, because a re-export must stay byte-identical.
PRODUCER = {"type": "identity", "spec_version": SPEC,
            "id": f"identity--{uuid.uuid5(CAR_NS, 'identity|byakugan')}",
            "created": EPOCH, "modified": "2026-09-30T00:00:00.000Z", "name": "Byakugan",
            "identity_class": "system",
            "contact_information": "https://github.com/Get-Sybers/Byakugan",
            "description": "the materialised MITRE CAR tree, projected to STIX 2.1 at export"}

# The pinned CAR corpus (SSOT/model/sources/car): the catalogue objects' `modified`
# derives from the pin so a corpus update always moves `modified` (BP §3.1 —
# never two contents under one id+modified). Bump both with the submodule pin.
CAR_CORPUS = {"commit": "1b922fe1527d956e222a99473472e594f10f610b",
              "modified": "2025-05-16T14:27:55.000Z"}


def catalogue_modified(index) -> str:
    """Catalogue content derives from TWO pins — the CAR corpus and the
    ATT&CK index (kill_chain_phases and the indicates targets read the index)
    — so `modified` is the LATER of the two: regenerating either pin always
    moves it, closing the BP §3.1 same-id/same-modified hazard for both
    (Ratification F8; conformance follow-up R3)."""
    return max(CAR_CORPUS["modified"], getattr(index, "modified", None) or "")
# Retired analytics emit a `revoked: true` tombstone for one contract version
# before disappearing: analytic id -> {"date": ISO, "name": ..., "pattern": ...}.
RETIRED_ANALYTICS: dict[str, dict] = {}

# STIX 2.1 §2.9: when `hashes` contributes to an id ONE hash is used, chosen in this order
HASH_PREFERENCE = ("MD5", "SHA-1", "SHA-256", "SHA-512")
_ALGO_BY_NODE_PREFIX = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}   # derive's node_id prefixes
_NODE_PREFIX_BY_ALGO = {a: p for p, a in _ALGO_BY_NODE_PREFIX.items()}
_MISSING = (None, "")
# the types of object that this makes, or the exchange, and that the schema gives no row and no column
MADE = ("directory", "extension-definition", "identity", "indicator", "sighting", "x-car-record")
# a relationship row that names no class is one the build declared
DECLARED = "declared"
# bundle ordering: identity, the extension definition, SCOs (default 1),
# observations, inferred nodes, SROs, then the BEHAVIOUR layer — the detection
# catalogue (indicator) and the behaviour timeline (sighting). ATT&CK
# attack-patterns are referenced (the airway), never bundle members.
_ORDER = {"identity": 0, "observed-data": 2,
          "x-car-inferred-node": 3, "relationship": 4, "indicator": 6, "sighting": 7}  # SCOs: 1
# (the extension-definition is prepended in bundle() beside the producer, never sorted)


# --------------------------------------------------------------------------- #
# Ids (the namespaces and canonical_json come from ids.py)
# --------------------------------------------------------------------------- #
def global_id(sco_type: str, contributing: dict) -> str:
    """A spec-deterministic GLOBAL SCO id (STIX 2.1 §2.9)."""
    return f"{sco_type}--{uuid.uuid5(STIX_NS, canonical_json(contributing))}"


def case_namespace(case: str) -> uuid.UUID:
    return uuid.uuid5(CAR_NS, f"case|{case}")


# The catalogue namespace (contract v6, id rule R3): global SDO/SRO catalogue
# content — the indicator per analytic and its `indicates` SROs — mints under a
# producer-owned uuid5 tree, never under the §2.9 SCO namespace.
CATALOGUE_NS = tree.namespace("CATALOGUE_NS")


def catalogue_id(obj_type: str, *parts) -> str:
    key = "|".join(str(p) for p in parts)
    return f"{obj_type}--{uuid.uuid5(CATALOGUE_NS, f'{obj_type}|{key}')}"


# --------------------------------------------------------------------------- #
# The behaviour layer catalogue — GLOBAL, catalogue-keyed, case-independent.
# One indicator per runnable CAR analytic and the `indicates` SROs to the
# MITRE-authoritative attack-patterns each covers (the airway: referenced,
# never minted); the same detection is the same object in every case
# (created EPOCH, modified from the CAR corpus pin).
# --------------------------------------------------------------------------- #
def _indicator_obj(an, index) -> dict:
    ind_id = catalogue_id("indicator", an.id)
    pattern = an.pseudocode if getattr(an, "pseudocode", None) else an.id
    tactic_ids = [ta for cov in (an.coverage or []) for ta in (cov.tactics or [])]
    return {"type": "indicator", "spec_version": SPEC, "id": ind_id,
            "created": EPOCH, "modified": catalogue_modified(index),
            "created_by_ref": PRODUCER["id"],
            "name": an.title, "pattern_type": "car",         # the CAR analytic IS the pattern
            "pattern": pattern.strip() if isinstance(pattern, str) else pattern,
            "valid_from": EPOCH,
            "indicator_types": ["malicious-activity"],
            "kill_chain_phases": index.phases(_coverage_ids(an.coverage), tactic_ids),
            "external_references": [{"source_name": "mitre-car", "external_id": an.id,
                                     "url": "https://car.mitre.org/analytics/" + an.id}],
            "x_car_analytic": an.id, "x_car_car_object": getattr(an, "car_object", None),
            "x_car_car_action": getattr(an, "car_action", None)}


def _tombstone_obj(an_id: str, meta: dict) -> dict:
    """A retired analytic's revoked indicator (BP §3.1): same catalogue id,
    `modified` the retirement date, emitted for one contract version."""
    return {"type": "indicator", "spec_version": SPEC, "id": catalogue_id("indicator", an_id),
            "created": EPOCH, "modified": meta["date"], "created_by_ref": PRODUCER["id"],
            "revoked": True, "name": meta.get("name") or an_id, "pattern_type": "car",
            "pattern": meta.get("pattern") or an_id, "valid_from": EPOCH,
            "x_car_analytic": an_id}


def _coverage_ids(coverage) -> list:
    """The ATT&CK ids of a coverage list — each technique and each subtechnique,
    de-duplicated, order-stable."""
    out = []
    for cov in coverage or []:
        for tid in [cov.technique] + list(cov.subtechniques or []):
            if tid and tid not in out:
                out.append(tid)
    return out


def behaviour_catalogue(analytics_list) -> dict:
    """The GLOBAL behaviour catalogue built from every RUNNABLE CAR analytic —
    case-independent so a detection is the same object everywhere:
      indicators: {analytic id -> indicator SDO}
      covers:     {analytic id -> [(att&ck id, MITRE attack-pattern id | None)]}
    Techniques resolve through the pinned ATT&CK index (the airway) to MITRE's
    authoritative attack-pattern ids, revoked-by substitution included; an id
    the index cannot resolve carries None (tallied at projection time)."""
    index = load_attack_index()
    covers: dict[str, list] = {}
    indicators: dict[str, dict] = {}
    for an in analytics_list or []:
        if not getattr(an, "runnable", False) or not an.coverage:
            continue
        resolved = []
        for tid in _coverage_ids(an.coverage):
            r = index.resolve(tid)
            resolved.append((tid, r.technique.id if r is not None else None))
        covers[an.id] = resolved
        indicators[an.id] = _indicator_obj(an, index)
    return {"indicators": indicators, "covers": covers,
            "modified": catalogue_modified(index)}


def _load_runnable_analytics() -> list:
    """The pinned CAR analytics as the engine compiled them, or [] when its
    binary is not there (the behaviour layer is additive)."""
    try:
        return list(tree.analytics_catalogue())
    except SystemExit:
        return []


class _NoKey:
    """The row key of a guid-less row: nothing may be keyed off it."""


_NO_KEY = _NoKey()


def case_id(ns: uuid.UUID, obj_type: str, *parts) -> str | None:
    """A CASE-SCOPED id: UUIDv5 under the case namespace over the typed key —
    None when a part is the no-key of a guid-less row (an id is never derived
    from a row's position in the export; such an object is not minted)."""
    if any(p is _NO_KEY for p in parts):
        return None
    key = "|".join("" if p is None else str(p) for p in parts)
    return f"{obj_type}--{uuid.uuid5(ns, f'{obj_type}|{key}')}"


def content_hash(hashes: dict) -> tuple[str, str] | None:
    """The ONE hash §2.9 contributes to a file id: the first present in
    HASH_PREFERENCE, else the lexicographically first algorithm."""
    for algo in HASH_PREFERENCE:
        if algo in hashes:
            return algo, hashes[algo]
    if hashes:
        algo = sorted(hashes)[0]
        return algo, hashes[algo]
    return None


def content_file_id(hashes: dict) -> str | None:
    k = content_hash(hashes)
    return global_id("file", {"hashes": {k[0]: k[1]}}) if k else None


def stix_ts(value) -> str | None:
    """A CAR timestamp as a STIX timestamp (UTC, millisecond precision), or None."""
    return _stamp(str(value)) if value else None


@functools.lru_cache(maxsize=1024)
def _stamp(text: str) -> str | None:
    dt = _parse_ts(text)
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _basename(path) -> str | None:
    s = str(path).rstrip("/\\")
    return re.split(r"[\\/]", s)[-1] or None if s else None


def _dirname(path) -> str | None:
    s = str(path).rstrip("/\\")
    m = re.match(r"^(.*)[\\/][^\\/]+$", s)
    if not m:
        return None
    return m.group(1) or ("/" if s.startswith("/") else None)


def _clean(o: dict) -> dict:
    return {k: v for k, v in o.items() if v not in (None, "", [], {})}


def _fill(cur: dict, new: dict, root: dict, prefix: str = "") -> None:
    """The additive superset fill at the STIX layer: every property `cur` lacks
    is filled, a list is unioned, a disagreeing scalar is kept under
    x_car_conflicts on the object — never overwritten, never nulled."""
    for k, v in new.items():
        if k in ("id", "type", "spec_version") or v in (None, "", [], {}):
            continue
        have = cur.get(k)
        if have in (None, "", [], {}):
            cur[k] = v
        elif isinstance(have, list) and isinstance(v, list):
            for x in v:
                if x not in have:
                    have.append(x)
        elif isinstance(have, dict) and isinstance(v, dict) and k != "x_car_conflicts":
            _fill(have, v, root, prefix + k + ".")
        elif have != v:
            alts = root.setdefault("x_car_conflicts", {}).setdefault(prefix + k, [])
            if v not in alts:
                alts.append(v)


@functools.lru_cache(maxsize=None)
def _projection() -> dict:
    """What the rows become (stix/car_projection.json, generated from the schema), made ready to go through for
    each row: a path is a tuple, a form is the form itself, `native` is where an event has it, and `lists` are the
    properties with places."""
    def ready(node):
        if isinstance(node, list):
            return [ready(item) for item in node]
        if not isinstance(node, dict):
            return node
        out = {key: ready(value) for key, value in node.items()}
        if "to" in out:
            out.update({"to": tuple(out["to"]), "from": "_native" if out["from"] == "native" else out["from"]})
        if "form" in out:
            out["form"] = tree.forms()[out["form"]]
        if "fields" in out:
            out["lists"] = {f["to"][0] for f in out["fields"] if len(f["to"]) > 1 and isinstance(f["to"][1], int)}
        return out

    doc = ready(tree.stix_projection())
    for spec in doc["objects"].values():
        # the objects of an observation in their order: what the row is about, then those it names. The process
        # that owns the row comes after them, and after the row's record if it has one
        spec["owner"] = spec["others"].pop("owning_guid", None)
        spec["parts"] = ([(None, spec["own"])] if "own" in spec else []) + list(spec["others"].items())
        spec["seen"] = {"fields": doc["observation"] + spec.get("observation", []), "lists": ()}
    return doc


def written(v, field: dict):
    """A column's value as it is written where it goes, None when it cannot be that. A row has it in the form of
    its column already, unless an older engine wrote the row."""
    if "form" in field and (v := tree.as_written(field["form"], v)) is None:
        return None
    kind = field["as"]
    if kind == "integer":
        return tree.to_int(v)                    # hex-tolerant, as the engine reads a process id
    if kind == "timestamp":
        return stix_ts(v)
    if kind == "value":                          # a word of a closed set, as the standard has it
        return field["values"].get(str(v))
    if kind == "word":                           # one of a closed set of the standard's
        return v if v in field["words"] else None
    if kind == "texts":
        return [str(v)]
    if kind == "text":
        text = str(v)
        if "starts" in field:                    # a path whose first part is a word of a closed set
            first, slash, rest = text.partition("\\")
            text = field["starts"].get(first, first) + slash + rest
        return text
    return v


_ADDRESS = {"read_as": "address"}                # whether a value is one, whatever its form


def type_of(types: str | list[str], value) -> str:
    """The type of an object, where its value decides: an address of either kind, or the name of a host."""
    if isinstance(types, str):
        return types
    address = tree.as_written(_ADDRESS, value)
    return types[-1] if address is None else types[":" in address]


def _put_at(o: dict, path, value) -> None:
    for step in path[:-1]:
        o = o.setdefault(step, {})
    o[path[-1]] = value


def _filled(row: dict, spec: dict) -> tuple[dict, dict]:
    """What a row says of one object: its properties, and the field that gave each. A property that a field
    has filled is taken. An extension without what the standard asks of it is left out."""
    said: dict[tuple, tuple] = {}
    for field in spec["fields"]:
        v = row.get(field["from"])
        if v not in _MISSING and field["to"] not in said and (v := written(v, field)) is not None:
            said[field["to"]] = (field, v)
    for name, needed in spec.get("needs", {}).items():
        if not all(("extensions", name, prop) in said for prop in needed):
            said = {path: got for path, got in said.items() if path[:2] != ("extensions", name)}
    o: dict = {}
    for path, (_, v) in said.items():
        _put_at(o, path, v)
    for name in spec["lists"]:                   # places in a list: `protocols[0]`
        if name in o:
            o[name] = [o[name][place] for place in sorted(o[name])]
    return o, {path: field for path, (field, _) in said.items()}


def _fields(spec: dict):
    """The fields of an object and of what it refers to."""
    yield from spec["fields"]
    for part in spec.get("refs", {}).values():
        yield from _fields(part)


# What another export needs to read a row as this one does: by where the schema puts each column.
def thing(obj: str) -> dict:
    """The part of the projection for the thing that a row of an object is about, with what it refers to under
    `refs`. {} for an object whose rows are about no thing of their own."""
    return _spec(obj).get("own", {})


def said(row: dict, part: dict) -> dict:
    """What a row says of one object, in the properties that the object has in STIX."""
    return _filled(row, part)[0]


def columns(part: dict) -> list[str]:
    """The columns that an object, and what it refers to, is made from."""
    return list(dict.fromkeys(field["from"] for field in _fields(part)))


class _Ctx:
    def __init__(self, ev: dict, spec: dict):
        self.host = ev.get("source_host")
        self.obj = ev["car_object"]
        self.action = ev.get("car_action")
        self.guid = None if ev.get("guid") in _MISSING else ev["guid"]
        # what a row-keyed SCO is keyed by: the guid itself — never the row's
        # position in the export (that would change with every re-export and
        # name nothing in the stores); a guid-less row keys nothing off itself
        self.key = self.guid if self.guid is not None else _NO_KEY
        self.owning_guid = ev.get("owning_guid")
        self.ts = stix_ts(ev.get("timestamp"))
        self.times = spec.get("times", {})


def _split(v) -> list[str]:
    """The values of a column that holds several: a list, a list written as JSON text, or a text with a comma
    or a semicolon between them."""
    if isinstance(v, str) and v.startswith("["):
        try:
            v = json.loads(v)
        except ValueError:
            pass
    items = v if isinstance(v, (list, tuple)) else [v]
    return [s.strip() for x in items if x not in _MISSING for s in re.split(r"[;,]", str(x)) if s.strip()]


def _key(kind: str, o: dict, c: _Ctx, own: bool, row: tuple) -> tuple | dict | None:
    """What says which object of its type an object is: a tuple for one of this case, whose id is made from it
    and the host, or, where the standard makes the same id for everybody, the properties it makes it from.
    None when nothing in the row says it. `row` is what an object is known by when only its row says it."""
    if kind == "process":
        if "x_car_entity_id" in o:
            return (o["x_car_entity_id"],)
        service = o.get("extensions", {}).get("windows-service-ext", {}).get("service_name")
        return None if not own else ("service", service) if service else ("row", *row)
    if kind == "file":
        if "x_car_path" in o:
            return ("path", o["x_car_path"])
        return ("name", o["name"]) if "name" in o else ("row", *row) if "hashes" in o or own and o else None
    if kind == "user-account":
        if "user_id" in o and (sid := tree.identified("sid", o["user_id"])) is not None:
            return {"user_id": sid}
        return ("id", o["user_id"]) if "user_id" in o else ("name", o["account_login"]) if "account_login" in o else None
    if kind == "windows-registry-key":
        return ("key", o["key"]) if "key" in o else ("row", *row)
    if kind == "network-traffic":
        return row
    if kind in ("email-message", "x-car-thread"):
        return (c.key,)
    value = o.get("value", "").strip()
    return {"value": value} if value else None


def _sure(word: str) -> int:
    """How sure a relationship is, by the word for it: from 0 to 100 in STIX."""
    return _filled({"confidence": word}, _projection()["rows"]["relationships"])[0]["confidence"]


def _spec(obj) -> dict:
    """What the rows of an object become."""
    return _projection()["objects"].get(obj, {})


# --------------------------------------------------------------------------- #
# The projection
# --------------------------------------------------------------------------- #
class Projection:
    # catalogue versioning default; behaviour() refines it from the catalogue
    # it is handed (catalogue_modified — both pins folded in, R3/F8)
    _catalogue_modified = CAR_CORPUS["modified"]

    def __init__(self, case: str, as_of: str):
        self.case, self.ns, self.as_of = case, case_namespace(case), as_of
        self.objs: dict[str, dict] = {}
        self.primary: dict[tuple, str] = {}         # (host, object, guid) -> the row's entity SCO
        self.obs: dict[tuple, str] = {}             # (host, object, guid) -> the row's observed-data
        self.obs_by_guid: dict[tuple, list] = defaultdict(list)
        self.node_content: dict[str, str] = {}      # superset content node_id -> the global SCO id
        self.pure_ids: set[str] = set()             # §2.9 global SCOs: no x_car_*, no extension entry
        self.record_refs: dict[tuple, list] = defaultdict(list)
        self.stats: Counter = Counter()
        self._refs: list[str] = []
        self._roles: dict[str, list] = {}
        self._used: set[str] = set()                # the row's columns that a property took

    # -- registry ------------------------------------------------------------
    def _put(self, o: dict) -> str | None:
        if o.get("id") is None:
            return None                              # keyed off a guid-less row: not minted
        o = _clean(o)
        # the evidence extension (contract v6): an x-car-* object declares its
        # new-sco/new-sdo entry; any object carrying x_car_* properties declares
        # the toplevel-property-extension entry. Global content SCOs carry
        # neither (pure — `extensions` contributes to the §2.9 file id).
        ext_type = EVIDENCE_EXTENSION_OBJECTS.get(o["type"]) \
            or ("toplevel-property-extension"
                if any(k.startswith("x_car_") for k in o) else None)
        if ext_type is not None:
            o.setdefault("extensions", {}) \
             .setdefault(EVIDENCE_EXTENSION_ID, {"extension_type": ext_type})
        cur = self.objs.get(o["id"])
        if cur is None:
            self.objs[o["id"]] = o
        else:
            _fill(cur, o, cur)
        return o["id"]

    def ref(self, sco_id: str | None, role: str | None) -> None:
        if not sco_id:
            return
        if sco_id not in self._refs:
            self._refs.append(sco_id)
        if role:
            roles = self._roles.setdefault(sco_id, [])
            if role not in roles:
                roles.append(role)

    # -- an object of a row's observation --------------------------------------
    def _object(self, ev: dict, c: _Ctx, spec: dict, role: str | None = None, own: bool = False,
                row: tuple = ()) -> str | None:
        """One object, after what it refers to: its id. None when the row does not say which object it is, or not
        what the standard asks of one, and then no column of it is used."""
        o, landed = _filled(ev, spec)
        kind = type_of(spec["type"], o.get("value", ""))
        key = _key(kind, o, c, own, row)
        if key is None:
            return None
        everywhere = isinstance(key, dict)
        oid = global_id(kind, key) if everywhere else case_id(self.ns, kind, c.host, *key)
        o.update(key if everywhere else {"x_car_source_host": c.host})
        for ref, part in spec.get("refs", {}).items():
            if part.get("each"):                 # one for each value of the column
                columns = [field["from"] for field in part["fields"]]
                o[ref] = [self._value_sco(part["type"], v, column) for column in columns for v in _split(ev.get(column))]
                self._used.update(columns)
                continue
            o[ref] = self._object(ev, c, part, row=(kind, *key))
            for field in _fields(part) if o[ref] is None else ():
                if "else" in field and ev.get(field["from"]) not in _MISSING and (v := written(ev[field["from"]], field)) is not None:
                    _put_at(o, field["else"], v)
                    self._used.add(field["from"])
        self._finish(kind, o, c, everywhere)
        if "one_of" in spec and all(o.get(name) is None for name in spec["one_of"]):
            return None
        self._used.update(field["from"] for field in landed.values())
        if own and c.action in c.times:
            o.setdefault(c.times[c.action], c.ts)
        self._put({"type": kind, "spec_version": SPEC, "id": oid, **o})
        if kind == "process" and "x_car_entity_id" in o:
            self.primary.setdefault((c.host, "process", o["x_car_entity_id"]), oid)
        if kind == "user-account" and everywhere:
            self.pure_ids.add(oid)
        self.ref(oid, role or next((field["role"] for field in landed.values() if "role" in field), None))
        return oid

    def _finish(self, kind: str, o: dict, c: _Ctx, everywhere: bool) -> None:
        """What an object of a type has besides its columns: what the standard asks for, or what they imply."""
        if kind == "file":
            path = o.get("x_car_path")
            if path is not None:
                o["x_car_path"] = path = str(path)
                o.setdefault("name", _basename(path))
                folder = _dirname(path)
                if folder:
                    o["parent_directory_ref"] = self.directory(c.host, folder)
            if "hashes" in o:
                o["x_car_content_ref"] = self.content_ref(o["hashes"])
        elif kind == "process":
            if "x_car_entity_id" in o:
                o["x_car_entity_id"] = str(o["x_car_entity_id"])
            else:                                # a service, for which STIX has no object of its own
                o["x_car_object"] = c.obj
        elif kind == "user-account" and everywhere:
            # one object for everybody, and `account_login` would count in its id
            o["display_name"] = o.pop("account_login", None)
        elif kind == "network-traffic":
            o["x_car_object"] = c.obj
            # a protocol is required: an HTTP request has two, and of another connection "ip" is sure
            said = o.get("protocols", [])
            o["protocols"] = ["tcp", *(said or ["http"])] if c.obj == "http" else said or ["ip"]
            if o.get("end"):
                o["is_active"] = False
        elif kind == "email-message":
            o["is_multipart"] = False

    def _value_sco(self, sco_type: str, value: str, role: str) -> str:
        """The object of a value, one of several in a column."""
        sid = global_id(sco_type, {"value": value})
        self._put({"type": sco_type, "spec_version": SPEC, "id": sid, "value": value})
        self.ref(sid, role)
        return sid

    def content_ref(self, hashes: dict) -> str | None:
        """The global content file the row's hashes belong to — the superset
        node group when the content pass saw them, else the spec id of the row's own."""
        for algo, v in hashes.items():
            nid = f"{_NODE_PREFIX_BY_ALGO.get(algo, algo.lower())}:{v}"
            if nid in self.node_content:
                return self.node_content[nid]
        return content_file_id(hashes)

    def directory(self, host, path) -> str:
        # a value SCO: core-only (the host is already in its case-scoped key),
        # so no evidence-extension entry attaches (conventions extensions.entries)
        did = case_id(self.ns, "directory", host, path)
        self._put({"type": "directory", "spec_version": SPEC, "id": did, "path": str(path)})
        self.ref(did, None)
        return did

    def record(self, c: _Ctx) -> str | None:
        """The fallback when a row projects no entity at all: the record itself,
        so its observation still has an object to reference (never for a
        guid-less row: it has no observation, and nothing is keyed off it)."""
        rid = case_id(self.ns, "x-car-record", c.host, c.obj, c.key)
        self._put({"type": "x-car-record", "spec_version": SPEC, "id": rid, "x_car_object": c.obj,
                   "x_car_event_id": c.guid, "x_car_source_host": c.host})
        self.ref(rid, c.obj)
        return rid

    # -- the content layer (superset content_node / entity_ref, from the events)
    def content(self, nodes: list[dict], refs: list[dict]) -> None:
        """The content-keyed entities: the engine's content pass over the same
        events (one node per algorithm/value), the hash nodes one record
        co-references UNIONED into one file carrying all its hashes, whose id is
        the §2.9 one; real-SID nodes become the global user-accounts."""
        by_id = {n["node_id"]: n for n in nodes}
        parent: dict[str, str] = {}

        def find(x):
            while parent.get(x, x) != x:
                x = parent[x]
            return x

        per_record: dict[tuple, list] = defaultdict(list)
        for ref in refs:
            per_record[(ref.get("source_host"), ref["object"], str(ref["guid"]))].append(ref)
        for lst in per_record.values():
            hs = [x["node_id"] for x in lst if by_id[x["node_id"]]["kind"] == "file_content"]
            for a in hs[1:]:
                ra, rb = find(hs[0]), find(a)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)
        groups: dict[str, list] = defaultdict(list)
        for n in nodes:
            if n["kind"] == "file_content":
                groups[find(n["node_id"])].append(n)
            elif n["kind"] == "user_account":
                self._content_user(n)
        for members in groups.values():
            self._content_file(members)
        for ref in refs:
            sco = self.node_content.get(ref["node_id"])
            if sco:
                self.record_refs[(ref.get("source_host"), ref["object"], str(ref["guid"]))] \
                    .append((sco, ref.get("identity_key")))

    def _content_file(self, members: list[dict]) -> None:
        hashes, conflicts = {}, {}
        for m in sorted(members, key=lambda n: n["node_id"]):
            algo = _ALGO_BY_NODE_PREFIX.get(m["node_id"].split(":", 1)[0])
            if algo is None:
                continue
            if algo in hashes and hashes[algo] != m["identity_value"]:
                conflicts.setdefault("hashes." + algo, []).append(m["identity_value"])
            else:
                hashes[algo] = m["identity_value"]
        fid = content_file_id(hashes)
        if fid is None:
            return
        # The content file is PURE (contract v6): hashes only. `name` and
        # `extensions` both contribute to the §2.9 file id, so the object
        # carries neither — every name/path/signer it was seen under stays on
        # the case-scoped instance SCOs, joined through x_car_content_ref.
        if conflicts:
            self.stats["content_hash_conflicts"] += len(conflicts)
        self._put({"type": "file", "spec_version": SPEC, "id": fid, "hashes": hashes})
        self.pure_ids.add(fid)
        for m in members:
            self.node_content[m["node_id"]] = fid

    def _content_user(self, n: dict) -> None:
        sid = n["identity_value"]
        uid = global_id("user-account", {"user_id": sid})
        props = n.get("properties") or {}
        users = [str(u) for u in props.get("user", [])]
        # PURE (contract v6): user_id + display_name are core; the login/host
        # aggregates stay on the case-scoped instance SCOs and observations.
        self._put({"type": "user-account", "spec_version": SPEC, "id": uid, "user_id": sid,
                   "display_name": users[0] if users else None})
        self.pure_ids.add(uid)
        self.node_content[n["node_id"]] = uid

    # -- one CAR row -> its SCOs + its observed-data ------------------------
    def row(self, ev: dict) -> None:
        spec = _spec(ev["car_object"])
        if not spec:
            self.stats["rows_unknown_object"] += 1
            return
        c = _Ctx(ev, spec)
        self._refs, self._roles, self._used = [], {}, set()
        made = [self._object(ev, c, part, role or c.obj, role is None, (c.obj, c.key)) for role, part in spec["parts"]]
        prim = next((oid for (_, part), oid in zip(spec["parts"], made) if oid and part["type"] == spec["type"]), None) \
            or self.record(c)
        if spec["owner"] and c.owning_guid:
            # the cascade found it, so it has rows of its own, and what this one says of it is added to the same object
            self._object(ev, c, spec["owner"], "owning_guid")
        self.stats["rows"] += 1
        if c.guid is None:
            # A9: a row with no identity keys nothing off itself — its content-
            # and path-keyed SCOs stand (a file at a path, an account, an
            # address); no row-keyed SCO, no record and no observation were
            # minted. No mapped row is guid-less by design (spindle.problems
            # refuses a leaf without a guid form): this is a malformed record.
            self.stats["observations_skipped_no_identity"] += 1
            return
        self.primary.setdefault((c.host, c.obj, str(c.guid)), prim)
        for sco, role in self.record_refs.get((c.host, c.obj, str(c.guid)), []):
            self.ref(sco, role)
        if c.ts is None:
            # an observation time is never invented: the SCOs stand, no observed-data
            self.stats["observations_skipped_no_timestamp"] += 1
            return
        oid = case_id(self.ns, "observed-data", c.host, c.obj, c.key, c.action, ev.get("timestamp"),
                      ev.get("target_guid"), ev.get("access_level"))
        o, landed = _filled(ev, spec["seen"])
        self._used.update(field["from"] for field in landed.values())
        self._put({"type": "observed-data", "spec_version": SPEC, "id": oid, "created_by_ref": PRODUCER["id"],
                   "number_observed": 1, "object_refs": list(self._refs), "labels": [f"car:{c.obj}"],
                   "x_car_object": c.obj, "x_car_roles": dict(self._roles),
                   # every column that no property took, as the row has it
                   "x_car_fields": {k: v for k, v in ev.items() if k not in self._used and k not in ("car_object", "native")
                                    and not k.startswith("_") and v not in _MISSING}, **o})
        self.obs[(c.host, c.obj, str(c.guid))] = oid
        self.obs_by_guid[(c.host, str(c.guid))].append(oid)

    # -- inferred nodes and relationships (car_inferred.jsonl / car_relationships.jsonl) --
    def inferred(self, n: dict) -> str:
        """A reconstructed node as a FLAGGED, opinion-style object: never the
        would-be SCO type, never referenced by an observed-data."""
        host, corr = n.get("source_host"), n.get("corroborated_by") or []
        nid = case_id(self.ns, "x-car-inferred-node", host, n["node_id"])
        o, _ = _filled(n, _projection()["rows"]["inferred"])
        first = o.get("created") or self.as_of
        self._put({"type": "x-car-inferred-node", "spec_version": SPEC, "id": nid, "created_by_ref": PRODUCER["id"],
                   "labels": ["car:inferred", "car:reconstructed"], "confidence": _sure("inferred"),
                   "x_car_inferred": True, "x_car_asserted": False,
                   "x_car_would_be": _spec(n.get("object")).get("type"),
                   "x_car_corroborating_refs": [oid for g in corr for oid in self.obs_by_guid.get((host, str(g)), [])],
                   **o, "created": first, "modified": o.get("modified") or first})
        return nid

    def _end(self, host, obj, guid, inferred: bool, e: dict) -> str | None:
        if guid is None:
            return None
        if inferred:
            nid = case_id(self.ns, "x-car-inferred-node", host, guid)
            if nid not in self.objs:     # named by the edge only: flag it from the edge itself
                self.inferred({"node_id": guid, "source_host": host, "object": obj,
                               "identity_key": e.get("identity_key"), "identity_value": guid,
                               "method": e.get("method"), "corroborated_by": e.get("corroborated_by"),
                               "reason": "referenced by a derived relationship only; "
                                         "no observed record (reconstructed, not evidence)"})
            return nid
        # a user_account end (an actor edge): the sid:<SID> content node — the
        # SAME global user-account SCO the content layer minted from that SID
        if obj == "user_account" and str(guid).startswith("sid:"):
            uid = global_id("user-account", {"user_id": str(guid)[len("sid:"):]})
            return uid if uid in self.objs else None
        key = (host, obj, str(guid))
        if _spec(obj).get("end") == "observed-data":
            return self.obs.get(key)
        sco = self.primary.get(key)
        if sco is None and obj == "process":
            sco = case_id(self.ns, "process", host, guid)
            if sco not in self.objs:
                sco = None
        return sco

    def edge(self, e: dict) -> None:
        # the closed vocabulary excludes generics by construction: an edge with
        # an empty/unmappable verb is COUNTED, never emitted as related-to —
        # doubt is tallied, not modeled.
        # Checked BEFORE the ends resolve: _end() mints the inferred node for
        # an inferred leg, and a dropped edge must not strand one on the wire.
        verb = re.sub(r"[^a-z0-9-]+", "-", str(e.get("relationship") or "").lower()).strip("-")
        if not verb:
            self.stats["relationships_unmapped"] += 1
            return
        cls = e.get("class") or DECLARED
        inf = e.get("inferred_end")
        host = e.get("source_host")
        s = self._end(host, e.get("source_object"), e.get("source_guid"), inf == "source", e)
        t = self._end(host, e.get("target_object"), e.get("target_guid"), inf == "target", e)
        if s is None or t is None:
            self.stats["relationships_unresolved"] += 1
            return
        o, _ = _filled(e, _projection()["rows"]["relationships"])
        when = o.get("start_time") or self.as_of
        rid = case_id(self.ns, "relationship", cls, verb, s, t, e.get("timestamp"), e.get("method"))
        self._put({**o, "type": "relationship", "spec_version": SPEC, "id": rid, "created": when, "modified": when,
                   "created_by_ref": PRODUCER["id"], "relationship_type": verb, "source_ref": s, "target_ref": t,
                   "labels": [f"car:{cls}"] + ([f"car:{e['method']}"] if e.get("method") else []), "x_car_class": cls})
        self.stats[f"relationships_{cls}"] += 1

    # -- the behaviour layer (analytics.py hits over the in-memory events) ------
    def _host_identity(self, host) -> str | None:
        """The host as a system identity — where a behaviour was sighted."""
        if host in _MISSING:
            return None
        hid = case_id(self.ns, "identity", host)
        self._put({"type": "identity", "spec_version": SPEC, "id": hid,
                   "created": self.as_of, "modified": self.as_of, "created_by_ref": PRODUCER["id"],
                   "name": str(host), "identity_class": "system", "x_car_source_host": host})
        return hid

    def _indicates(self, an_id: str, tech_id: str, ind_id: str | None, ap_id: str | None) -> None:
        """A GLOBAL indicator --indicates--> attack-pattern SRO (catalogue-keyed);
        the target is MITRE's authoritative attack-pattern id (the airway —
        referenced, never a bundle member)."""
        if not ind_id or not ap_id:
            return
        rid = catalogue_id("relationship", "indicates", an_id, tech_id)
        self._put({"type": "relationship", "spec_version": SPEC, "id": rid,
                   "created": EPOCH, "modified": self._catalogue_modified,
                   "created_by_ref": PRODUCER["id"],
                   "relationship_type": "indicates", "source_ref": ind_id, "target_ref": ap_id,
                   "labels": ["car:behaviour"]})

    def _sighting(self, hit, ind_id: str) -> str | None:
        """One BehaviourHit as a CASE-SCOPED Sighting of the analytic's indicator
        over the matched row's observed-data (skipped when the row produced none,
        the sighting still stands)."""
        sid = case_id(self.ns, "sighting", hit.analytic_id, hit.guid, hit.timestamp, hit.clause)
        ts = stix_ts(hit.timestamp)
        o = {"type": "sighting", "spec_version": SPEC, "id": sid,
             "created": ts or self.as_of, "modified": ts or self.as_of,
             "created_by_ref": PRODUCER["id"], "sighting_of_ref": ind_id, "count": 1,
             "first_seen": ts, "last_seen": ts,
             "x_car_analytic": hit.analytic_id, "x_car_title": hit.title, "x_car_clause": hit.clause,
             "x_car_object": hit.car_object, "x_car_action": hit.car_action,
             "x_car_event_id": hit.guid, "x_car_source_host": hit.source_host,
             "x_car_techniques": _coverage_ids(hit.coverage)}
        oid = self.obs.get((hit.source_host, hit.car_object, str(hit.guid))) \
            if hit.guid is not None else None
        if oid:
            o["observed_data_refs"] = [oid]
        host_ref = self._host_identity(hit.source_host)
        if host_ref:
            o["where_sighted_refs"] = [host_ref]
        self._put(o)
        return sid

    def behaviour(self, hits, catalogue: dict) -> None:
        """Project the behaviour timeline: for every analytic that fired, its
        indicator and the `indicates` SROs to the MITRE-authoritative
        attack-patterns it covers (GLOBAL, emitted once; the attack-patterns
        themselves are referenced, never bundle members); for every hit, a
        case-scoped sighting. Retired analytics emit revoked tombstones."""
        inds, covers = catalogue["indicators"], catalogue["covers"]
        self._catalogue_modified = catalogue.get("modified") or CAR_CORPUS["modified"]
        emitted: set = set()
        for hit in hits or []:
            ind = inds.get(hit.analytic_id)
            if ind is None:            # a hit whose analytic is not in the runnable catalogue
                continue
            ind_id = ind["id"]
            if hit.analytic_id not in emitted:
                self._put(ind)
                for tid, ap_id in covers.get(hit.analytic_id, []):
                    if ap_id is None:  # the pinned index cannot resolve it: tallied, not dropped
                        self.stats["behaviour_techniques_unresolved"] += 1
                        continue
                    self._indicates(hit.analytic_id, tid, ind_id, ap_id)
                emitted.add(hit.analytic_id)
            self._sighting(hit, ind_id)
            self.stats["sightings"] += 1
        self.stats["behaviour_indicators"] = len(emitted)

    def tombstones(self) -> None:
        """Retired analytics' revoked indicators (BP §3.1) — catalogue content,
        case-independent: they ride EVERY bundle, hits or not."""
        for an_id, meta in RETIRED_ANALYTICS.items():
            self._put(_tombstone_obj(an_id, meta))

    # -- observation connectedness (BP §5.9 / spec §4.14, contract v6) --------
    def connect_observations(self) -> None:
        """Each observation references a connected graph: the row's SCOs plus
        every SRO both of whose ends the observation already references."""
        obs = [o for o in self.objs.values() if o.get("type") == "observed-data"]
        by_ref: dict[str, list] = defaultdict(list)
        for o in obs:
            for r in o.get("object_refs", []):
                by_ref[r].append(o)
        for rel in list(self.objs.values()):
            if rel.get("type") != "relationship":
                continue
            s, t = rel.get("source_ref"), rel.get("target_ref")
            for o in by_ref.get(s, []):
                refs = o.get("object_refs", [])
                if t in refs and rel["id"] not in refs:
                    refs.append(rel["id"])

    # -- the bundle -----------------------------------------------------------
    def bundle(self) -> dict:
        # PURE global SCOs (contract v6): the superset fill may have parked a
        # scalar disagreement under x_car_conflicts — tallied, never on wire.
        for pid in self.pure_ids:
            o = self.objs.get(pid)
            if o is not None and o.pop("x_car_conflicts", None) is not None:
                self.stats["content_conflicts_tallied"] += 1

        def key(o):
            return (_ORDER.get(o["type"], 1), o["type"],
                    o.get("first_observed") or o.get("start_time") or o.get("created") or "",
                    o["id"])
        return {"type": "bundle", "id": case_id(self.ns, "bundle", self.case),
                "objects": [PRODUCER, evidence_extension_definition(PRODUCER["id"])]
                           + sorted(self.objs.values(), key=key)}


# --------------------------------------------------------------------------- #
# The pass
# --------------------------------------------------------------------------- #
def project(events: list[dict], edges: list[dict] = (), inferred_nodes: list[dict] = (),
            case: str = "default", as_of: str | None = None,
            behaviour_hits: list | None = None, analytics_list: list | None = None,
            content: tuple[list[dict], list[dict]] | None = None) -> tuple[dict, dict]:
    """The bundle + a summary from in-memory stores: the enriched events (native
    as _native), superset relationship rows, inferred_node rows. `as_of` is the
    `created` stamp for objects that carry no evidence time (default: the
    latest evidence time, so a re-export is byte-identical).

    `content` is the events' content entities, (nodes, references), where the
    caller has them already; otherwise the engine is asked for them.

    `behaviour_hits` (the engine's behaviour hits, computed from the same events)
    add the behaviour layer — the attack-pattern / indicator catalogue and the
    sightings; the timeline is projected only when hits are supplied (the SCO /
    observation / relationship projection is unchanged when they are not)."""
    if as_of is None:
        stamps = [stix_ts(x.get("timestamp")) for x in list(events) + list(edges)]
        as_of = max([s for s in stamps if s], default=EPOCH)
    p = Projection(case, as_of)
    p.content(*(content if content is not None else tree.content_entities(events=events)))
    for ev in events:
        p.row(ev)
    for n in inferred_nodes:
        p.inferred(n)
    for e in edges:
        p.edge(e)
    p.connect_observations()
    if behaviour_hits:
        ans = analytics_list if analytics_list is not None else _load_runnable_analytics()
        p.behaviour(behaviour_hits, behaviour_catalogue(ans))
    p.tombstones()
    bundle = p.bundle()
    summary = {"case": case, "as_of": as_of, "objects": len(bundle["objects"]),
               "by_type": dict(sorted(Counter(o["type"] for o in bundle["objects"]).items()))}
    summary.update(sorted(p.stats.items()))
    return bundle, summary


def load(car_dir: str) -> tuple[list[dict], list[dict], list[dict]]:
    """(events, relationship rows, inferred_node rows) from a materialised CAR
    tree: every car_<object>.jsonl (events, native -> _native),
    car_relationships.jsonl (edges) and car_inferred.jsonl (inferred nodes) —
    read as they are. No SQLite is involved; a missing relationships/inferred
    file simply contributes no edges/nodes (an object-only or --derive-less
    tree is still exportable)."""
    if not glob.glob(os.path.join(car_dir, "car_*.jsonl")):
        raise SystemExit(f"no materialised CAR under {car_dir!r}")
    events = tree.read_events(car_dir)
    edges = list(tree.read_jsonl(os.path.join(car_dir, "car_relationships.jsonl")))
    nodes = list(tree.read_jsonl(os.path.join(car_dir, "car_inferred.jsonl")))
    return events, edges, nodes


def _behaviour_pass(events: list[dict] | None = None,
                    car_dir: str | None = None) -> tuple[list | None, list | None]:
    """(the analytics, the behaviour hits) over the events, or over the tree
    they were read from: the third pillar. The analytics are the engine's, and
    its binary runs them. Both None when it cannot: the behaviour layer is
    additive and must never break a STIX export."""
    try:
        return list(tree.analytics_catalogue()), tree.behaviour_hits(events=events, car_dir=car_dir)
    except SystemExit:
        return None, None


def export(car_dir: str, out_path: str | None = None, case: str | None = None,
           as_of: str | None = None) -> dict:
    """Derive <car_dir>/stix_bundle.json (or `out_path`) from the materialised
    tree. `case` scopes the instance ids (default: the car directory's name)."""
    case = case or os.path.basename(os.path.abspath(car_dir.rstrip("/\\"))) or "default"
    events, edges, nodes = load(car_dir)
    # the engine reads the same tree for what it computes
    ans, hits = _behaviour_pass(car_dir=car_dir)
    bundle, summary = project(events, edges, nodes, case=case, as_of=as_of,
                              behaviour_hits=hits, analytics_list=ans,
                              content=tree.content_entities(car_dir=car_dir))
    out_path = out_path or os.path.join(car_dir, "stix_bundle.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        # in alphabetical order: what a bundle holds decides its bytes, not the order the schema has the fields in
        json.dump(bundle, fh, ensure_ascii=False, default=str, sort_keys=True)
        fh.write("\n")
    summary["bundle"] = out_path
    summary["bundle_id"] = bundle["id"]
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="SSOT.utils.stix_export.stix",
                                 description="STIX 2.1, derived from a source's stores at export")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("export", help="derive <car-dir>/stix_bundle.json from the materialised CAR tree")
    ex.add_argument("car_dir", help="a source's car directory (car_<object>.jsonl [+ car_relationships.jsonl])")
    ex.add_argument("--out", default=None, help="bundle path (default: <car-dir>/stix_bundle.json)")
    ex.add_argument("--case", default=None,
                    help="case id scoping the instance ids (default: the car directory's name)")
    ex.add_argument("--as-of", default=None,
                    help="ISO timestamp stamped as `created` where no evidence time exists "
                         "(default: the latest evidence time)")
    args = ap.parse_args(argv)
    as_of = stix_ts(args.as_of) if args.as_of else None
    if args.as_of and not as_of:
        ap.error(f"--as-of is not an ISO-8601 timestamp: {args.as_of!r}")
    json.dump(export(args.car_dir, args.out, args.case, as_of), sys.stdout, default=str)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
