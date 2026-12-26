"""The way back: a document of `logs-car.*` as the timeline entry that its row makes (`byakugan timeline --elastic`).

It is `projection` read backwards, by the same contract, so that the timeline from Elasticsearch and the one from the
local tree (go/internal/timeline) are the same file, byte for byte. The order of an entry's keys is part of that, and
comes from the model. The few things that a document no longer says are in SSOT/model/projection/README.md ("The way
back"). What the loader stamps on a document (`event.kind`, `data_stream.*`) is not CAR data, and is left out.
"""
from __future__ import annotations

from SSOT.utils import tree
from . import projection

# the header without the two columns that have a place of their own: timestamp is first, native last
_HEADER_ORDER = tuple(f for f in tree.header() if f not in ("timestamp", "native"))


def _as_in_a_row(entry: dict, value):
    """What a row has for a field's value in a document: one text, where ECS has a list of its parts."""
    return entry["separator"].join(value) if "separator" in entry and isinstance(value, list) else value


def _doc_get(doc: dict, path: str | None):
    """The value at a dotted path of a document, None when it has none."""
    if not path:
        return None
    node = doc
    for p in path.split("."):
        if not isinstance(node, dict) or p not in node:
            return None
        node = node[p]
    return node


# --- the header: projection._apply_header, backwards
def _header_value(doc: dict, name: str, field: str, header: dict, guid):
    if field == "guid":
        return guid
    if field == "owning_guid":
        owning = _doc_get(doc, "process.entity_id")
        if owning is None:
            return None
        if name == "process" and owning == guid:
            return None                             # a process without an owner has its own guid there
        return owning
    if field == "link_confidence":
        return _doc_get(doc, "labels.link_confidence")      # the word; car.link_confidence is its number
    ecs_path = (header.get(field) or {}).get("ecs")
    return _doc_get(doc, ecs_path)


# --- an object's own fields: projection._apply_object_fields, backwards
def _invert_group(doc: dict, name: str, target: str, group: dict) -> dict:
    """The values of the fields that share one home. One that the home's type cannot hold is at car.unconverted.<field>.
    A fallback's own is always at car.<object>.<field>, too. What is in the home is the owner's, unless a fallback has
    the same value."""
    out: dict = {}
    fallback_raw: dict[str, object] = {}
    for fb in group["fallbacks"]:
        failed = _doc_get(doc, f"{projection.UNCONVERTED}.{fb['car']}")
        if failed is not None:
            out[fb["car"]] = failed
            continue
        v = _doc_get(doc, f"car.{name}.{fb['car']}")
        if v is not None:
            fallback_raw[fb["car"]] = v
            out[fb["car"]] = _as_in_a_row(fb, v)

    primary = group["primary"]
    if primary is None:
        return out
    p_car = primary["car"]
    failed = _doc_get(doc, f"{projection.UNCONVERTED}.{p_car}")
    if failed is not None:
        out[p_car] = failed
        return out
    t = _doc_get(doc, target)
    if t is not None and not any(v == t for v in fallback_raw.values()):
        out[p_car] = _as_in_a_row(primary, t)
    return out


def _invert_object_fields(doc: dict, name: str, plan: dict) -> dict:
    """The values of an object's own fields: those with a home, the native ones, and the one an outcome is made of."""
    out: dict = {}
    for target, group in plan["groups"].items():
        out.update(_invert_group(doc, name, target, group))
    for entry in plan["natives"]:
        v = _doc_get(doc, f"car.{name}.{entry['car']}")
        if v is None:
            v = _doc_get(doc, f"{projection.UNCONVERTED}.{entry['car']}")
        if v is not None:
            out[entry["car"]] = v
    outcome_field = (plan["event_defaults"] or {}).get("outcome_from_field")
    if outcome_field:
        v = _doc_get(doc, f"car.{name}.{outcome_field}")
        if v is not None:
            out[outcome_field] = v
    return out


def invert_object(doc: dict) -> dict:
    """The entry of an object's row (go/internal/timeline, ObjectEntries), from its document in logs-car.<object>-*. A
    document that names no CAR object is not one of the loader's, and raises ValueError."""
    name = _doc_get(doc, "car.object")
    contract = projection.load_contract()
    if not name or name not in contract["objects"]:
        raise ValueError(f"not a recognised logs-car object document (car.object={name!r})")
    plan = contract["objects"][name]
    header = contract["header"]

    entry: dict = {"timestamp": _doc_get(doc, "car.timestamp"), "kind": "object", "object": name}

    guid = _doc_get(doc, "event.id")
    for field in _HEADER_ORDER:
        val = _header_value(doc, name, field, header, guid)
        if val is not None:
            entry[field] = val

    by_car_field = _invert_object_fields(doc, name, plan)
    for field in tree.object_fields(name):
        val = by_car_field.get(field)
        if val is not None:
            entry[field] = val

    native = _doc_get(doc, "car.native")
    if native:
        entry["native"] = dict(native)

    return entry


# --- a relationship: projection._project_edge, backwards
def _invert_edge_fields(doc: dict, plan: dict) -> dict:
    """The columns of a relationship. Where a column's copy has another type than its home (car.rel.timestamp, beside
    @timestamp), the copy is the value as the row has it."""
    row: dict = {}
    for f in plan["fields"]:
        val = None
        if f["also"] and f["also_type"] != f["type"]:
            val = _doc_get(doc, f["also"])
        if val is None:
            val = _doc_get(doc, f["ecs"])
        row[f["car"]] = val
    return row


# the columns of a relationship that the timeline has (go/internal/timeline, EdgeEntries). The two are held to each
# other by tests/test_timeline_elastic.py
RELATIONSHIP_ENTRY_FIELDS = ("source_host", "relationship", "source_object", "source_guid",
                             "target_object", "target_guid", "confidence", "method")


def invert_relationship(doc: dict) -> dict:
    """The entry of a relationship, from its document in logs-car.rel-*. Every key is there, also without a value."""
    row = _invert_edge_fields(doc, projection.load_contract()["relationships"])
    entry = {"timestamp": row.get("timestamp"), "kind": "relationship"}
    for field in RELATIONSHIP_ENTRY_FIELDS:
        entry[field] = row.get(field)
    return entry
