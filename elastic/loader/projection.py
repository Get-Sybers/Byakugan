"""The projection: a CAR row as its document in Elasticsearch.

Where each column and field goes is written on it in the schema. The rules that this module follows are in
SSOT/model/projection/README.md ("The rules"), with the reasons for them: a comment here names a rule and says no more.
The contract that it reads is one generated file, `car_projection.json` beside it. `inverse_projection` is the way back,
and reads the contract through this module, so the two never have different ones.

    project_event(ev, namespace)                  an object's row    -> logs-car.<object>-<namespace>
    project_relationship(row, namespace)          a relationship     -> logs-car.rel-<namespace>
    project_relationship_lookup(row, namespace)   its two ends       -> car-relationships-<namespace>
    project_inferred(row, namespace)              an inferred node   -> logs-car.inferred-<namespace>
    project_content(row, namespace)               a content node     -> logs-car.content-<namespace>

Each gives `(stream, doc_id, doc)`; the lookup a list of them. A row whose time does not parse gives None: a data stream
needs `@timestamp`, so the row is skipped, and the caller counts it (SKIP_NO_TIMESTAMP). Anything else that is wrong
with a row (an object that the model does not have, a node without its id) raises, and the caller counts a failure.
"""
from __future__ import annotations

import hashlib
import os
import re

from SSOT.utils.tree import as_written, forms, parse_ts, projection

# the folder of the generated files that `byakugan load --setup` applies: elasticsearch/ and kibana/
ELASTIC_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SKIP_NO_TIMESTAMP = "no parseable timestamp"


def _blank(v) -> bool:
    """Whether a row has nothing here: null, or an empty text (rules.nulls)."""
    return v is None or v == ""


def _nest_set(doc: dict, path: str, value) -> None:
    """Puts a value at a dotted path of a document."""
    parts = path.split(".")
    node = doc
    for p in parts[:-1]:
        node = node.setdefault(p, {})
    node[parts[-1]] = value


def _append_related(doc: dict, path: str, value) -> None:
    """Adds a value to an ECS `related.*` pivot: a list that several fields of a row can add to, as `fqdn` and
    `hostname` both do to `related.hosts`. Each value is there once, in the order of the contract, so that a row always
    makes the same document."""
    parts = path.split(".")
    node = doc
    for p in parts[:-1]:
        node = node.setdefault(p, {})
    key = parts[-1]
    lst = node.setdefault(key, [])
    if value not in lst:
        lst.append(value)


def _apply_also(doc: dict, path: str, value) -> None:
    (_append_related if path.startswith("related.") else _nest_set)(doc, path, value)


def _format_iso_z(dt) -> str:
    """A time as a document has it: in UTC with a Z, and with a fraction only when there is one."""
    s = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        s += f".{dt.microsecond:06d}"
    return s + "Z"


# --- a value as the type of its home (rules.coercion): each gives (whether it is one, the value to store)
_BOOL_TRUE = {"1", "true", "yes", "on"}
_BOOL_FALSE = {"0", "false", "no", "off", ""}


def _coerce_date(value):
    dt = parse_ts(value)
    return (True, _format_iso_z(dt)) if dt is not None else (False, None)


def _coerce_long(value):
    """A whole number, or a text that is one. "12ms" and "567 Kb" are none."""
    if isinstance(value, bool):
        return False, None
    if isinstance(value, int):
        return True, value
    if isinstance(value, float):
        return (True, int(value)) if value.is_integer() else (False, None)
    try:
        return True, int(str(value).strip())
    except ValueError:
        return False, None


def _coerce_float(value):
    if isinstance(value, bool):
        return False, None
    try:
        return True, float(value)
    except (TypeError, ValueError):
        return False, None


def _coerce_boolean(value):
    """A truth value; or 0, 1 or a word for one, from a tree of an older engine."""
    if isinstance(value, bool):
        return True, value
    if isinstance(value, int) and value in (0, 1):
        return True, bool(value)
    s = str(value).strip().lower()
    if s in _BOOL_TRUE:
        return True, True
    if s in _BOOL_FALSE:
        return True, False
    return False, None


# where a value that its home's type cannot hold is kept, by the name of its field
UNCONVERTED = "car.unconverted"

_COERCERS = {"date": _coerce_date, "long": _coerce_long, "float": _coerce_float, "boolean": _coerce_boolean}


def _coerce(value, ecs_type: str):
    """A type that is not in the table (keyword, text, flattened) takes any value as it is (rules.verbatim)."""
    fn = _COERCERS.get(ecs_type)
    return fn(value) if fn else (True, value)


def _stored(value, entry: dict, ecs_type: str):
    """(whether its home can hold it, the value as a row has it, the value to store): in the form of its field
    (rules.form), then as its home's type, and, where ECS has a list of a text's parts, as that list."""
    if "form" in entry:
        value = as_written(entry["form"], value)
        if value is None:
            return False, None, None
    if "separator" in entry:
        return True, value, str(value).split(entry["separator"])
    ok, stored = _coerce(value, ecs_type)
    return ok, value, stored


def _target_type(path: str, ecs_types: dict) -> str:
    """The type of a home, which is the one its template gives it."""
    return (ecs_types.get(path) or {}).get("type", "keyword")


# --- the id of a document, by the recipe that is written on its row's class in the schema
_RECIPE_SHA1 = re.compile(r"^sha1\((.*)\)$")


def sha1_id(*parts) -> str:
    """The sha1 of the parts, joined by '|'. One that is None is empty and keeps its place."""
    joined = "|".join("" if p is None else str(p) for p in parts)
    return hashlib.sha1(joined.encode("utf-8")).hexdigest()


def _recipe_components(recipe: str) -> list[str]:
    m = _RECIPE_SHA1.match(recipe.strip())
    if not m:
        raise ValueError(f"not a sha1(...) document_id recipe: {recipe!r}")
    return [c.strip() for c in m.group(1).split("|")]


def _object_document_id(recipe: str, row: dict, name: str) -> str:
    """Every part is as the row has it, the time as well: the id can be made again from the row, or from the document's
    car.timestamp, and not from @timestamp. `<object>` is the object's name."""
    parts = [name if c == "<object>" else row.get(c) for c in _recipe_components(recipe)]
    return sha1_id(*parts)


def _edge_document_id(recipe: str, row: dict) -> str:
    return sha1_id(*(row.get(c) for c in _recipe_components(recipe)))


# --- the contract, made once into the small plans that the functions below go through
def _compile_object(doc: dict, ecs_types: dict) -> dict:
    """The plan of an object. `groups` has its fields by their home: the one that owns it, and its fallbacks
    (rules.fallback; the build has made sure that there is one owner). A field whose home is event.outcome is in none:
    that is worked out, not copied (rules.event_action, _apply_event_defaults)."""
    groups: dict[str, dict] = {}
    natives: list[dict] = []
    for e in map(_with_its_form, doc.get("fields") or []):
        if e.get("native") is True:
            natives.append(e)
            continue
        target = e["ecs"]
        if target == "event.outcome":
            continue
        g = groups.setdefault(target, {"primary": None, "fallbacks": []})
        if e.get("fallback"):
            g["fallbacks"].append(e)
        else:
            g["primary"] = e
    return {"stream": doc["data_stream"], "groups": groups, "natives": natives,
           "derived": list(doc.get("derived") or []),
           "event_defaults": doc.get("event_defaults") or {}}


def _with_its_form(entry: dict) -> dict:
    """An entry of the contract with the form it names in place of the name."""
    return {**entry, "form": forms()[entry["form"]]} if "form" in entry else entry


def stream_constants(constants: dict, dataset: str) -> dict:
    """The constants (SSOT/model/projection/elasticsearch.yml) for a stream that is not an object's: with its own
    dataset, and without car.object."""
    return {path: (val.replace("car.<object>", dataset) if isinstance(val, str) else val)
            for path, val in constants.items() if path != "car.object"}


def _compile_edge(doc: dict, constants: dict) -> dict:
    """The plan of a relationship, an inferred node or a content node (SSOT/model/relationships/rows.yaml). Every column
    has a home of its own there, and one copy at most."""
    fields = []
    for e in doc.get("fields") or []:
        fields.append({"car": e["car"], "ecs": e["ecs"], "type": e.get("type") or "keyword",
                       "also": e.get("also"), "also_type": e.get("also_type")})
    return {"stream": doc["stream"], "constants": stream_constants(constants, doc["dataset"]),
            "fields": fields, "document_id": doc["document_id"]}


def _in_namespace(pattern: str, namespace: str) -> str:
    """The data stream or index that `<name>-*` is in one namespace."""
    return pattern.removesuffix("*") + namespace


_cache: dict | None = None


def load_contract() -> dict:
    """The contract, with a plan for each object and each other kind of row. It is read once."""
    global _cache
    if _cache is not None:
        return _cache
    generated = projection()
    constants, ecs_types = generated["constants"], generated["ecs_types"]
    _cache = {
        "contract": generated["contract"],
        "constants": constants,
        "document_id": generated["document_id"],
        "ecs_types": ecs_types,
        "header": {column: _with_its_form(entry) for column, entry in generated["header"].items()},
        "objects": {name: _compile_object(doc, ecs_types) for name, doc in sorted(generated["objects"].items())},
        **{rows: _compile_edge(doc, constants) for rows, doc in generated["rows"].items()},
        "lookup": generated["lookup"],
    }
    return _cache


def known_objects() -> frozenset:
    """The objects that have a projection, and so a `car_<object>.jsonl` to load."""
    return frozenset(load_contract()["objects"])


# --- the parts of a document
def _apply_constants(doc: dict, constants: dict, object_name: str | None) -> None:
    for path, val in constants.items():
        if isinstance(val, str) and "<object>" in val:
            val = val.replace("<object>", object_name or "")
        _nest_set(doc, path, val)


# the columns of the header that are copied to their home. The others have more to them, which their notes in
# SSOT/model/car/header.yaml say: guid, owning_guid, link_confidence and native here, timestamp in project_event
_HEADER_SIMPLE = ("car_action", "source_artefact", "source_host",
                  "volume_guid", "mac_address", "device_serial")


def _apply_header(doc: dict, row: dict, name: str, header: dict) -> None:
    for field in _HEADER_SIMPLE:
        raw = row.get(field)
        if _blank(raw):
            continue
        entry = header.get(field) or {}
        ok, _, val = _stored(raw, entry, entry.get("type", "keyword"))
        _nest_set(doc, entry["ecs"] if ok else f"{UNCONVERTED}.{field}", val if ok else raw)

    guid = row.get("guid")
    if not _blank(guid):
        _nest_set(doc, "event.id", guid)
    owning_guid = row.get("owning_guid")
    if not _blank(owning_guid):
        _nest_set(doc, "process.entity_id", owning_guid)
    elif name == "process" and not _blank(guid):
        _nest_set(doc, "process.entity_id", guid)       # without an owner, the process of the event is the row itself

    # the word as a label, and the number that the schema gives it
    conf = row.get("link_confidence")
    if not _blank(conf):
        _nest_set(doc, "labels.link_confidence", conf)
        values = (header.get("link_confidence") or {}).get("values") or {}
        if conf in values:
            _nest_set(doc, "car.link_confidence", float(values[conf]))

    native = row.get("native")
    if native:
        _nest_set(doc, "car.native", native)


def _apply_object_fields(doc: dict, plan: dict, row: dict, name: str, ecs_types: dict) -> None:
    for target, group in plan["groups"].items():
        ecs_type = _target_type(target, ecs_types)
        order = ([group["primary"]] if group["primary"] else []) + group["fallbacks"]
        filled = False
        for entry in order:
            car_field = entry["car"]
            said = row.get(car_field)
            if _blank(said):
                continue
            ok, raw, val = _stored(said, entry, ecs_type)
            if ok and not filled:
                _nest_set(doc, target, val)
                filled = True
                if entry is not group["primary"]:
                    # so that the way back knows whose value is in the home (rules.fallback)
                    _nest_set(doc, f"car.{name}.{car_field}", raw)
                for also in entry.get("also") or []:
                    _apply_also(doc, also, val)
            elif ok:
                # its home is taken; its copies are made all the same (rules.one_home)
                _nest_set(doc, f"car.{name}.{car_field}", raw)
                for also in entry.get("also") or []:
                    _apply_also(doc, also, val)
            else:
                # what its home cannot hold, its copies cannot, either (rules.coercion)
                _nest_set(doc, f"{UNCONVERTED}.{car_field}", said)

    for entry in plan["natives"]:
        raw = row.get(entry["car"])
        if _blank(raw):
            continue
        ok, _, val = _stored(raw, entry, entry["type"])
        _nest_set(doc, f"car.{name}.{entry['car']}" if ok else f"{UNCONVERTED}.{entry['car']}", val if ok else raw)


def _apply_derived(doc: dict, plan: dict, row: dict) -> None:
    """The ECS fields that are made of a column's word (`ecs_derived_field`)."""
    for d in plan["derived"]:
        val = d["values"].get(row.get(d["from"]))
        if val is not None:
            _nest_set(doc, d["ecs"], val)


def _apply_event_defaults(doc: dict, plan: dict, row: dict, name: str) -> None:
    """ECS's categories, which are worked out (rules.event_action): event.category from the object, event.type from the
    action, and event.outcome from the action or from one field of the object."""
    ed = plan["event_defaults"]
    category = ed.get("category")
    if category:
        _nest_set(doc, "event.category", list(category))
    action = row.get("car_action")
    type_list = (ed.get("type_by_action") or {}).get(action)
    if type_list:
        _nest_set(doc, "event.type", list(type_list))

    outcome = None
    outcome_from_action = ed.get("outcome_from_action") or {}
    if action in outcome_from_action:
        outcome = outcome_from_action[action]
    else:
        field = ed.get("outcome_from_field")
        if field:
            raw = row.get(field)
            if not _blank(raw):
                # event.outcome has only what the value means: the value itself is kept here
                _nest_set(doc, f"car.{name}.{field}", raw)
                ok, val = _coerce_boolean(raw)
                if ok:
                    outcome = "success" if val else "failure"
    if outcome:
        _nest_set(doc, "event.outcome", outcome)


# --- a relationship, an inferred node, a content node: one way for all three
def _project_edge(row: dict, namespace: str, plan: dict) -> dict | None:
    doc: dict = {}
    _apply_constants(doc, plan["constants"], None)
    _nest_set(doc, "data_stream.namespace", namespace)
    for f in plan["fields"]:
        raw = row.get(f["car"])
        if _blank(raw):
            continue
        ok, val = _coerce(raw, f["type"])
        if not ok:
            continue
        _nest_set(doc, f["ecs"], val)
        also = f["also"]
        if also:                # of another type, it is as the row has it: car.rel.timestamp, beside @timestamp
            _nest_set(doc, also, raw if f["also_type"] != f["type"] else val)
    return doc if "@timestamp" in doc else None


# --- a row as its document
def project_event(ev: dict, namespace: str):
    """A line of `car_<object>.jsonl`."""
    contract = load_contract()
    name = ev.get("car_object")
    if not name or name not in contract["objects"]:
        raise ValueError(f"no projection contract for CAR object {name!r} "
                         "(go/internal/store always sets car_object)")
    dt = parse_ts(ev.get("timestamp"))
    if dt is None:
        return None

    plan = contract["objects"][name]
    doc: dict = {}
    _apply_constants(doc, contract["constants"], name)
    _nest_set(doc, "data_stream.namespace", namespace)
    _nest_set(doc, "@timestamp", _format_iso_z(dt))
    _nest_set(doc, "car.timestamp", ev.get("timestamp"))    # as the row has it: the document's id is made of it
    _apply_header(doc, ev, name, contract["header"])
    _apply_object_fields(doc, plan, ev, name, contract["ecs_types"])
    _apply_derived(doc, plan, ev)
    _apply_event_defaults(doc, plan, ev, name)

    doc_id = _object_document_id(contract["document_id"]["recipe"], ev, name)
    return _in_namespace(plan["stream"], namespace), doc_id, doc


def project_relationship(row: dict, namespace: str):
    """A line of `car_relationships.jsonl`."""
    plan = load_contract()["relationships"]
    doc = _project_edge(row, namespace, plan)
    if doc is None:
        return None
    return _in_namespace(plan["stream"], namespace), _edge_document_id(plan["document_id"]["recipe"], row), doc


def relationship_ends(row: dict) -> list[dict]:
    """A relationship as each of its two ends sees it (RelationshipEnd in SSOT/model/relationships/lookup.yaml): `out`
    is the source's, related to the target, and `in` the target's. An end without a guid has no key, and no row."""
    ends = []
    for direction, local, related in (("out", "source", "target"), ("in", "target", "source")):
        guid = row.get(f"{local}_guid")
        if _blank(guid):
            continue
        ends.append({
            "local_guid": guid,
            "process_guid": guid if row.get(f"{local}_object") == "process" else None,
            "local_object": row.get(f"{local}_object"),
            "direction": direction,
            "related_guid": row.get(f"{related}_guid"),
            "related_object": row.get(f"{related}_object"),
            "related_inferred": row.get("inferred_end") == related,
            # the rest is the edge's own, under the same names
            **{c: row.get(c) for c in ("relationship", "class", "confidence", "method", "identity_key", "timestamp")},
        })
    return ends


def project_relationship_lookup(row: dict, namespace: str) -> list[tuple[str, str, dict]]:
    """A line of `car_relationships.jsonl` for the lookup index: a document for each end that has a guid. A row whose
    time does not parse has none, as in the stream. No document has an @timestamp: `LOOKUP JOIN` would put it in the
    place of the joined object's own."""
    if parse_ts(row.get("timestamp")) is None:
        return []
    plan = load_contract()["lookup"]
    out = []
    for end in relationship_ends(row):
        doc: dict = {}
        for f in plan["fields"]:
            if not _blank(end[f["car"]]):
                _nest_set(doc, f["ecs"], end[f["car"]])
        out.append((f"{plan['index']}-{namespace}", _edge_document_id(plan["document_id"]["recipe"], end), doc))
    return out


def project_inferred(row: dict, namespace: str):
    """A line of `car_inferred.jsonl`. Its id is the node's own, which is the same in every build."""
    plan = load_contract()["inferred"]
    doc = _project_edge(row, namespace, plan)
    if doc is None:
        return None
    node_id = row.get("node_id")
    if _blank(node_id):
        raise ValueError("inferred_node row has no node_id (document_id: node_id verbatim)")
    return _in_namespace(plan["stream"], namespace), node_id, doc


def project_content(row: dict, namespace: str):
    """A line of `car_content.jsonl`. Its id is the node's own, which is made of the content alone: when another source
    has the same content, the document is the same one, and the last write is kept."""
    plan = load_contract()["content"]
    doc = _project_edge(row, namespace, plan)
    if doc is None:
        return None
    node_id = row.get("node_id")
    if _blank(node_id):
        raise ValueError("content_node row has no node_id (document_id: node_id verbatim)")
    return _in_namespace(plan["stream"], namespace), node_id, doc
