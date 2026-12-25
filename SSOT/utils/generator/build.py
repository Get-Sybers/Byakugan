"""Build every generated file from the schema in `SSOT/model/`.

The schema (LinkML, `SSOT/model/byakugan.yaml` and the modules it imports) is
the one place a field, a closed set of values or the Elasticsearch home of a
field is written. This writes what each consumer uses of it:

    go/internal/carmodel/car_model.json     the Go engine's model: the header, each object's
                                            fields and actions, the columns of the
                                            relationship, inferred-node and content-node
                                            rows, and the tables of a car.db
    go/carmodel/car_model.json              the same model, in the Go module that programs
                                            outside the engine import at a pinned version
    elastic/loader/car_projection.json      the loader's projection to ECS of the header, of
                                            each object's fields and of those three rows,
                                            which the Elastic templates are rendered from

    python -m SSOT.utils.generator.build            write them
    python -m SSOT.utils.generator.build --check    fail if one differs from the schema, or
                                                    the schema breaks one of its own rules

A generated file is never edited: `--check` runs in `make drift` and in CI.
A target's own hints are annotations with that target's prefix (`ecs_`,
`es_`), and `VOCABULARY` below is the whole set: an annotation that is not in
it fails the check.

Needs LinkML (a development dependency). Nothing that runs in the image
imports this module or LinkML: the image uses the generated files.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

from linkml_runtime.utils.schemaview import SchemaView

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SCHEMA = os.path.join(ROOT, "SSOT", "model", "byakugan.yaml")
GO_MODEL = os.path.join("go", "internal", "carmodel", "car_model.json")
GO_SHARED_MODEL = os.path.join("go", "carmodel", "car_model.json")
PROJECTION = os.path.join("elastic", "loader", "car_projection.json")
GENERATED_BY = "python -m SSOT.utils.generator.build (from SSOT/model/byakugan.yaml). DO NOT EDIT."
HEADER_CLASS = "CarRow"
CAR_DB_CLASS = "CarDbRow"

# Every annotation the schema may carry, by what it sits on, and what it means.
VOCABULARY = {
    "class": {
        "car_object": "the object's name on a row (`car_object`) and in file and stream names",
        "car_rows": "for a row that is not an object's: its name in its file's name, car_<name>.jsonl",
        "es_data_stream": "the data stream its rows are loaded into",
        "es_dataset": "for a row that is not an object's: its dataset, car.<short name>",
        "es_document_id": "for a row that is not an object's: how a document's id is made from its columns",
        "es_document_id_note": "why the document id is made that way",
        "car_db_table": "for a table of a car.db that is not an object's: its name",
        "ecs_category": "its `event.category`: one value, or several separated by commas",
        "ecs_outcome_from_field": "the field whose value decides `event.outcome`",
    },
    "slot": {
        "ecs_field": "the ECS field the value goes to",
        "ecs_fallback": "true: the value goes to `ecs_field` only when the field that owns it is empty",
        "ecs_also": "ECS fields the value is copied to as well, separated by commas",
        "es_also_type": "on a column of a row that is not an object's: the Elasticsearch type of its copy",
        "ecs_note": "what a reader of the projection has to know about this field",
        "es_native": "true: ECS has no home for it, so it is kept under `car.<object>.<field>`",
        "es_type": "the Elasticsearch type of the value where it goes. A field with an `ecs_field` states it "
                   "when it is not a keyword; a native field and a column always state it",
        "es_rationale": "why a native field has no ECS home",
        "ecs_derived_field": "an ECS field that is built from this one",
        "ecs_derived_note": "how the derived field is built",
    },
    "value": {
        "ecs_event_type": "the `event.type` of a row with this action: one value, or several separated by commas",
        "ecs_event_outcome": "the `event.outcome` of a row with this action",
        "es_value": "the number the value is stored as in Elasticsearch, beside the word itself",
    },
}
# What an object may add, for its own rows, to the home of a header column.
HEADER_OVERRIDES = ("ecs_also", "ecs_fallback", "ecs_note")
# The Elasticsearch types a value may be given, and what each says of the value itself.
ES_TYPES = ("keyword", "text", "long", "double", "float", "boolean", "date", "ip", "flattened")
ES_NUMBERS = ("long", "double", "float")
KEYWORD = "keyword"
_SNAKE = re.compile(r"^[a-z][a-z0-9_]*$")


def _annotations(element) -> dict:
    """An element's annotations as {key: value}."""
    out = {}
    for key, ann in (getattr(element, "annotations", None) or {}).items():
        out[str(key)] = getattr(ann, "value", ann)
    return out


def _truthy(value) -> bool:
    return str(value).lower() == "true"


def _list(value) -> list[str]:
    return [part.strip() for part in str(value).split(",") if part.strip()]


class Model:
    """The schema, read once: the header and each object, in the order of the object names."""

    def __init__(self, path: str = SCHEMA):
        self.view = SchemaView(path)
        self.header = list(self.view.get_class(HEADER_CLASS).attributes)
        self.objects = {}
        for cname, cls in self.view.all_classes().items():
            name = _annotations(cls).get("car_object")
            if name is not None:
                self.objects[str(name)] = cname
        self.objects = dict(sorted(self.objects.items()))
        # the rows that are not an object's (a relationship, an inferred node, a content node),
        # by the name in their file's name, in the order the schema declares them
        self.rows = {str(_annotations(cls)["car_rows"]): cname
                     for cname, cls in self.view.all_classes().items() if "car_rows" in _annotations(cls)}
        # a car.db, finished CAR from another producer: the start of a row in an object's table (its
        # key, then its header), and the tables that are not an object's, by name
        self.car_db = self.view.get_class(CAR_DB_CLASS).attributes
        self.car_db_tables = {str(_annotations(cls)["car_db_table"]): cname
                              for cname, cls in self.view.all_classes().items() if "car_db_table" in _annotations(cls)}

    def cls(self, obj: str):
        return self.view.get_class(self.objects[obj])

    def fields(self, obj: str) -> list[str]:
        """The fields the object declares, in the order it declares them."""
        return list(self.cls(obj).attributes)

    def action_enum(self, obj: str):
        usage = self.cls(obj).slot_usage.get("car_action")
        return self.view.get_enum(usage.range) if usage is not None and usage.range else None

    def actions(self, obj: str) -> list[str]:
        enum = self.action_enum(obj)
        return list(enum.permissible_values) if enum is not None else []

    def columns(self, rows: str) -> list[str]:
        """The columns of a row that is not an object's, in stored order."""
        return list(self.view.get_class(self.rows[rows]).attributes)

    def car_db_key(self) -> list[str]:
        """The key of a row in an object's table of a car.db: one column (`problems` holds it to that)."""
        return [name for name, slot in self.car_db.items() if slot.identifier]

    def header_slot(self, name: str):
        return self.view.get_class(HEADER_CLASS).attributes[name]

    def header_override(self, obj: str, name: str):
        """What the object's own module says of a header column: the column
        declared again among its fields, or a `slot_usage` of it. None if neither."""
        cls = self.cls(obj)
        return cls.attributes.get(name) or cls.slot_usage.get(name)

    def enum_of(self, slot):
        """The enum a slot's values are restricted to, if it has one."""
        return self.view.get_enum(slot.range) if slot.range in self.view.all_enums() else None


def problems(model: Model) -> list[str]:
    """Every rule of its own that the schema breaks."""
    found = []

    def check(where: str, element, kind: str) -> dict:
        ann = _annotations(element)
        for key in ann:
            if key not in VOCABULARY[kind]:
                found.append(f"{where}: annotation `{key}` is not in the vocabulary for a {kind}")
        return ann

    for name in model.header:
        where, slot = f"{HEADER_CLASS}.{name}", model.header_slot(name)
        if not _SNAKE.match(name):
            found.append(f"{where}: a name is lowercase snake_case")
        if not slot.description:
            found.append(f"{where}: a column has a description")
        a = check(where, slot, "slot")
        if not (a.get("ecs_field") and a.get("es_type")):
            found.append(f"{where}: a header column states its `ecs_field` and its `es_type`")
        for key in sorted(set(a) - {"ecs_field", "es_type", "ecs_also", "ecs_note"}):
            if key in VOCABULARY["slot"]:
                found.append(f"{where}: `{key}` is not for a header column")
        enum = model.enum_of(slot)
        if enum is not None:
            numbered = [v for v, pv in enum.permissible_values.items() if "es_value" in check(f"{enum.name}.{v}", pv, "value")]
            if numbered and len(numbered) != len(enum.permissible_values):
                found.append(f"{enum.name}: every value has an `es_value`, or none has")
    for obj, cname in model.objects.items():
        cls = model.cls(obj)
        ann = check(cname, cls, "class")
        for key in ("es_data_stream", "ecs_category"):
            if not ann.get(key):
                found.append(f"{cname}: an object names its `{key}`")
        if cls.is_a != HEADER_CLASS:
            found.append(f"{cname}: an object is_a {HEADER_CLASS}")
        enum = model.action_enum(obj)
        if enum is None or not enum.permissible_values:
            found.append(f"{cname}: `car_action` has no enum of actions")
            continue
        for action, value in enum.permissible_values.items():
            check(f"{enum.name}.{action}", value, "value")
        usage = check(f"{cname}.car_action", cls.slot_usage["car_action"], "slot")
        if bool(usage.get("ecs_derived_field")) != bool(usage.get("ecs_derived_note")):
            found.append(f"{cname}.car_action: `ecs_derived_field` and `ecs_derived_note` come together")
        outcome_field = ann.get("ecs_outcome_from_field")
        if outcome_field and outcome_field not in cls.attributes:
            found.append(f"{cname}: `ecs_outcome_from_field` names {outcome_field}, which is not one of its fields")
        for fname, slot in cls.attributes.items():
            where = f"{cname}.{fname}"
            if not _SNAKE.match(fname):
                found.append(f"{where}: a name is lowercase snake_case")
            if not slot.description:
                found.append(f"{where}: a field has a description")
            a = check(where, slot, "slot")
            if fname in model.header:
                continue          # a header column declared again: checked with the overrides below
            native, home = _truthy(a.get("es_native", "")), a.get("ecs_field")
            if native == bool(home):
                found.append(f"{where}: a field has an `ecs_field`, or is `es_native`, and not both")
            if native and not (a.get("es_type") and a.get("es_rationale")):
                found.append(f"{where}: a native field states its `es_type` and its `es_rationale`")
            if not native and a.get("es_rationale"):
                found.append(f"{where}: `es_rationale` is for native fields")
            if not native and a.get("es_type") == KEYWORD:
                found.append(f"{where}: a keyword is what a field is when it states no `es_type`: leave it out")
            # a number or a truth value arrives as one or as text, by its source: the field says so
            kinds = {str(option.range) for option in slot.any_of or []}
            if a.get("es_type") in ES_NUMBERS and not kinds & {"integer", "float"}:
                found.append(f"{where}: its `es_type` is a number, so it is `any_of` a number and a string")
            if a.get("es_type") == "boolean" and "boolean" not in kinds:
                found.append(f"{where}: its `es_type` is boolean, so it is `any_of` a boolean and a string")
            if native and (a.get("ecs_also") or a.get("ecs_fallback")):
                found.append(f"{where}: `ecs_also` and `ecs_fallback` are for fields with an `ecs_field`")
        for name in model.header:
            override = model.header_override(obj, name)
            if override is None or name == "car_action":
                continue
            for key in check(f"{cname}.{name}", override, "slot"):
                if key in VOCABULARY["slot"] and key not in HEADER_OVERRIDES:
                    found.append(f"{cname}.{name}: an object may add {', '.join(HEADER_OVERRIDES)} to a header "
                                 f"column's home, not `{key}`: the home is the header's")
        for name in cls.slot_usage:
            if name not in model.header:
                found.append(f"{cname}: `slot_usage` names {name}, which is not a header column")
    for rows, cname in model.rows.items():
        cls = model.view.get_class(cname)
        ann = check(cname, cls, "class")
        if not _SNAKE.match(rows):
            found.append(f"{cname}: `car_rows` is lowercase snake_case")
        for key in ("es_data_stream", "es_dataset", "es_document_id", "es_document_id_note"):
            if not ann.get(key):
                found.append(f"{cname}: a row names its `{key}`")
        if ann.get("es_data_stream") != f"logs-{ann.get('es_dataset')}-*":
            found.append(f"{cname}: `es_data_stream` is logs-<es_dataset>-*")
        for part in _recipe_columns(str(ann.get("es_document_id", ""))):
            if part not in cls.attributes:
                found.append(f"{cname}: `es_document_id` names {part}, which is not one of its columns")
        for fname, slot in cls.attributes.items():
            where = f"{cname}.{fname}"
            if not _SNAKE.match(fname):
                found.append(f"{where}: a name is lowercase snake_case")
            if not slot.description:
                found.append(f"{where}: a column has a description")
            a = check(where, slot, "slot")
            if not (a.get("ecs_field") and a.get("es_type")):
                found.append(f"{where}: a column states its `ecs_field` and its `es_type`")
            if bool(a.get("ecs_also")) != bool(a.get("es_also_type")):
                found.append(f"{where}: `ecs_also` and `es_also_type` come together")
            for key in sorted(set(a) - {"ecs_field", "es_type", "ecs_also", "es_also_type", "ecs_note"}):
                if key in VOCABULARY["slot"]:
                    found.append(f"{where}: `{key}` is not for a column of a row that is not an object's")
    if len(model.car_db_key()) != 1:
        found.append(f"{CAR_DB_CLASS}: a row has one key, an `identifier`: it has {len(model.car_db_key())}")
    for cname in [CAR_DB_CLASS, *model.car_db_tables.values()]:
        cls = model.view.get_class(cname)
        check(cname, cls, "class")
        for fname, slot in cls.attributes.items():
            where = f"{cname}.{fname}"
            if not _SNAKE.match(fname):
                found.append(f"{where}: a name is lowercase snake_case")
            if not slot.description:
                found.append(f"{where}: a column has a description")
            if check(where, slot, "slot"):
                found.append(f"{where}: a car.db is read, not loaded into Elasticsearch: its columns state no home")
    for where, es_type in _stated_types(model):
        if es_type not in ES_TYPES:
            found.append(f"{where}: `es_type` {es_type} is not one of {', '.join(ES_TYPES)}")
    for path, types in sorted(_path_types(model).items()):
        if len(types) > 1:
            said = "; ".join(f"{t} ({', '.join(sorted(where))})" for t, where in sorted(types.items()))
            found.append(f"{path}: one field in Elasticsearch has one type, and this one is given several: {said}")
    return found


def _stated_types(model: Model):
    """(where, type) for every `es_type` and `es_also_type` the schema states."""
    classes = [HEADER_CLASS] + list(model.objects.values()) + list(model.rows.values())
    for cname in classes:
        for fname, slot in model.view.get_class(cname).attributes.items():
            a = _annotations(slot)
            for key in ("es_type", "es_also_type"):
                if a.get(key):
                    yield f"{cname}.{fname}", str(a[key])


def _path_types(model: Model) -> dict[str, dict[str, set[str]]]:
    """{path in Elasticsearch: {type: the fields that give it that type}}, over every home and
    every copy the schema names. A field's home has its `es_type`, a keyword if it states none.
    A copy of an object's field has the field's type; a copy of a column of a row that is not an
    object's has its `es_also_type`; a copy of a header column is a keyword."""
    out: dict[str, dict[str, set[str]]] = {}

    def add(path, es_type, where) -> None:
        out.setdefault(str(path), {}).setdefault(str(es_type), set()).add(where)

    for name in model.header:
        a = _annotations(model.header_slot(name))
        if a.get("ecs_field"):
            add(a["ecs_field"], a.get("es_type", KEYWORD), f"{HEADER_CLASS}.{name}")
        for also in _list(a.get("ecs_also", "")):
            add(also, KEYWORD, f"{HEADER_CLASS}.{name}")
    for obj, cname in model.objects.items():
        for fname, slot in model.cls(obj).attributes.items():
            a = _annotations(slot)
            if fname in model.header or not a.get("ecs_field"):
                continue
            for path in [a["ecs_field"]] + _list(a.get("ecs_also", "")):
                add(path, a.get("es_type", KEYWORD), f"{cname}.{fname}")
    for cname in model.rows.values():
        for fname, slot in model.view.get_class(cname).attributes.items():
            a = _annotations(slot)
            if a.get("ecs_field"):
                add(a["ecs_field"], a.get("es_type", KEYWORD), f"{cname}.{fname}")
            if a.get("ecs_also"):
                add(a["ecs_also"], a.get("es_also_type", KEYWORD), f"{cname}.{fname}")
    return out


def projection_types(model: Model) -> dict[str, dict]:
    """The Elasticsearch type of each path an object's field goes or is copied to, where it is
    not a keyword: {path: {"type": type}}, as the loader and the Elastic renderer look it up."""
    out = {}
    for obj in model.objects:
        for fname, slot in model.cls(obj).attributes.items():
            a = _annotations(slot)
            if fname in model.header or not a.get("ecs_field") or a.get("es_type", KEYWORD) == KEYWORD:
                continue
            for path in [str(a["ecs_field"])] + _list(a.get("ecs_also", "")):
                out[path] = {"type": str(a["es_type"])}
    return dict(sorted(out.items()))


def _recipe_columns(recipe: str) -> list[str]:
    """The columns a document id is made from: the `|`-joined arguments of sha1(...), or the
    one column the recipe names."""
    m = re.match(r"^sha1\((.*)\)$", recipe.strip())
    return [part.strip() for part in (m.group(1) if m else recipe).split("|") if part.strip()]


def go_model(model: Model) -> str:
    """The model as the Go engine embeds it."""
    doc = {"generated_by": GENERATED_BY,
           "version": str(model.view.schema.version),
           "header": model.header,
           "objects": [{"name": obj, "fields": model.fields(obj), "actions": model.actions(obj)}
                       for obj in model.objects],
           "rows": {rows: model.columns(rows) for rows in model.rows},
           "car_db": {"key": model.car_db_key()[0],
                      "header": [name for name in model.car_db if name not in model.car_db_key()],
                      "tables": {table: list(model.view.get_class(cname).attributes)
                                 for table, cname in model.car_db_tables.items()}}}
    return json.dumps(doc, indent=1) + "\n"


def projection_object(model: Model, obj: str) -> dict:
    """One object's projection to ECS, as the loader reads it."""
    cls = model.cls(obj)
    ann = _annotations(cls)
    enum = model.action_enum(obj)
    values = {action: _annotations(value) for action, value in enum.permissible_values.items()}
    defaults: dict = {"category": _list(ann["ecs_category"]),
                      "type_by_action": {action: _list(a["ecs_event_type"])
                                         for action, a in values.items() if a.get("ecs_event_type")}}
    outcomes = {action: str(a["ecs_event_outcome"]) for action, a in values.items() if a.get("ecs_event_outcome")}
    if outcomes:
        defaults["outcome_from_action"] = outcomes
    if ann.get("ecs_outcome_from_field"):
        defaults["outcome_from_field"] = str(ann["ecs_outcome_from_field"])

    fields = []
    for fname, slot in cls.attributes.items():
        if fname in model.header:
            continue
        a = _annotations(slot)
        entry: dict = {"car": fname}
        if _truthy(a.get("es_native", "")):
            entry.update(native=True, type=str(a["es_type"]), rationale=str(a["es_rationale"]))
        else:
            entry["ecs"] = str(a["ecs_field"])
            if _truthy(a.get("ecs_fallback", "")):
                entry["fallback"] = True
            if a.get("ecs_also"):
                entry["also"] = _list(a["ecs_also"])
        if a.get("ecs_note"):
            entry["note"] = str(a["ecs_note"])
        fields.append(entry)

    doc = {"object": obj, "data_stream": str(ann["es_data_stream"]), "event_defaults": defaults, "fields": fields}
    usage = _annotations(cls.slot_usage["car_action"])
    if usage.get("ecs_derived_field"):
        doc["derived"] = [{"ecs": str(usage["ecs_derived_field"]), "from": "car_action",
                           "note": str(usage["ecs_derived_note"])}]
    return doc


def projection_header(model: Model) -> dict:
    """The header's projection to ECS, as the loader reads it: by column, in stored order."""
    out = {}
    for name in model.header:
        slot = model.header_slot(name)
        a = _annotations(slot)
        entry: dict = {"ecs": str(a["ecs_field"]), "type": str(a["es_type"])}
        if a.get("ecs_also"):
            entry["also"] = _list(a["ecs_also"])
        enum = model.enum_of(slot)
        if enum is not None:
            values = {v: float(_annotations(pv)["es_value"])
                      for v, pv in enum.permissible_values.items() if "es_value" in _annotations(pv)}
            if values:
                entry["values"] = values
        if a.get("ecs_note"):
            entry["note"] = str(a["ecs_note"])
        per_object = {}
        for obj in model.objects:
            override = model.header_override(obj, name)
            o = _annotations(override) if override is not None and name != "car_action" else {}
            mine: dict = {}
            if o.get("ecs_also"):
                mine["also"] = _list(o["ecs_also"])
            if _truthy(o.get("ecs_fallback", "")):
                mine["fallback"] = True
            if o.get("ecs_note"):
                mine["note"] = str(o["ecs_note"])
            if mine:
                per_object[obj] = mine
        if per_object:
            entry["per_object"] = per_object
        out[name] = entry
    return out


def projection_rows(model: Model, rows: str) -> dict:
    """The projection to ECS of a row that is not an object's, as the loader reads it."""
    cls = model.view.get_class(model.rows[rows])
    ann = _annotations(cls)
    dataset = str(ann["es_dataset"])
    fields = []
    for fname, slot in cls.attributes.items():
        a = _annotations(slot)
        entry: dict = {"car": fname, "ecs": str(a["ecs_field"]), "type": str(a["es_type"])}
        if a.get("ecs_also"):
            entry.update(also=str(a["ecs_also"]), also_type=str(a["es_also_type"]))
        if a.get("ecs_note"):
            entry["note"] = str(a["ecs_note"])
        fields.append(entry)
    return {"object": dataset.split(".", 1)[1], "stream": str(ann["es_data_stream"]), "dataset": dataset,
            "document_id": {"recipe": str(ann["es_document_id"]), "note": str(ann["es_document_id_note"])},
            "fields": fields}


def projection(model: Model) -> str:
    """The header's projection, every object's and each other row's, as the loader and the
    Elastic renderer read them."""
    doc = {"generated_by": GENERATED_BY,
           "header": projection_header(model),
           "objects": {obj: projection_object(model, obj) for obj in model.objects},
           "rows": {rows: projection_rows(model, rows) for rows in model.rows},
           "ecs_types": projection_types(model)}
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def outputs(model: Model) -> dict[str, str]:
    """Every generated file, by its path below the repository's root."""
    return {GO_MODEL: go_model(model), GO_SHARED_MODEL: go_model(model), PROJECTION: projection(model)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m SSOT.utils.generator.build", description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="write nothing: fail if a generated file differs from the schema, or the schema breaks a rule")
    args = ap.parse_args(argv)

    model = Model()
    broken = problems(model)
    for line in broken:
        print(f"schema: {line}", file=sys.stderr)
    if broken:
        return 1

    stale = []
    for rel, text in outputs(model).items():
        path = os.path.join(ROOT, rel)
        try:
            with open(path, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current == text:
            continue
        stale.append(rel)
        if not args.check:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("wrote", rel)
    if args.check and stale:
        for rel in stale:
            print(f"{rel} differs from the schema: run python -m SSOT.utils.generator.build", file=sys.stderr)
        return 1
    if args.check:
        print(f"generated files OK: {len(outputs(model))} match the schema "
              f"({len(model.objects)} objects, {len(model.header)} header columns, "
              f"{len(model.rows)} other kinds of row)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
