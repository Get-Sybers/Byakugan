"""Build every generated file from the schema in `SSOT/model/`.

The schema (LinkML, `SSOT/model/byakugan.yaml` and the modules it imports) is
the one place a field, a closed set of values, or where a field goes in
Elasticsearch and in STIX is written. What the two need besides is in one small
hand-written file each, `SSOT/model/projection/elasticsearch.yml` and
`SSOT/model/stix/conventions.yml`. This writes what each consumer uses of them:

    go/internal/notes/notes.go              the names of what the engine adds to a row's `native`
                                            (note_files.py)
    go/internal/carmodel/car_model.json     the Go engine's model: the header, each object's
                                            fields and actions, how the values of a column are
                                            written (forms.py), the columns of the
                                            relationship, inferred-node and content-node
                                            rows, and the tables of a car.db. Programs outside
                                            the engine have it from the package go/carmodel.
                                            testdata/forms.json there is for its test
    go/carmodel/types.go                    a Go struct for each class, in that package, and
                                            testdata/fixtures.json, the fixtures for its test
    elastic/loader/car_models.py            a Pydantic model for each class (row_types.py)
    elastic/loader/car_rows.schema.json     the JSON Schema of each kind of stored row, which
                                            the loader checks a row against (row_types.py), with
                                            the kind of each note in its `native`
    elastic/loader/car_projection.json      the loader's projection to ECS of the header, of
                                            each object's fields, of those three rows and of
                                            the row of the relationship lookup index
    elastic/elasticsearch/                  the templates of every stream and of that index
                                            (elastic_templates.py)
    elastic/kibana/                         the Byakugan Kibana space (kibana_space.py)
    go/internal/rules/                      the relationship rules, as JSON (rule_files.py)
    go/internal/authoring/identity.json     the identity registry and its vectors, as JSON,
                                            with the well-known accounts, which are also in
                                            go/internal/rules/accounts.json, and
                                            go/internal/ids/namespaces.go, what the ids are
                                            made under (identity_files.py)
    go/internal/authoring/parsers.json      which maps read a file, by its name (evidence_files.py)
    go/l1physical/                          the table of the registry of a case's evidence, as DDL and as a
                                            Go type, and go/internal/registry/registry.go, its names for
                                            the engine (registry_files.py)
    stix/car_projection.json                the exporter's projection to STIX of every row
                                            (stix_files.py)
    stix/schemas/                           what a STIX bundle is held to (stix_schemas.py)

    python -m SSOT.utils.generator.build            write them
    python -m SSOT.utils.generator.build --check    fail if one differs from the schema, if
                                                    a folder of generated files holds one
                                                    that is not generated, or if the schema
                                                    breaks one of its own rules, or if
                                                    the rules, the identities or the lists
                                                    of the evidence do, or if a file is in no
                                                    layer, or refers to one it may not
                                                    (layers.py)

A generated file is never edited: `--check` runs in `make drift` and in CI.
A target's own hints are annotations with that target's prefix (`ecs_`,
`es_`, `stix_`), and `VOCABULARY` below is the whole set: an annotation that is not in
it fails the check.

Needs LinkML (a development dependency) and gofmt. Nothing that runs in the
image imports this module or LinkML: the image uses the generated files.
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import re
import sys

import yaml
from linkml_runtime.utils.schemaview import SchemaView

from SSOT.utils import tree
from SSOT.utils.generator import (elastic_templates, evidence_files, forms, identity_files, kibana_space, layers, note_files,
                                  registry_files, row_types, rule_files, stix_files, stix_schemas)

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
SCHEMA = os.path.join(ROOT, "SSOT", "model", "byakugan.yaml")
FIXTURES = os.path.join(ROOT, "SSOT", "fixtures")
GO_MODEL = os.path.join("go", "internal", "carmodel", "car_model.json")
FORM_FIXTURES = os.path.join("go", "internal", "carmodel", "testdata", "forms.json")
PROJECTION = os.path.join("elastic", "loader", "car_projection.json")
# the folders that hold nothing but generated files
GENERATED_FOLDERS = (os.path.join("elastic", "elasticsearch"), os.path.join("elastic", "kibana"), os.path.join("stix", "schemas"))
GENERATED_BY = "python -m SSOT.utils.generator.build (from SSOT/model/byakugan.yaml). DO NOT EDIT."
HEADER_CLASS = "CarRow"
CAR_DB_CLASS = "CarDbRow"
LOOKUP_CLASS = "RelationshipEnd"

# Every annotation the schema may carry, by what it sits on, and what it means.
VOCABULARY = {
    "class": {
        "car_object": "the object's name on a row (`car_object`) and in file and stream names",
        "car_rows": "for a row that is not an object's: its name in its file's name, `car_<name>.jsonl`",
        "es_data_stream": "the data stream its rows are loaded into",
        "es_dataset": "for a row that is not an object's: its dataset, `car.<short name>`",
        "es_lookup_index": "for the row of a lookup index: the index's name, before its namespace",
        "es_document_id": "how a document's id is made from the row's columns. Every object's rows take the "
                          "header class's, in which `<object>` is the object's name",
        "es_document_id_note": "why the document id is made that way",
        "car_db_table": "for a table of a car.db that is not an object's: its name",
        "car_notes": "for what the engine adds to a source's own record: the column of the header that the record is in",
        "sqlite_file": "for the row of a SQLite file of its own: the file's name",
        "sqlite_table": "for such a row: the name of its table",
        "sqlite_version": "for such a row: the version of its table, which the file has as its `user_version`. It goes up "
                          "when anything of the table changes",
        "sqlite_index": "for such a row: the index of its table, by its name, with its columns in brackets",
        "ecs_category": "its `event.category`: one value, or several separated by commas",
        "ecs_outcome_from_field": "the field whose value decides `event.outcome`",
        "ecs_note": "for an object: what decided the homes of its fields",
        "attack_elements": "the data elements of ATT&CK that are the same thing, by their names there, separated "
                           "by commas. An object without one is not in ATT&CK",
        "stix_type": "the type of STIX object that the thing a row is about becomes. The header class's is what "
                     "every row becomes besides, the observation of it",
        "stix_relationship_end": "`observed-data`, for an object that is an event and not a thing: its relationships "
                                 "end on the observation",
    },
    "slot": {
        "ecs_field": "the ECS field the value goes to",
        "ecs_fallback": "true: the value goes to `ecs_field` only when the field that owns it is empty",
        "ecs_also": "ECS fields the value is copied to as well, separated by commas",
        "es_also_type": "on a column of a row that is not an object's: the Elasticsearch type of its copy",
        "ecs_note": "what a reader of the projection has to know about this field",
        "es_native": "true: ECS has no home for it, so it is kept under `car.<object>.<field>`",
        "es_type": "the Elasticsearch type of the value where it goes. A field with an `ecs_field` states it "
                   "when it is not what its range gives: a keyword for text, a long for an integer, a boolean "
                   "for a truth value. A native field and a column always state it",
        "es_rationale": "why a native field has no ECS home",
        "es_join_key": "true: on a column of a lookup index's row, a LOOKUP JOIN matches on where it goes",
        "ecs_separator": "for a text that is a list in ECS: what stands between its parts",
        "ecs_derived_field": "an ECS field that is made of this one's word: of each word's `ecs_value`",
        "stix_path": "where the value goes in STIX, as the object paths of its patterns are written: "
                     "`process:image_ref.name`. A column in brackets names another object of the observation than the "
                     "row's own: `process[owning_guid]:pid`",
        "stix_also": "paths the value goes to as well, separated by commas, where no column of their own fills them",
        "stix_fallback": "true: the value goes there only when the column that owns the path is empty",
        "stix_else": "where the value goes when the object that `stix_path` leads to cannot be made",
        "stix_native": "true: STIX has no property for it, so it is kept on the observation, under `x_car_fields`",
        "stix_skip": "true: on a column of a row that is not an object's: it is not in a bundle as such",
        "stamped": "true: on a column of the registry of a case's evidence: a record of the asset is given its value, where "
                   "it has none of its own",
        "noted_on": "on a note of the engine: the objects whose rows can have it, separated by commas. Without it, a row "
                    "of any object can",
    },
    "value": {
        "ecs_event_type": "the `event.type` of a row with this action: one value, or several separated by commas",
        "ecs_event_outcome": "the `event.outcome` of a row with this action",
        "ecs_value": "what the word is in the `ecs_derived_field` of its column",
        "es_value": "the number the value is stored as in Elasticsearch, beside the word itself",
        "stix_value": "what the word is in STIX, where it is another word there, a number or a truth value",
        "stix_time": "the property of the row's own object that takes the time of a row with this action",
        "attack_elements": "for a kind of content node: as for an object",
        "stix_native": "true: STIX has no such word, so a value that is it is kept on the observation",
    },
    "type": {
        "around": "characters that a source may have around a value, which are taken off",
        "letters": "`lower` or `upper`: the case that the letters of a value are in",
        "dash": "what stands in a value where a source has a dash",
        "read_as": "`address`: a value is an IP address, and is written in the short form of one",
        "starts_with": "the closed set that the first part of a value is a word of, where it is one of them",
        "es_type": "the Elasticsearch type of a field with this range, where it is not a keyword",
    },
    "layer": {
        "feeds": "the layer that a value goes to next",
        "acts_on": "the layers that its rules are about, separated by commas",
        "made_from": "for the projection: the layer it is made from",
        "around": "true: it is around all the others",
        "written_in": "what else of the layer is written by hand, and has no shape in the schema, separated by commas",
        "read_more": "the pages about it, separated by commas",
    },
}
# What an object may add, for its own rows, to the home of a header column.
HEADER_OVERRIDES = ("ecs_also", "ecs_fallback", "ecs_note", "stix_also", "stix_fallback")
# The Elasticsearch types a value may be given, and what each says of the value itself.
ES_TYPES = ("keyword", "text", "long", "double", "float", "boolean", "date", "ip", "flattened")
ES_NUMBERS = ("long", "double", "float")
KEYWORD = "keyword"
# The kinds of value an object's field may have, by its range, and the Elasticsearch type of each.
# The engine gives every value its column's kind (go/internal/kinds), so it knows each of these. A text with a
# form of its own has a type or a closed set of the schema as its range (forms.py).
RANGE_TYPES = {"string": KEYWORD, "integer": "long", "boolean": "boolean"}
# What a path in Elasticsearch may start with: ECS 8.x's field sets and base fields, against a slip
# such as `proccess.name` (the ECS schema itself is not vendored), and the one namespace of our own.
ECS_FIELD_SETS = frozenset("""
    @timestamp labels message tags agent as client cloud code_signature container data_stream destination device
    dll dns ecs elf email error event faas file geo group hash host http interface log macho network observer
    orchestrator organization os package pe process registry related risk rule server service source threat tls
    trace transaction url user user_agent vlan vulnerability x509""".split())
OWN_NAMESPACE = "car"
OUTCOMES = ("success", "failure", "unknown")
_SNAKE = re.compile(r"^[a-z][a-z0-9_]*$")
_PATH = re.compile(r"^(@timestamp|[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*)$")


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

    header_class = HEADER_CLASS
    annotations = staticmethod(_annotations)

    def __init__(self, path: str = SCHEMA):
        self.path = path
        self.view = SchemaView(path)
        self.view.schema.version = tree.version()       # the release's: the schema has none of its own
        # what Elasticsearch needs that the schema does not say
        with open(os.path.join(os.path.dirname(path), "projection", "elasticsearch.yml"), encoding="utf-8") as fh:
            self.elasticsearch: dict = yaml.safe_load(fh)
        self.header = list(self.view.get_class(HEADER_CLASS).attributes)
        self.rules = rule_files.Rules(os.path.dirname(path))
        self.identity = identity_files.Identity(os.path.dirname(path))
        self.lists = evidence_files.Lists(os.path.dirname(path))
        self.layers = layers.Layers(os.path.dirname(path))
        self.standard = stix_files.Standard(os.path.dirname(path))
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

    @functools.cached_property
    def forms(self) -> dict[str, dict]:
        """How the values of a field are written, by the type or the closed set that is its range."""
        return forms.forms(self)

    def kinds(self, slots: dict) -> dict[str, str]:
        """The kind of each of the fields that is not text: `integer`, `boolean`, or `list`, of texts.
        A closed set of words is text too. A car.db's `owning_offset`, which may be a number or a
        text, has no kind and is not listed."""
        return {name: "list" if slot.multivalued else _range(slot) for name, slot in slots.items()
                if slot.multivalued or _range(slot) in ("integer", "boolean")}

    def es_type(self, range_: str) -> str | None:
        """The Elasticsearch type of a value by the range of its field, None for a range that a field cannot have."""
        t = self.view.all_types().get(range_)
        return RANGE_TYPES.get(range_) or (str(_annotations(t).get("es_type", KEYWORD)) if t is not None and t.typeof
                                           else KEYWORD if range_ in self.view.all_enums() else None)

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

    def fixture_class(self, name: str, row: dict) -> str:
        """The class a fixture is a row of: the one its `car_object` names, or, for a row that is not
        an object's, the one whose name in its file's name starts the fixture's."""
        return self.objects[row["car_object"]] if "car_object" in row else self.rows[name.split(".", 1)[0]]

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

    def lookup(self) -> dict:
        """The columns of the relationship lookup index's row."""
        return self.view.get_class(LOOKUP_CLASS).attributes

    def attack_elements(self, name: str) -> list[str]:
        """The data elements of ATT&CK that an object is, or a kind of content node."""
        kinds = self.view.get_enum("ContentKind").permissible_values
        return _list(_annotations(self.cls(name) if name in self.objects else kinds[name]).get("attack_elements", ""))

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

    def path(where: str, value, own: bool) -> None:
        """A path in Elasticsearch is dotted lowercase, in ECS or (`own`) in our namespace."""
        root = str(value).split(".", 1)[0]
        if not _PATH.match(str(value)) or (root != OWN_NAMESPACE and root not in ECS_FIELD_SETS):
            found.append(f"{where}: {value} is not a field of ECS")
        elif root == OWN_NAMESPACE and not own:
            found.append(f"{where}: {value} is ours, not a field of ECS: a field that ECS has no home for is `es_native`")

    def document_id(cname: str, ann: dict, columns) -> None:
        for key in ("es_document_id", "es_document_id_note"):
            if not ann.get(key):
                found.append(f"{cname}: a row names its `{key}`")
        for part in _recipe_columns(str(ann.get("es_document_id", ""))):
            if part not in columns:
                found.append(f"{cname}: `es_document_id` names {part}, which is not one of its columns")

    for enum in model.view.all_enums().values():
        for word, value in enum.permissible_values.items():
            check(f"{enum.name}.{word}", value, "value")
    for name, t in model.view.all_types().items():
        check(f"type {name}", t, "type")
    for name, layer in model.view.all_subsets().items():
        check(f"layer {name}", layer, "layer")
    document_id(HEADER_CLASS, check(HEADER_CLASS, model.view.get_class(HEADER_CLASS), "class"),
                {"<object>", *model.header, *(f for obj in model.objects for f in model.fields(obj))})
    for name in model.header:
        where, slot = f"{HEADER_CLASS}.{name}", model.header_slot(name)
        if not _SNAKE.match(name):
            found.append(f"{where}: a name is lowercase snake_case")
        if not slot.description:
            found.append(f"{where}: a column has a description")
        a = check(where, slot, "slot")
        if not (a.get("ecs_field") and a.get("es_type")):
            found.append(f"{where}: a header column states its `ecs_field` and its `es_type`")
        for home in _homes(a):
            path(where, home, own=True)
        for key in sorted(set(a) - {"ecs_field", "es_type", "ecs_also", "ecs_note"}):
            if key in VOCABULARY["slot"] and not key.startswith("stix_"):
                found.append(f"{where}: `{key}` is not for a header column")
        enum = model.enum_of(slot)
        if enum is not None:
            numbered = [v for v, pv in enum.permissible_values.items() if "es_value" in _annotations(pv)]
            if numbered and len(numbered) != len(enum.permissible_values):
                found.append(f"{enum.name}: every value has an `es_value`, or none has")
    for obj, cname in model.objects.items():
        cls = model.cls(obj)
        ann = check(cname, cls, "class")
        for key in ("es_data_stream", "ecs_category"):
            if not ann.get(key):
                found.append(f"{cname}: an object names its `{key}`")
        if ann.get("es_data_stream") != f"logs-car.{obj}-*":
            found.append(f"{cname}: `es_data_stream` is logs-car.{obj}-*")
        if cls.is_a != HEADER_CLASS:
            found.append(f"{cname}: an object is_a {HEADER_CLASS}")
        enum = model.action_enum(obj)
        if enum is None or not enum.permissible_values:
            found.append(f"{cname}: `car_action` has no enum of actions")
            continue
        for action, value in enum.permissible_values.items():
            a = _annotations(value)
            if not a.get("ecs_event_type"):
                found.append(f"{enum.name}.{action}: an action names its `ecs_event_type`")
            if a.get("ecs_event_outcome", OUTCOMES[0]) not in OUTCOMES:
                found.append(f"{enum.name}.{action}: `ecs_event_outcome` is one of {', '.join(OUTCOMES)}")
        usage = check(f"{cname}.car_action", cls.slot_usage["car_action"], "slot")
        if usage.get("ecs_derived_field"):
            path(f"{cname}.car_action", usage["ecs_derived_field"], own=False)
        for action, value in enum.permissible_values.items():
            if ("ecs_value" in _annotations(value)) != bool(usage.get("ecs_derived_field")):
                found.append(f"{enum.name}.{action}: every action has an `ecs_value` where the class has an "
                             "`ecs_derived_field`, and none has where it has none")
        outcome_field = ann.get("ecs_outcome_from_field")
        if outcome_field and outcome_field not in cls.attributes:
            found.append(f"{cname}: `ecs_outcome_from_field` names {outcome_field}, which is not one of its fields")
        elif outcome_field and _range(cls.attributes[outcome_field]) != "boolean":
            found.append(f"{cname}.{outcome_field}: `event.outcome` is worked out from it, so it is a boolean")
        owners: dict[str, list[tuple[str, bool]]] = {}      # {home: (field, whether it is a fallback)}
        for fname, slot in cls.attributes.items():
            where = f"{cname}.{fname}"
            if not _SNAKE.match(fname):
                found.append(f"{where}: a name is lowercase snake_case")
            if not slot.description:
                found.append(f"{where}: a field has a description")
            a = check(where, slot, "slot")
            if fname in model.header:
                continue          # a header column declared again: checked with the overrides below
            for home in _homes(a):
                path(where, home, own=False)
            if a.get("ecs_field"):
                owners.setdefault(str(a["ecs_field"]), []).append((fname, _truthy(a.get("ecs_fallback", ""))))
            native, home = _truthy(a.get("es_native", "")), a.get("ecs_field")
            if native == bool(home):
                found.append(f"{where}: a field has an `ecs_field`, or is `es_native`, and not both")
            if native and not (a.get("es_type") and a.get("es_rationale")):
                found.append(f"{where}: a native field states its `es_type` and its `es_rationale`")
            if not native and a.get("es_rationale"):
                found.append(f"{where}: `es_rationale` is for native fields")
            # one kind of value, whatever the source wrote: the engine gives it that kind
            if slot.any_of or model.es_type(_range(slot)) is None:
                found.append(f"{where}: a field has one kind of value, its `range`: {', '.join(RANGE_TYPES)}, or a type or a "
                             "closed set of car/types.yaml")
                continue
            if slot.multivalued and _range(slot) != "string":
                found.append(f"{where}: a list is of texts")
            if not native and a.get("es_type") == model.es_type(_range(slot)):
                found.append(f"{where}: {a['es_type']} is what its range gives: leave the `es_type` out")
            if a.get("es_type") in ES_NUMBERS and _range(slot) != "integer":
                found.append(f"{where}: its `es_type` is a number, so its `range` is integer")
            if a.get("es_type") == "boolean" and _range(slot) != "boolean":
                found.append(f"{where}: its `es_type` is boolean, so its `range` is too")
            if a.get("es_type") == "ip" and model.es_type(_range(slot)) != "ip":
                found.append(f"{where}: its `es_type` is ip, so its `range` is an address")
            if "ecs_separator" in a and (native or _range(slot) != "string" or slot.multivalued):
                found.append(f"{where}: `ecs_separator` is for a text that has an `ecs_field`")
            if native and (a.get("ecs_also") or a.get("ecs_fallback")):
                found.append(f"{where}: `ecs_also` and `ecs_fallback` are for fields with an `ecs_field`")
        for home, fields in owners.items():
            if len([f for f, fallback in fields if not fallback]) != 1:
                found.append(f"{cname}: {home} is the home of {', '.join(f for f, _ in fields)}: one of them owns it, "
                             "and every other is an `ecs_fallback`")
        for name in model.header:
            override = model.header_override(obj, name)
            if override is None or name == "car_action":
                continue
            o = check(f"{cname}.{name}", override, "slot")
            for also in _list(o.get("ecs_also", "")):
                path(f"{cname}.{name}", also, own=True)
            for key in o:
                if key in VOCABULARY["slot"] and key not in HEADER_OVERRIDES:
                    found.append(f"{cname}.{name}: an object may add {', '.join(HEADER_OVERRIDES)} to a header "
                                 f"column's home, not `{key}`: the home is the header's")
        for name in cls.slot_usage:
            if name not in model.header:
                found.append(f"{cname}: `slot_usage` names {name}, which is not a header column")
    for rows, cname in [*model.rows.items(), (None, LOOKUP_CLASS)]:
        cls = model.view.get_class(cname)
        ann = check(cname, cls, "class")
        if rows is None:
            if not ann.get("es_lookup_index"):
                found.append(f"{cname}: the row of a lookup index names its `es_lookup_index`")
            if not any(_truthy(_annotations(slot).get("es_join_key", "")) for slot in cls.attributes.values()):
                found.append(f"{cname}: the row of a lookup index has a column that is an `es_join_key`")
        else:
            if not _SNAKE.match(rows):
                found.append(f"{cname}: `car_rows` is lowercase snake_case")
            for key in ("es_data_stream", "es_dataset"):
                if not ann.get(key):
                    found.append(f"{cname}: a row names its `{key}`")
            if ann.get("es_data_stream") != f"logs-{ann.get('es_dataset')}-*":
                found.append(f"{cname}: `es_data_stream` is logs-<es_dataset>-*")
        document_id(cname, ann, cls.attributes)
        for fname, slot in cls.attributes.items():
            where = f"{cname}.{fname}"
            if not _SNAKE.match(fname):
                found.append(f"{where}: a name is lowercase snake_case")
            if not slot.description:
                found.append(f"{where}: a column has a description")
            a = check(where, slot, "slot")
            if not (a.get("ecs_field") and a.get("es_type")):
                found.append(f"{where}: a column states its `ecs_field` and its `es_type`")
            for home in _homes(a):
                path(where, home, own=True)
            if bool(a.get("ecs_also")) != bool(a.get("es_also_type")):
                found.append(f"{where}: `ecs_also` and `es_also_type` come together")
            # a lookup row's column has one home: a value that goes to two fields is two columns
            allowed = {"ecs_field", "es_type", "ecs_note"} | ({"es_join_key"} if rows is None else {"ecs_also", "es_also_type"})
            for key in sorted(set(a) - allowed):
                if key in VOCABULARY["slot"] and not key.startswith("stix_"):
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
    check(registry_files.CLASS, model.view.get_class(registry_files.CLASS), "class")
    found += [*registry_files.problems(model), *note_files.problems(model), *_settings_problems(model.elasticsearch)]
    if note_files.misread(model):
        return found                        # the rules are held to the notes
    noted = note_files.class_of(model)
    check(noted, model.view.get_class(noted), "class")
    for name, slot in note_files.notes(model).items():
        check(f"{noted}.{name}", slot, "slot")
    for where, es_type in _stated_types(model):
        if es_type not in ES_TYPES:
            found.append(f"{where}: `es_type` {es_type} is not one of {', '.join(ES_TYPES)}")
    for path, types in sorted(_path_types(model).items()):
        if len(types) > 1:
            said = "; ".join(f"{t} ({', '.join(sorted(where))})" for t, where in sorted(types.items()))
            found.append(f"{path}: one field in Elasticsearch has one type, and this one is given several: {said}")
    if misread := [*layers.problems(model.layers), *forms.problems(model)]:
        return [*found, *misread]           # the rest takes the model apart by these
    return [*found, *rule_files.problems(model.rules, model), *identity_files.problems(model.identity, model, ROOT),
            *evidence_files.problems(model.lists, model), *stix_files.problems(model)]


def _range(slot) -> str:
    return str(slot.range or "string")


def _type_of(model: Model, slot) -> str:
    """The Elasticsearch type of an object's field: the one it states, or what its range gives."""
    return str(_annotations(slot).get("es_type") or model.es_type(_range(slot)) or KEYWORD)


def _homes(annotations: dict) -> list[str]:
    """Where a column or a field goes in Elasticsearch: its home and its copies."""
    return _list(annotations.get("ecs_field", "")) + _list(annotations.get("ecs_also", ""))


def _settings_problems(settings: dict) -> list[str]:
    """What is wrong with the hand-written file beside the schema."""
    where, found = "projection/elasticsearch.yml", []
    if set(settings) != {"contract", "constants", "stamped", "index_templates", "lookup_index"}:
        return [f"{where}: it has `contract`, `constants`, `stamped`, `index_templates` and `lookup_index`, and nothing else"]
    needed = {"event.kind", "event.module", "event.dataset", "data_stream.type", "data_stream.dataset", "ecs.version"}
    for path in sorted(needed - set(settings["constants"])):
        found.append(f"{where}: `constants` has no {path}, which every data stream's document carries")
    for path in ("event.dataset", "data_stream.dataset"):
        if settings["constants"].get(path, "car.<object>") != "car.<object>":
            found.append(f"{where}: {path} is car.<object>: a stream that is not an object's puts its own dataset there")
    for path, es_type in settings["stamped"].items():
        if es_type not in (*ES_TYPES, "constant_keyword"):
            found.append(f"{where}: {path} has no such type as {es_type}")
    if (settings["lookup_index"].get("settings") or {}).get("index.mode") != "lookup":
        found.append(f"{where}: a lookup index sets `index.mode: lookup`: ES|QL joins no other")
    return found


def _stated_types(model: Model):
    """(where, type) for every `es_type` and `es_also_type` the schema states."""
    classes = [HEADER_CLASS] + list(model.objects.values()) + list(model.rows.values()) + [LOOKUP_CLASS]
    for cname in classes:
        for fname, slot in model.view.get_class(cname).attributes.items():
            a = _annotations(slot)
            for key in ("es_type", "es_also_type"):
                if a.get(key):
                    yield f"{cname}.{fname}", str(a[key])


def _path_types(model: Model) -> dict[str, dict[str, set[str]]]:
    """{path in Elasticsearch: {type: the fields that give it that type}}, over every home and
    every copy the schema names. A field's home has its `es_type`, or what its range gives if it
    states none. A copy of an object's field has the field's type; a copy of a column of a row that
    is not an object's has its `es_also_type`; a copy of a header column is a keyword."""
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
                add(path, _type_of(model, slot), f"{cname}.{fname}")
    for cname in [*model.rows.values(), LOOKUP_CLASS]:
        for fname, slot in model.view.get_class(cname).attributes.items():
            a = _annotations(slot)
            if a.get("ecs_field"):
                add(a["ecs_field"], a.get("es_type", KEYWORD), f"{cname}.{fname}")
            if a.get("ecs_also"):
                add(a["ecs_also"], a.get("es_also_type", KEYWORD), f"{cname}.{fname}")
    for path, es_type in model.elasticsearch.get("stamped", {}).items():
        add(path, es_type, "projection/elasticsearch.yml")
    return out


def projection_types(model: Model) -> dict[str, dict]:
    """The Elasticsearch type of each path an object's field goes or is copied to, where it is
    not a keyword: {path: {"type": type}}, as the loader and the Elastic renderer look it up."""
    out = {}
    for obj in model.objects:
        for fname, slot in model.cls(obj).attributes.items():
            a = _annotations(slot)
            if fname in model.header or not a.get("ecs_field") or _type_of(model, slot) == KEYWORD:
                continue
            for path in [str(a["ecs_field"])] + _list(a.get("ecs_also", "")):
                out[path] = {"type": _type_of(model, slot)}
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
           "forms": model.forms,
           "written": forms.by_column(model),
           "objects": [{"name": obj, "fields": model.fields(obj), "kinds": model.kinds(model.cls(obj).attributes),
                        "actions": model.actions(obj)} for obj in model.objects],
           "rows": {rows: model.columns(rows) for rows in model.rows},
           "car_db": {"key": model.car_db_key()[0],
                      "header": [name for name in model.car_db if name not in model.car_db_key()],
                      "kinds": {name: kind for name, kind in model.kinds(model.car_db).items()
                                if name not in model.car_db_key()},
                      "tables": {table: list(model.view.get_class(cname).attributes)
                                 for table, cname in model.car_db_tables.items()}},
           "inherits": {"from_owning_process": model.rules.inherited["from_owning_process"]},
           "service_accounts": model.identity.service_accounts}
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
            if "ecs_separator" in a:
                entry["separator"] = str(a["ecs_separator"])
        if _range(slot) in model.forms:
            entry["form"] = _range(slot)
        if a.get("ecs_note"):
            entry["note"] = str(a["ecs_note"])
        fields.append(entry)

    doc = {"object": obj, "data_stream": str(ann["es_data_stream"]), "event_defaults": defaults, "fields": fields}
    usage = _annotations(cls.slot_usage["car_action"])
    if usage.get("ecs_derived_field"):
        doc["derived"] = [{"ecs": str(usage["ecs_derived_field"]), "from": "car_action",
                           "values": {action: str(a["ecs_value"]) for action, a in values.items()}}]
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
        if _range(slot) in model.forms:
            entry["form"] = _range(slot)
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
            "document_id": _document_id(cls), "fields": fields}


def _document_id(cls) -> dict:
    ann = _annotations(cls)
    return {"recipe": str(ann["es_document_id"]), "note": str(ann["es_document_id_note"])}


def projection_lookup(model: Model) -> dict:
    """The row of the relationship lookup index, as the loader reads it."""
    cls = model.view.get_class(LOOKUP_CLASS)
    fields, keys = [], []
    for fname, slot in model.lookup().items():
        a = _annotations(slot)
        fields.append({"car": fname, "ecs": str(a["ecs_field"]), "type": str(a["es_type"]),
                       **({"note": str(a["ecs_note"])} if a.get("ecs_note") else {})})
        if _truthy(a.get("es_join_key", "")):
            keys.append(str(a["ecs_field"]))
    return {"index": str(_annotations(cls)["es_lookup_index"]), "join_keys": keys,
            "document_id": _document_id(cls), "fields": fields}


def projection(model: Model) -> dict:
    """The projection to ECS of every row, as the loader reads it and the templates are made from."""
    return {"generated_by": GENERATED_BY,
            "contract": model.elasticsearch["contract"],
            "constants": model.elasticsearch["constants"],
            "document_id": _document_id(model.view.get_class(HEADER_CLASS)),
            "header": projection_header(model),
            "objects": {obj: projection_object(model, obj) for obj in model.objects},
            "rows": {rows: projection_rows(model, rows) for rows in model.rows},
            "lookup": projection_lookup(model),
            "ecs_types": projection_types(model)}


def outputs(model: Model) -> dict[str, str]:
    """Every generated file, by its path below the repository's root."""
    doc, schema = projection(model), model.view.schema
    templates = elastic_templates.Templates(doc, model.elasticsearch, f"{schema.name} {schema.version}")
    return {GO_MODEL: go_model(model),
            row_types.GO_TYPES: row_types.go_types(model.path),
            row_types.GO_FIXTURES: row_types.fixtures(FIXTURES, model.fixture_class),
            FORM_FIXTURES: json.dumps({"generated_by": GENERATED_BY, "values": forms.fixtures(FIXTURES)}, indent=1) + "\n",
            row_types.PYTHON_MODELS: row_types.python_models(model.path),
            row_types.ROW_SCHEMA: row_types.row_schema(model.path, model.objects, model.rows,
                                                       {note_files.column(model): functools.partial(note_files.kinds, model)}),
            PROJECTION: json.dumps(doc, indent=1, ensure_ascii=False) + "\n",
            **stix_files.files(model, GENERATED_BY), **stix_schemas.files(model),
            **rule_files.files(model.rules), **identity_files.files(model.identity), **evidence_files.files(model.lists),
            **registry_files.files(model, row_types.gofmt), **note_files.files(model, row_types.gofmt),
            **{os.path.join("elastic", *rel.split("/")): text
               for rel, text in {**templates.files(), **kibana_space.files()}.items()}}


def strays(files: dict[str, str], root: str = ROOT) -> list[str]:
    """The files in a folder of generated files that nothing generates."""
    return sorted(os.path.relpath(os.path.join(at, name), root)
                  for folder in GENERATED_FOLDERS for at, _dirs, names in os.walk(os.path.join(root, folder))
                  for name in names if os.path.relpath(os.path.join(at, name), root) not in files)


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
    files = outputs(model)
    for rel, text in files.items():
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
    extra = strays(files)
    for rel in extra:
        print(f"{rel} is in a folder of generated files and nothing generates it: remove it", file=sys.stderr)
    if args.check:
        for rel in stale:
            print(f"{rel} differs from the schema: run python -m SSOT.utils.generator.build", file=sys.stderr)
        if not (stale or extra):
            print(f"generated files OK: {len(files)} match the schema "
                  f"({len(model.objects)} objects, {len(model.header)} header columns, "
                  f"{len(model.rows) + 1} other kinds of row)")
    return int(bool(extra or (args.check and stale)))


if __name__ == "__main__":
    raise SystemExit(main())
