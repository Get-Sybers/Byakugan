"""Where each column goes in STIX, held to the standard, and written as the exporter reads it.

The schema says it on the column (`stix_path`), as the object paths of STIX patterns are written:

    process:command_line                    a property of the row's own object
    process:image_ref.hashes.MD5            of an object that one refers to
    process[owning_guid]:pid                of another object of the observation: the one this column names
    process:creator_user_ref[uid].user_id   the same, where the column that names it is not the one it is on
    network-traffic:protocols[0]            a place in a list
    email-message:to_refs[*].value          an object for each value of the column

`problems()` checks each path against OASIS's own schemas (SSOT/model/schema/vendor/), and against the
extension's for what is ours. `projection()` is what SSOT/utils/stix_export/stix.py makes a bundle by: the
objects of a row's observation, what each refers to, and the columns that fill it.

What the standard says in prose only is in SSOT/model/stix/conventions.yml: what a reference leads to, and
the order of an observation's objects.
"""

from __future__ import annotations

import json
import os
import re
from typing import NamedTuple

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from SSOT.utils.stix_export import stix

PROJECTION = os.path.join("stix", "car_projection.json")
CONVENTIONS = "stix/conventions.yml"
OBSERVATION = "observed-data"
ADDRESSES = ("ipv4-addr", "ipv6-addr")
ADDRESS_RANGE = "ip_address"
# the property that says which object of its type an object is, in the order they decide it
NAMES = {"process": ("x_car_entity_id",), "file": ("x_car_path", "name"), "user-account": ("user_id", "account_login")}
VALUE = ("value",)
# in what order the homes of one property may fill it: its own column, a copy, then a fallback
OWN, COPY, FALLBACK = range(3)

_STEP = re.compile(r"^([A-Za-z0-9_-]+)(?:\[([a-z0-9_]+|\*)\])?$")
_LITERAL = re.compile(r"^\^([A-Za-z0-9_-]+)\$$")


class Path(NamedTuple):
    """`process[owning_guid]:image_ref.x_car_path`, taken apart."""
    text: str
    type: str
    of: str | None                  # the column that names the object it starts at, None for the row's own
    refs: tuple[str, ...]           # the references it follows
    named: str | None               # the column that names the object at the end, where the path says it
    each: bool                      # an object for each value of the column
    at: tuple[str | int, ...]       # the property


def parse(text: str) -> Path | None:
    """A path, or None if it is not one."""
    head, _, rest = text.partition(":")
    start = _STEP.match(head)
    steps = [_STEP.match(s) for s in rest.split(".")] if rest else []
    if start is None or not steps or None in steps or (start[2] or "").isdigit() or start[2] == "*":
        return None
    refs, named, each, at = [], None, False, []
    for i, step in enumerate(steps):
        name, mark = step.groups()
        if not at and re.search("_refs?$", name) and i < len(steps) - 1:
            if mark == "*" and not refs:
                each = True
            elif mark is not None:
                named = mark
            refs.append(name)
        elif mark is None or mark.isdigit():
            at += [name] if mark is None else [name, int(mark)]
        else:
            return None
    return Path(text, start[1], start[2], tuple(refs), named, each, tuple(at))


class Standard:
    """What an object of STIX may hold: OASIS's schemas as vendored, the extension's for what is ours, and what a
    reference leads to."""

    def __init__(self, folder: str):
        self.vendor = os.path.join(folder, "schema", "vendor", "oasis")
        with open(os.path.join(folder, "schema", "extensions", "dxdfir-evidence.schema.json"), encoding="utf-8") as fh:
            schema = json.load(fh)
        self.version, extension = str(schema["version"]), schema["$defs"]
        self.ours = list(extension["top-level-properties"]["properties"])
        self.own_types = {name: spec["properties"] for name, spec in extension.items() if name.startswith("x-car-")}
        with open(os.path.join(folder, *CONVENTIONS.split("/")), encoding="utf-8") as fh:
            self.conventions = yaml.safe_load(fh)
        self.references: dict[str, dict] = self.conventions["references"]
        self.roles: list[str] = self.conventions["roles"]
        self.changelog = os.path.join(folder, "stix", "changelog")
        self._files: dict[str, dict] = {}
        self._registry: Registry | None = None
        self._types = {name[:-5]: os.path.join(self.vendor, kind, name) for kind in ("observables", "sdos", "sros")
                       for name in os.listdir(os.path.join(self.vendor, kind)) if name.endswith(".json")}
        # a type of ours has what every object of the standard has
        self._types.update({name: os.path.join(self.vendor, "common", "core.json") for name in self.own_types})

    def has_type(self, name: str) -> bool:
        return name in self._types

    def _file(self, path: str) -> dict:
        if path not in self._files:
            with open(path, encoding="utf-8") as fh:
                self._files[path] = json.load(fh)
        return self._files[path]

    def _parts(self, node: dict, path: str, made_of=("allOf", "anyOf", "oneOf")):
        """A schema and every other that it is made of, each with the file it is in."""
        yield node, path
        for key in made_of:
            for part in node.get(key, ()):
                yield from self._parts(part, path, made_of)
        if "$ref" in node:
            file, _, inside = node["$ref"].partition("#/")
            there = os.path.normpath(os.path.join(os.path.dirname(path), file)) if file else path
            target = self._file(there)
            for key in inside.split("/") if inside else ():
                target = target[key]
            yield from self._parts(target, there, made_of)

    def _at(self, type_: str, at: tuple[str | int, ...]) -> list[tuple[dict, str]]:
        """What the standard's schemas say of a property: more than one of them may."""
        said = [(self._file(self._types[type_]), self._types[type_])]
        for name in at:
            parts = [part for node, file in said for part in self._parts(node, file)]
            if isinstance(name, int):
                said = [(part["items"], file) for part, file in parts if "items" in part]
                continue
            # a schema names a property, or has a pattern that is one name; `^.+$` is a dictionary of any names
            exact = [(part["properties"][name], file) for part, file in parts if name in part.get("properties", {})]
            exact += [(spec, file) for part, file in parts for pattern, spec in part.get("patternProperties", {}).items()
                      if (_LITERAL.match(pattern) or [None, None])[1] == name]
            said = exact or [(part["patternProperties"]["^.+$"], file) for part, file in parts
                             if "^.+$" in part.get("patternProperties", {})]
        return said

    def property(self, type_: str, at: tuple[str | int, ...]) -> dict | None:
        """What a property holds: {"kind": …}, with the `words` of a closed set. None when there is no such property."""
        said = self._at(type_, at) if type_ in self._types and at[0] not in self.ours else []
        if not said:
            return {"kind": "ours"} if at[0] in self.ours or at[0] in self.own_types.get(type_, ()) else None
        parts = [part for node, file in said for part in self._parts(node, file)]
        if any(p.endswith("timestamp.json") for _, p in parts):
            return {"kind": "timestamp"}
        if any(part.get("type") == "array" for node, file in said for part, _ in self._parts(node, file, ("allOf",))):
            return {"kind": "texts"}            # a list of texts, such as the values of a request's header
        for part, _ in parts:
            if "enum" in part:
                return {"kind": "word", "words": list(part["enum"])}
        kinds = {part["type"] for part, _ in parts if isinstance(part.get("type"), str)}
        return {"kind": next((k for k in ("integer", "boolean") if k in kinds), "text")}

    def refuses(self, type_: str, at: tuple[str | int, ...], value) -> str | None:
        """What the standard has against a value in a property of an object of a type, None if nothing."""
        if self._registry is None:
            docs = [self._file(os.path.join(folder, name)) for folder, _, names in os.walk(self.vendor)
                    for name in names if name.endswith(".json")]
            self._registry = Registry().with_resources(
                [(doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)) for doc in docs])
        held: dict = {"type": type_}
        node = held
        for step, after in zip(at, [*at[1:], None]):
            new = value if after is None else [] if isinstance(after, int) else {}
            if isinstance(node, list):
                node.append(new)
                step = 0
            else:
                node[step] = new
            node = new
        where = [0 if isinstance(step, int) else step for step in at]
        validator = Draft202012Validator({"$ref": self._file(self._types[type_])["$id"]}, registry=self._registry)
        for error in validator.iter_errors(held):
            for one in [error, *error.context]:
                if list(one.absolute_path)[:len(where)] == where:
                    return one.message
        return None

    def one_of(self, type_: str) -> list[str]:
        """The properties of which an object of a type has at least one, where the standard asks that. `extensions`
        is one of them for some types, and every object of ours has that."""
        for part, _ in self._parts(self._file(self._types[type_]), self._types[type_], ("allOf",)):
            asked = [list(choice.get("required", ())) for choice in part.get("anyOf", ())]
            names = list(dict.fromkeys(name for names in asked for name in names))
            if asked and all(len(names) == 1 for names in asked):
                return [] if "extensions" in names else names
        return []

    def required(self, type_: str, extension: str) -> list[str]:
        """What an extension of the standard cannot be without."""
        return [name for node, file in self._at(type_, ("extensions", extension))
                for part, _ in self._parts(node, file, ("allOf",)) for name in part.get("required", ())]


# --------------------------------------------------------------------------- #
# the homes the schema gives
# --------------------------------------------------------------------------- #
class Home(NamedTuple):
    column: str
    path: Path
    rank: int
    instead: Path | None            # where the value goes when the object of `path` cannot be made


def _paths(annotations: dict, key: str) -> list[str]:
    return [part.strip() for part in str(annotations.get(key, "")).split(",") if part.strip()]


def _homes(column: str, ann: dict) -> list[Home]:
    """The homes that a column's annotations give it; `problems` has read every path."""
    last = FALLBACK if str(ann.get("stix_fallback", "")).lower() == "true" else None
    instead = parse(str(ann["stix_else"])) if ann.get("stix_else") else None
    out = [Home(column, parse(str(ann["stix_path"])), OWN if last is None else last, instead)] if ann.get("stix_path") else []
    return out + [Home(column, parse(text), COPY if last is None else last, None) for text in _paths(ann, "stix_also")]


def _header_homes(model, obj: str, name: str) -> list[Home]:
    """The homes of a header column on the rows of an object: the header's, or, in place of the copies it
    has there, those that the object gives it."""
    ann, override = model.annotations(model.header_slot(name)), model.header_override(obj, name)
    mine = {} if override is None else {k: v for k, v in model.annotations(override).items() if k in _OVERRIDES}
    if "stix_also" not in mine:
        return _homes(name, ann)
    return _homes(name, {k: v for k, v in ann.items() if k == "stix_path"}) + _homes(name, mine)


def homes(model, obj: str) -> list[Home]:
    """Every home on the rows of an object, those of the header first."""
    out = [home for name in model.header for home in _header_homes(model, obj, name)]
    for name, slot in model.cls(obj).attributes.items():
        if name not in model.header:
            out += _homes(name, model.annotations(slot))
    return out


# --------------------------------------------------------------------------- #
# the rules
# --------------------------------------------------------------------------- #
# what each kind of column may say of STIX
_SAYS = {"field": {"stix_path", "stix_also", "stix_else", "stix_fallback", "stix_native"},
         "header": {"stix_path", "stix_also", "stix_native"},
         "row": {"stix_path", "stix_also", "stix_skip"}}
# what an object may say of a header column, for its own rows
_OVERRIDES = {"stix_also", "stix_fallback"}
_HOLDS = {"integer": "a whole number", "boolean": "a truth value", "timestamp": "a time"}


def problems(model) -> list[str]:
    """What is wrong with what the schema says of STIX."""
    std, found = model.standard, []
    used_refs, used_roles = set(), set()

    def path(where: str, text: str, own: str, range_: str, columns, words: dict) -> Path | None:
        p = parse(text)
        if p is None:
            found.append(f"{where}: {text} is not a path of a STIX pattern, such as process:image_ref.name")
            return None
        if not std.has_type(p.type):
            found.append(f"{where}: {text}: STIX has no type {p.type}, and the extension declares none")
            return None
        if p.of is None and p.type not in (own, OBSERVATION):
            found.append(f"{where}: {text} starts at another object than the row's own, a {own}: "
                         f"say which column names it, as in process[owning_guid]:pid")
            return None
        for column in filter(None, (p.of, p.named)):
            if column not in columns:
                found.append(f"{where}: {text}: {column} is not a column of the row")
                return None
        if p.of is not None and p.of not in std.roles:
            found.append(f"{where}: {text}: {p.of} is not one of the `roles` in {CONVENTIONS}")
        used_roles.add(p.of)
        types = [p.type]
        for ref in p.refs:
            if std.property(types[0], (ref,)) is None:
                found.append(f"{where}: {text}: {_a(types[0])} has no {ref}")
                return None
            if ref not in std.references:
                found.append(f"{where}: {text}: what {ref} leads to is not in {CONVENTIONS}")
                return None
            used_refs.add(ref)
            types = _led_to(std, ref, range_)
        if p.each and (len(p.refs), p.at) != (1, VALUE):
            found.append(f"{where}: {text}: a list of objects is one of values, such as to_refs[*].value")
        if set(types) <= set(ADDRESSES) and range_ != ADDRESS_RANGE:
            found.append(f"{where}: {text} is an address, so the `range` of the column is {ADDRESS_RANGE}")
        held = std.property(types[0], p.at)
        if held is None:
            found.append(f"{where}: {text}: {_a(types[0])} has no {'.'.join(map(str, p.at))}")
        elif held["kind"] in _HOLDS and not _fits(held["kind"], range_, words):
            found.append(f"{where}: {text} holds {_HOLDS[held['kind']]}, and the column does not")
        elif held["kind"] == "word" and words and (none := sorted({str(w) for w in words.values()} - set(held["words"]))):
            found.append(f"{where}: {text} is one of {', '.join(held['words'])}, and {', '.join(none)} is not: a word is another "
                         "there (`stix_value`), or STIX has none for it (`stix_native`)")
        return p

    def says(where: str, slot, kind: str, own: str, columns) -> None:
        ann = {k: v for k, v in model.annotations(slot).items() if k.startswith("stix_")}
        for key in sorted(set(ann) - _SAYS[kind]):
            found.append(f"{where}: `{key}` is not for this column")
        none = "stix_skip" if kind == "row" else "stix_native"
        if bool(ann.get("stix_path")) == (str(ann.get(none, "")).lower() == "true"):
            found.append(f"{where}: a column has a `stix_path`, or is `{none}`, and not both")
        range_, words = str(slot.range or "string"), _words(model, slot)
        read = {text: path(where, text, own, range_, columns, words)
                for text in [*_paths(ann, "stix_path"), *_paths(ann, "stix_also"), *_paths(ann, "stix_else")]}
        if ann.get("stix_else") and None not in read.values() and (read[str(ann["stix_else"])].refs or not read[str(ann["stix_path"])].refs):
            found.append(f"{where}: `stix_else` is a property of the object that refers to the one of `stix_path`")

    if model.annotations(model.view.get_class(model.header_class)).get("stix_type") != OBSERVATION:
        found.append(f"{model.header_class}: `stix_type` is {OBSERVATION}: every row is one")
    for name in model.header:
        says(f"{model.header_class}.{name}", model.header_slot(name), "header", OBSERVATION, model.header)
    for obj, cname in model.objects.items():
        cls, columns = model.cls(obj), {*model.header, *model.fields(obj)}
        ann = model.annotations(cls)
        own = str(ann.get("stix_type", ""))
        if not std.has_type(own):
            found.append(f"{cname}: an object names its `stix_type`, a type of STIX or of the extension")
            continue
        if ann.get("stix_relationship_end", OBSERVATION) != OBSERVATION:
            found.append(f"{cname}: `stix_relationship_end` is {OBSERVATION}, for an object that is an event")
        before = len(found)
        for name, slot in cls.attributes.items():
            if name not in model.header:
                says(f"{cname}.{name}", slot, "field", own, columns)
        for name in model.header:
            override = model.header_override(obj, name)
            if override is not None:
                said = {k: v for k, v in model.annotations(override).items() if k.startswith("stix_")}
                # the build says it of any other column (HEADER_OVERRIDES)
                if name == "car_action" and set(said) - _OVERRIDES or "stix_fallback" in said and "stix_also" not in said:
                    found.append(f"{cname}.{name}: an object may give a header column a `stix_also`, and say that it is a "
                                 "`stix_fallback`: its `stix_path` is the header's")
                for text in _paths(said, "stix_also"):
                    path(f"{cname}.{name}", text, own, str(override.range or "string"), columns, _words(model, override))
        for action, value in model.action_enum(obj).permissible_values.items() if model.action_enum(obj) else ():
            moment = model.annotations(value).get("stix_time")
            if moment and (std.property(own, (str(moment),)) or {}).get("kind") != "timestamp":
                found.append(f"{cname}: the action {action} has a `stix_time` that is not a time of {_a(own)}: {moment}")
        if len(found) == before:
            found += _object_problems(std, cname, homes(model, obj)) or _example_problems(model, obj, cname)
    for cname in model.rows.values():
        cls = model.view.get_class(cname)
        own = str(model.annotations(cls).get("stix_type", ""))
        if not own:
            continue                        # a content node is the one object of its content: no column of it is kept
        if not std.has_type(own):
            found.append(f"{cname}: STIX has no type {own}, and the extension declares none")
            continue
        for name, slot in cls.attributes.items():
            says(f"{cname}.{name}", slot, "row", own, set(cls.attributes))
    version = std.conventions["contract"]["version"]
    if std.version.split(".")[0] != str(version):
        found.append(f"{CONVENTIONS}: the contract is version {version}, and the extension's schema is version {std.version}")
    if not os.path.isfile(os.path.join(std.changelog, f"v{version}.md")):
        found.append(f"{CONVENTIONS}: version {version} of the contract has no change log, stix/changelog/v{version}.md")
    if not found:                       # a mistake in a path would leave them unused too
        found += [f"{CONVENTIONS}: `references` has {ref}, which no path follows" for ref in std.references if ref not in used_refs]
        found += [f"{CONVENTIONS}: `roles` has {role}, which no path starts at" for role in std.roles if role not in used_roles]
    return found


def _object_problems(std: Standard, cname: str, all_homes: list[Home]) -> list[str]:
    """What is wrong between the homes of one object's columns, each of them right by itself."""
    found, properties_, places = [], {}, {}
    for home in all_homes:
        p = home.path
        properties_.setdefault((p.type, p.of, p.refs, p.at), []).append(home)
        places.setdefault((p.of, p.refs), []).append(home)
    for those in properties_.values():
        owners = [h.column for h in those if h.rank == OWN]
        if len(owners) > 1 or all(h.rank == FALLBACK for h in those):
            found.append(f"{cname}: {those[0].path.text} is the home of {', '.join(owners or [h.column for h in those])}: one "
                         "column owns it, and every other is a `stix_fallback`")
    for (of, refs), those in places.items():
        first = those[0].path
        properties = {h.path.at[0] for h in those}
        if of is not None and not refs and of not in {h.column for h in those if h.path.at[0] in NAMES.get(first.type, VALUE)}:
            found.append(f"{cname}: {of} does not say which object {first.type}[{of}] is")
        if "hashes" in properties and "x_car_path" not in properties:
            found.append(f"{cname}: {next(h.path.text for h in those if h.path.at[0] == 'hashes')}: no column is the path of "
                         "the file that the hash is of")
    return found


def _example_problems(model, obj: str, cname: str) -> list[str]:
    """What the standard has against the examples of an object's fields, each written as the export writes it."""
    found, slots = [], _slots(model, obj)

    def said(slot) -> list[str]:
        enum = model.enum_of(slot)
        return [str(e.value) for e in slot.examples or ()] if enum is None else list(enum.permissible_values)

    def of(thing: dict) -> None:
        for field in thing["fields"]:
            for example in said(slots[field["from"]]):
                value = stix.written(example, {**field, **({"form": model.forms[field["form"]]} if "form" in field else {})})
                if value is None:
                    if "values" not in field:           # a word that STIX has not says so
                        found.append(f"{cname}.{field['from']}: the example {example} is nothing that {'.'.join(map(str, field['to']))} can hold")
                    continue
                type_ = stix.type_of(thing["type"], value)
                if model.standard.property(type_, tuple(field["to"]))["kind"] != "ours" \
                        and (why := model.standard.refuses(type_, tuple(field["to"]), value)):
                    found.append(f"{cname}.{field['from']}: STIX refuses {value} as the {'.'.join(map(str, field['to']))} of {_a(type_)}: {why}")
        for part in thing.get("refs", {}).values():
            of(part)

    _, own, others = _observation(model, obj)
    for thing in (own, *others.values()):
        of(thing)
    return found


def _slots(model, obj: str) -> dict:
    """The columns of an object's rows, each as the object has it."""
    return {**{n: model.header_override(obj, n) or model.header_slot(n) for n in model.header},
            **{n: s for n, s in model.cls(obj).attributes.items() if n not in model.header}}


def _a(name: str) -> str:
    return ("an " if name[0] in "aeioux" else "a ") + name


def _fits(kind: str, range_: str, words: dict) -> bool:
    """Whether a column's values can be what a property holds: a time is a text in a row, and a word of a
    closed set is what the schema says it is (`stix_value`), every word of it."""
    if words:
        return {type(v) for v in words.values()} == {{"integer": int, "boolean": bool}.get(kind)}
    return range_ == {"timestamp": "string"}.get(kind, kind)


def _led_to(std: Standard, ref: str, range_: str) -> list[str]:
    """The types a reference leads to from a column. Where the standard allows an address or a name, the value
    decides which it is, but for a column that holds addresses only."""
    to = std.references[ref]["to"]
    if isinstance(to, str):
        return [to]
    return [t for t in to if t in ADDRESSES or range_ != ADDRESS_RANGE]


def _words(model, slot) -> dict[str, object]:
    """What each word of a column's closed set is in STIX: what the schema says it is there, or the word itself.
    A word that STIX has not is left out."""
    enum = model.enum_of(slot)
    said = {} if enum is None else {w: model.annotations(v) for w, v in enum.permissible_values.items()}
    return {w: yaml.safe_load(str(ann["stix_value"])) if "stix_value" in ann else w
            for w, ann in said.items() if "stix_native" not in ann}


# --------------------------------------------------------------------------- #
# the projection
# --------------------------------------------------------------------------- #
def _kind(model, types: list[str], home: Home, slot) -> dict:
    """How a column's value is written where it goes: by its form, which the row has it in already, and as the
    kind that the property holds."""
    form = str(slot.range) if str(slot.range) in model.forms else None
    out = {"form": form} if form else {}
    held = model.standard.property(types[0], home.path.at)
    if held["kind"] == "ours":          # as the row has it, which is of the kind the schema gives the column
        return {**out, "as": "integer" if str(slot.range) == "integer" else "verbatim"}
    words = _words(model, slot)
    if words and (held["kind"] in ("integer", "boolean") or any(str(v) != w for w, v in words.items())
                  or len(words) != len(model.enum_of(slot).permissible_values)):
        return {**out, "as": "value", "values": words}
    # the first part of a path is a word of a closed set, which may be another in STIX
    begins = model.annotations(model.view.all_types()[form]).get("starts_with") if form in model.view.all_types() else None
    starts = {w: str(model.annotations(v).get("stix_value", w)) for w, v in model.view.get_enum(str(begins)).permissible_values.items()} \
        if begins else {}
    return {**out, "as": held["kind"], **({"starts": starts} if starts else {}),
            **({"words": held["words"]} if "words" in held and not words else {})}


def _field(model, types: list[str], home: Home, slot) -> dict:
    out = {"from": home.column, "to": list(home.path.at), **_kind(model, types, home, slot)}
    if home.instead is not None:
        out["else"] = list(home.instead.at)
    if home.path.named is not None:              # the column that names the object, where this one does not
        out["role"] = home.path.named
    return out


def _thing(types: list[str]) -> dict:
    return {"type": types[0] if len(types) == 1 else list(types), "fields": [], "refs": {}}


def _types(thing: dict) -> list[str]:
    return thing["type"] if isinstance(thing["type"], list) else [thing["type"]]


def _observation(model, obj: str) -> tuple[dict, dict, dict]:
    """The objects of a row's observation: the observation itself, the row's own, and the others by the column
    that names each. A thing has its type, the columns that fill it, and what it refers to."""
    std, slots = model.standard, _slots(model, obj)
    seen, own, others = _thing([OBSERVATION]), _thing([str(model.annotations(model.cls(obj))["stix_type"])]), {}
    for home in sorted(homes(model, obj), key=lambda h: h.rank):
        p, slot = home.path, slots[home.column]
        range_ = str(slot.range or "string")
        if p.of is None:
            thing = seen if p.type == OBSERVATION else own
        else:
            thing = others.setdefault(p.of, _thing(list(ADDRESSES) if range_ == ADDRESS_RANGE else [p.type]))
        for ref in p.refs:
            types = _led_to(std, ref, range_)
            thing = thing["refs"].setdefault(ref, _thing(types))
            if len(types) > len(_types(thing)):          # a name may stand where an address would
                thing["type"] = types
            if p.each:
                thing["each"] = True
        field = _field(model, _types(thing), home, slot)
        if field not in thing["fields"]:
            thing["fields"].append(field)
    others = {role: others[role] for role in std.roles if role in others}
    for thing in (own, *others.values()):
        _finish(std, thing)
    return seen, own, others


def _finish(std: Standard, thing: dict) -> None:
    """What a thing refers to in the order of the conventions, with the role it has there, and what an
    extension of it cannot be without."""
    refs, thing["refs"] = thing["refs"], {}
    for ref in std.references:
        if ref in refs:
            _finish(std, refs[ref])
            thing["refs"][ref] = refs[ref]
            if std.references[ref].get("role"):
                _roles(refs[ref])
    extensions = dict.fromkeys(f["to"][1] for f in thing["fields"] if f["to"][0] == "extensions")
    needs = {name: needed for name in extensions if (needed := std.required(thing["type"], name))}
    if needs:
        thing["needs"] = needs
    if isinstance(thing["type"], str) and (one_of := std.one_of(thing["type"])):
        thing["one_of"] = one_of
    if not thing["refs"]:
        del thing["refs"]


def _roles(thing: dict) -> None:
    """The role of a thing is the column that names it. The fields that do come first, in the order they decide it."""
    names = NAMES.get(thing["type"], VALUE) if isinstance(thing["type"], str) else VALUE
    first = sorted((f for f in thing["fields"] if f["to"][0] in names), key=lambda f: names.index(f["to"][0]))
    for field in first:
        field.setdefault("role", field["from"])
    thing["fields"] = first + [f for f in thing["fields"] if f not in first]


def projection(model, generated_by: str) -> dict:
    """The projection to STIX of every row, as the exporter reads it. For each object: the type of what its
    rows are about (`type`), what a relationship ends on (`end`), that object (`own`), and the others of an
    observation by the column that names each (`others`). An object has its type, or two for an address, of
    which the value decides; its `fields`, each from a column, to a property, and how it is written there
    (`as`); the objects it refers to (`refs`); what an extension of it cannot be without (`needs`); and the
    properties of which it has to have one (`one_of`)."""
    std = model.standard
    objects = {}
    for obj in model.objects:
        ann = model.annotations(model.cls(obj))
        seen, own, others = _observation(model, obj)
        times = {action: str(model.annotations(value)["stix_time"])
                 for action, value in model.action_enum(obj).permissible_values.items() if "stix_time" in model.annotations(value)}
        objects[obj] = {"type": str(ann["stix_type"]), "end": str(ann.get("stix_relationship_end", ann["stix_type"])),
                        **({"times": times} if times else {}), "observation": seen["fields"],
                        **({"own": own} if own["fields"] or own.get("refs") else {}), "others": others}
    rows = {}
    for name, cname in model.rows.items():
        cls = model.view.get_class(cname)
        type_ = model.annotations(cls).get("stix_type")
        if type_:
            homes_ = sorted((h for n, s in cls.attributes.items() for h in _homes(n, model.annotations(s))), key=lambda h: h.rank)
            rows[name] = {"type": str(type_), "fields": [_field(model, [str(type_)], h, cls.attributes[h.column]) for h in homes_]}
    common = [f for f in objects[next(iter(objects))]["observation"] if all(f in o["observation"] for o in objects.values())]
    for spec in objects.values():
        spec["observation"] = [f for f in spec["observation"] if f not in common]
        if not spec["observation"]:
            del spec["observation"]
    return {"generated_by": generated_by, "contract": {k: std.conventions["contract"][k] for k in ("name", "version")},
            "observation": common, "objects": objects, "rows": rows}


def types_of_rows(model) -> set[str]:
    """Every type of object that the schema gives a row, or a column of one."""
    def of(spec: dict):
        yield from _types(spec)
        for part in spec.get("refs", {}).values():
            yield from of(part)

    doc = projection(model, "")
    specs = [spec for obj in doc["objects"].values() for spec in (*([obj["own"]] if "own" in obj else ()), *obj["others"].values())]
    return {OBSERVATION, *(name for spec in specs for name in of(spec)), *(row["type"] for row in doc["rows"].values())}


def files(model, generated_by: str) -> dict[str, str]:
    return {PROJECTION: json.dumps(projection(model, generated_by), indent=1, ensure_ascii=False) + "\n"}
