"""The relationship rules, held to the schema, and written as the Go engine embeds them.

SSOT/model/relationships/ has two files of rules, written by hand: relationships.yml (what folds,
what a row inherits, which rows are linked) and cascade_relationships.yml (the verb of each edge, and
the facts it carries). `problems()` says what is wrong with them:

- their shape, by LinkML's own validator, against rules.yaml beside them;
- what a shape cannot say: an object, an action or a field that a rule names is one the model has,
  a rule goes by an identity that is declared, and every action of every object has its verb;
- a key of the native record that the engine itself writes there is one of its notes (car/native.yaml),
  on a row that can have it. Those are what an edge with a name is made by, and what a rule waits for
  as the link that was made. Any other key of the native record is the source's, and is not known here.

The engine has no YAML reader, so it embeds each file as JSON with the same content in the same
order: `files()`, which SSOT/utils/generator/build.py writes with everything else.
"""

from __future__ import annotations

import json
import os
import re

import yaml
from linkml_runtime.utils.schemaview import SchemaView

from SSOT.utils.generator import forms, note_files, shapes

RELATIONSHIPS, CASCADE = "relationships.yml", "cascade_relationships.yml"
# each file, the class of rules.yaml it is one of, and the copy the engine embeds
FILES = {RELATIONSHIPS: ("RelationshipRules", os.path.join("go", "internal", "rules", "relationships.json")),
         CASCADE: ("CascadeRules", os.path.join("go", "internal", "rules", "cascade_relationships.json"))}
NATIVE = "native."
# what an event has for the engine to link it by, besides its columns and what a car.db's header has
ENGINE_KEYS = {"owning_guid_native"}


# what the schema says of an edge that has a name: the objects at its ends, the rows that make it, and
# what such a row has of the other end
EDGE_KEYS = {"edge_from", "edge_to", "edge_on", "edge_by"}


class Rules:
    """Both files, of the model in a directory."""

    def __init__(self, folder: str):
        self.folder = os.path.join(folder, "relationships")
        self.view = SchemaView(os.path.join(self.folder, "rules.yaml"))
        self.docs = {}
        for name in FILES:
            with open(os.path.join(self.folder, name), encoding="utf-8") as fh:
                self.docs[name] = yaml.safe_load(fh)

    @property
    def edges(self) -> dict[str, dict[str, list[str]]]:
        """The edges the engine has a name for: {name: {"edge_from": [...], ...}}."""
        return {name: {key: [part.strip() for part in str(a.value).split(",")] for key, a in value.annotations.items()}
                for name, value in self.view.get_enum("SpecialEdge").permissible_values.items()}

    @property
    def inherited(self) -> dict:
        return self.docs[RELATIONSHIPS]["inheritance"]


def files(rules: Rules) -> dict[str, str]:
    """{path below the repository's root: the text} of the copies the engine embeds."""
    return {target: json.dumps(rules.docs[name], indent=1) + "\n" for name, (_, target) in FILES.items()}


def problems(rules: Rules, model) -> list[str]:
    """Everything that is wrong with the two files, over the model (build.Model)."""
    schema = os.path.join(rules.folder, "rules.yaml")
    found = shapes.problems(schema, rules.docs, {name: cname for name, (cname, _) in FILES.items()})
    if found:
        return found                  # a file of another shape cannot be read any further
    names = _Names(model)
    names.relationships(rules.docs[RELATIONSHIPS])
    names.cascade(rules.docs[CASCADE], list(rules.edges))
    names.edges(rules.edges)
    return names.found


class _Names:
    """The names of the model, and what the rules say that is not one of them."""

    def __init__(self, model):
        # the source's own record is no column to go by: a rule names what is in it, as `native.<key>`
        self.columns = {obj: {*model.header, *model.fields(obj)} - {note_files.column(model)} for obj in model.objects}
        self.actions = {obj: model.actions(obj) for obj in model.objects}
        self.keys = {*model.car_db, *ENGINE_KEYS}
        self.notes = note_files.noted_on(model)
        self.forms, self.written_as = model.forms, forms.by_column(model)
        self.found: list[str] = []

    def say(self, where: str, what: str) -> None:
        self.found.append(f"{where}: {what}")

    def known(self, where: str, objects: list[str], name: str) -> None:
        """`name` is a column of one of the objects, or a key of the native record."""
        if not name.startswith(NATIVE) and not any(name in self.columns[obj] for obj in objects):
            self.say(where, f"{name} is not a field of {' or '.join(objects) if len(objects) < 4 else 'any such object'}")

    def noted(self, where: str, objects: list[str], name: str) -> None:
        """`name` is a note of the engine in the native record, and a row of each of the objects can have it."""
        note = name.removeprefix(NATIVE)
        if note not in self.notes:
            self.say(where, f"{name} is not a note of the engine (car/native.yaml)")
        elif self.notes[note] and (others := [obj for obj in objects if obj not in self.notes[note]]):
            self.say(where, f"{name} is not on a row of {' or '.join(others)}")

    def scope(self, where: str, on: str) -> list[str]:
        """The objects a rule is for: those `on` names. A name the model lacks is reported."""
        if on == "spokes":
            return [obj for obj in self.columns if obj != "process"]
        obj, _, action = on.partition("/")
        if obj not in self.columns:
            self.say(where, f"{obj} is not an object")
            return []
        if action and action not in self.actions[obj]:
            self.say(where, f"{action} is not an action of {obj}")
        return [obj]

    def edges(self, edges: dict[str, dict[str, list[str]]]) -> None:
        """What the schema says of an edge that has a name is of the model."""
        for name, said in edges.items():
            where = f"rules.yaml: SpecialEdge.{name}"
            if set(said) != EDGE_KEYS:
                self.say(where, f"it says its {', '.join(sorted(EDGE_KEYS))}")
                continue
            for obj in [*said["edge_from"], *said["edge_to"]]:
                if obj not in self.columns:
                    self.say(where, f"{obj} is not an object")
            made_by = [obj for on in said["edge_on"] for obj in self.scope(where, on)]
            for column in said["edge_by"]:        # what the engine wrote on the row: a column, or a note
                (self.noted if column.startswith(NATIVE) else self.known)(where, made_by, column)

    def relationships(self, doc: dict) -> None:
        everywhere, inherits = list(self.columns), doc["inheritance"]
        for name in inherits["from_owning_process"]:
            self.known(f"{RELATIONSHIPS}: inheritance.from_owning_process", ["process"], name)
        for name, fills in inherits["from_parent_process"].items():
            for column in (name, fills):
                self.known(f"{RELATIONSHIPS}: inheritance.from_parent_process", ["process"], column)
        for name, source in inherits["from_owning_flow"].items():
            self.known(f"{RELATIONSHIPS}: inheritance.from_owning_flow", ["http", "file"], name)
            self.known(f"{RELATIONSHIPS}: inheritance.from_owning_flow", ["flow"], source)
        for name in doc["dedupe"]["key"]:
            if name != "car_object":
                self.known(f"{RELATIONSHIPS}: dedupe.key", everywhere, name)
        self.derived(doc["derived"], everywhere)

    def derived(self, doc: dict, everywhere: list[str]) -> None:
        identities = doc["identities"]
        for name, spec in identities.items():
            where, content = f"{RELATIONSHIPS}: identity {name}", spec["kind"] == "content"
            for key in ("node", "fields"):
                if content != (key in spec):
                    self.say(where, f"content has its `{key}`" if content else f"`{key}` is for content")
            for key in ("guid_form", "value"):
                if content and key in spec:
                    self.say(where, f"`{key}` is for an instance")
            self.written(where, spec, content)
            for column in [*spec.get("fields", ()), *spec.get("properties", ())]:
                self.known(where, everywhere, column)
            for pattern in spec.get("accept", ()):
                try:
                    re.compile(pattern)
                except re.error as e:
                    self.say(where, f"{pattern} is not a pattern: {e}")
        names = [rule["name"] for kind in ("actors", "links", "reconstruct") for rule in doc[kind]]
        for name in sorted({n for n in names if names.count(n) > 1}):
            self.say(RELATIONSHIPS, f"two rules are called {name}")
        for kind in ("actors", "links", "reconstruct"):
            for rule in doc[kind]:
                where = f"{RELATIONSHIPS}: rule {rule['name']}"
                if rule["identity"] not in identities:
                    self.say(where, f"{rule['identity']} is not an identity")
                elif kind == "links" and identities[rule["identity"]]["kind"] != "content" and "join" not in rule:
                    self.say(where, f"{rule['identity']} is not content, so the rule says where each end holds it (`join`)")
                getattr(self, kind)(where, rule)

    def written(self, where: str, spec: dict, content: bool) -> None:
        """An identity's values have a form (car/types.yaml), and every column of that form is one of its fields."""
        if "value" in spec and spec["value"] not in self.forms:
            self.say(where, f"{spec['value']} is not a type of car/types.yaml")
        fields = spec.get("fields", ()) if content else ()
        for column in fields:
            if column not in self.written_as:
                self.say(where, f"{column} has no form (car/types.yaml), so two values of it cannot be compared")
        for form in dict.fromkeys(self.written_as[c] for c in fields if c in self.written_as):
            for column in (c for c, f in self.written_as.items() if f == form and c not in fields):
                self.say(where, f"{column} is {form} too, and is not one of its `fields`")

    def actors(self, where: str, rule: dict) -> None:
        scope = self.scope(where, rule["on"])
        for column in [*rule["source"], *rule.get("target_source", ())] if scope else ():
            self.known(where, scope, column)

    def links(self, where: str, rule: dict) -> None:
        for end in ("source", "target"):
            for obj in self.scope(where, rule[end]):
                for paths in (rule.get("join"), rule.get("prefer")):
                    if paths:
                        self.known(where, [obj], paths[end])

    def reconstruct(self, where: str, rule: dict) -> None:
        scope = self.scope(where, rule["on"])
        node = self.scope(where, rule["node"])
        for path in [rule["reference"], rule.get("unless_linked"), *rule["properties"].values()]:
            if path and path not in self.keys and scope:
                self.known(where, scope, path)
        if scope and rule.get("unless_linked", "").startswith(NATIVE):        # the link that the engine made
            self.noted(where, scope, rule["unless_linked"])
        for column in rule["properties"] if node else ():
            self.known(where, node, column)
        if observed := rule.get("observed"):
            self.scope(where, observed["object"])
            self.known(where, scope, observed["field"])

    def cascade(self, doc: dict, edges: list[str]) -> None:
        verbs = doc["spoke_owner"]
        for obj, by_action in verbs.items():
            for action in by_action:
                if obj in self.actions and action not in self.actions[obj]:
                    self.say(f"{CASCADE}: spoke_owner.{obj}", f"{action} is not an action of {obj}")
        for obj, actions in self.actions.items():
            missing = [action for action in actions if action not in verbs.get(obj, ())]
            if missing and obj != "process":
                self.say(f"{CASCADE}: spoke_owner.{obj}", f"no verb for {', '.join(missing)}")
        for obj in verbs:
            if obj not in self.columns or obj == "process":
                self.say(f"{CASCADE}: spoke_owner", f"{obj} is not an object that a process can own a row of")
        if sorted(doc["edges"]) != sorted(edges):
            self.say(f"{CASCADE}: edges", f"it has {', '.join(sorted(doc['edges']))}; the engine's are {', '.join(sorted(edges))}")
        for on, facts in doc["association_properties"].items():
            where = f"{CASCADE}: association_properties.{on}"
            if on.startswith("edge:"):
                scope = list(self.columns)
                if on.removeprefix("edge:") not in edges:
                    self.say(where, "the engine has no such edge")
            else:
                scope = self.scope(where, on)
            for source in [s for sources in facts.values() for s in sources] if scope else ():
                self.known(where, scope, source)
