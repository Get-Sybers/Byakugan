"""The model as pages: its layers, its rows, and how it is written.

    docs/datamodel/Layers.md         what each layer of the model is for, what it has, and where it is written
                                     (layers.py)
    docs/datamodel/Objects.md        every row the engine writes: its columns, what each says and in which form,
                                     and where it goes in Elasticsearch and in STIX; and what the engine adds to
                                     a row's own record of its source (note_files.py)
    docs/datamodel/Annotations.md    every annotation that the schema may carry (`VOCABULARY` in build.py)
    docs/datamodel/Evidence-Registry.md    the columns of the registry of a case's evidence (registry_files.py)

    python -m SSOT.utils.generator.model_pages            # write them
    python -m SSOT.utils.generator.model_pages --check    # exit 1 if one is out of step
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from collections import Counter

from SSOT.utils.generator import build, layers, note_files, registry_files
from SSOT.utils.generator.build import _list, _truthy
from SSOT.utils.generator.pages import code, listed, page, table, write

MODULE = "model_pages"
FOLDER = "docs/datamodel"
LAYERS, OBJECTS, ANNOTATIONS = f"{FOLDER}/Layers.md", f"{FOLDER}/Objects.md", f"{FOLDER}/Annotations.md"
REGISTRY = f"{FOLDER}/Evidence-Registry.md"
# the layers whose content is not in files of data
ROWS, ENVELOPE, PROJECTION = "object_model", "schema_envelope", "projection"
KINDS = {"string": "text", "integer": "a whole number", "boolean": "true or false", "Any": "as the source has it"}
# the one closed set that has a page of its own
VERBS = "RelationshipVerb"


def _links(paths: list[str]) -> str:
    return listed([f"[`{path}`]({os.path.relpath(path, FOLDER).replace(os.sep, '/')}{'/' if path.endswith('/') else ''})" for path in paths])


def _own(model: build.Model, obj: str) -> dict:
    """An object's own fields: without those that every row has."""
    return {name: slot for name, slot in model.cls(obj).attributes.items() if name not in model.header}


# --------------------------------------------------------------------------- #
# the layers
# --------------------------------------------------------------------------- #
def _counted(model: build.Model) -> Counter:
    """How many entries of each class there are in the files that are data."""
    classes = {name: said.get("attributes") or {} for _, name, said in model.layers.elements() if "class_uri" not in said}
    docs = {f"{folder}/{name}": doc for folder, part in (("schema", model.lists), ("spindle", model.identity), ("relationships", model.rules))
            for name, doc in part.docs.items()}
    n: Counter = Counter()

    def walk(cname: str, value) -> None:
        own = {name: slot for name, slot in classes[cname].items() if not slot.get("key")}
        if len(own) == 1 and not (isinstance(value, dict) and own.keys() & value.keys()):
            value = dict.fromkeys(own, value)          # what has one thing to say is written without the name of it
        for name, slot in own.items() if isinstance(value, dict) else ():
            held, to = value.get(name), slot.get("range")
            if held is None or to not in classes:
                continue
            ones = list(held.values()) if slot.get("inlined") else held if isinstance(held, list) else [held]
            n[to] += len(ones) if slot.get("multivalued") else 0
            for one in ones:
                walk(to, one)

    for file, cname in layers.SHAPES.items():
        walk(cname, docs[file])
    return +n


def _places(of: layers.Layers, layer: str) -> list[str]:
    """Where a layer is written: its files, or the folder that has nothing else."""
    out = [path for path in of.said(layer, "written_in") if not path.startswith(layers.MODEL)]
    for file in of.files:
        if of.of_file(file) == layer:
            parts = file.split("/")
            folders = ("/".join(parts[:i]) + "/" for i in range(1, len(parts)))
            out.append(layers.MODEL + next((folder for folder in folders if all(
                of.of_file(other) == layer for other in of.files if other.startswith(folder))), file))
    return list(dict.fromkeys(out))


def _named(said: dict) -> str:
    return said["title"] + (f" ({said['rank']})" if "rank" in said else "")


def _diagram(of: layers.Layers) -> str:
    around = next(layer for layer in of.subsets if of.said(layer, "around"))
    inside = [layer for layer in of.subsets if layer != around]
    lines = [f'  subgraph {around}["{_named(of.subsets[around])}"]', "    direction LR",
             *(f'    {layer}["{_named(of.subsets[layer])}"]' for layer in inside)]
    for key, arrow in (("feeds", "-->"), ("acts_on", "-.->")):
        lines += [f"    {layer} {arrow} {to}" for layer in inside for to in of.said(layer, key)]
    lines += [f"    {to} --> {layer}" for layer in inside for to in of.said(layer, "made_from")]
    return "\n".join(["```mermaid", "flowchart LR", *lines, "  end", "```"])


def _has(model: build.Model, layer: str, n: Counter) -> list[str]:
    """What there is in a layer."""
    of = model.layers.of
    other = [(code(name), str(len(cls.attributes)), cls.description) for name, cls in model.view.all_classes().items()
             if of.get(name) == layer and name not in model.objects.values()]
    if layer == ROWS:
        rows = [(f"[{obj}](Objects.md#{obj})", len(_own(model, obj)), len(model.actions(obj)), model.cls(obj).description) for obj in model.objects]
        return [f"The {len(rows)} objects, with {sum(row[1] for row in rows)} fields and {sum(row[2] for row in rows)} actions:",
                table("Object | Fields | Actions | What it is", [(name, str(fields), str(actions), text) for name, fields, actions, text in rows]),
                "And what is not an object:", table("Row | Columns | What it is", other)]
    if layer == ENVELOPE:
        return [f"The schema is that of release {model.view.schema.version}. A generated file says in its first lines what made it, and from what.",
                "The model was made from these, each at one commit:",
                table("Source | Commit | Here as", [(f"[{s.home.removeprefix('https://github.com/')}]({s.home})", code(s.commit), _links([s.path]))
                                                    for s in layers.sources()])]
    if layer == PROJECTION:
        elastic, stix = model.elasticsearch, model.standard.conventions
        return ["What goes out has a version of its own, because others read it:",
                table("To | Version | In the words of", [("Elasticsearch", str(elastic["contract"]["version"]), f"ECS {elastic['constants']['ecs.version']}"),
                                                          ("STIX", str(stix["contract"]["version"]), "STIX 2.1")])]
    return [table("What it has | How many | What one is", [(code(name), str(n[name]), said["description"])
                                                           for _, name, said in model.layers.elements() if n[name] and of[name] == layer]),
            *(["And the rows of a file that each case has:", table("Row | Columns | What it is", other)] if other else [])]


def layers_page(model: build.Model) -> str:
    of, n = model.layers, _counted(model)
    parts = ["What each part of the model is for. A value goes through four layers on its way from the evidence to a row: a parser "
             "writes it, in a record of one class of evidence, and a map puts it in a column. Two more layers act on that, one is "
             "around them all, and the rows go out to Elasticsearch and to STIX.",
             _diagram(of),
             f"Every file of the model is in one layer, and {_links([layers.MODEL + layers.LAYERS])} names the layers. What is in a layer "
             "refers to that layer, or to one that its arrows lead to, and the projection to the rows it is made from. The rows refer to "
             "nothing else: they know nothing of the parsers. The build holds the model to this."]
    for layer, said in of.subsets.items():
        parts += [f"## {_named(said)}", said["description"], *_has(model, layer, n),
                  f"Written in {_links(_places(of, layer))}. More on it: {_links(of.said(layer, 'read_more'))}."]
    return page("The layers of the model", MODULE, *parts)


# --------------------------------------------------------------------------- #
# the rows
# --------------------------------------------------------------------------- #
def _kind(slot) -> str:
    range_ = str(slot.range or "string")
    if slot.multivalued:
        return "a list of texts"
    return KINDS.get(range_) or f"[`{range_}`]({'Relationships.md' if range_ == VERBS else '#how-a-value-is-written'})"


def _also(paths: list[str]) -> str:
    return f", and {code(*paths)}" if paths else ""


def _elastic(a: dict, native: str, owners: dict[str, str]) -> str:
    """Where a value goes in Elasticsearch. `owners` has the field that each place belongs to."""
    if _truthy(a.get("es_native")):
        return f"`{native}`, because ECS has no field for it"
    empty = f", when `{owners[str(a['ecs_field'])]}` is empty" if _truthy(a.get("ecs_fallback")) else ""
    return code(str(a["ecs_field"])) + _also(_list(a.get("ecs_also", ""))) + empty


def _stix(a: dict) -> str:
    """Where a value goes in STIX."""
    if not a.get("stix_path"):
        return "not as such" if _truthy(a.get("stix_skip")) else "kept on the observation"
    empty = ", when no other column gives it" if _truthy(a.get("stix_fallback")) else ""
    return code(str(a["stix_path"])) + _also(_list(a.get("stix_also", ""))) + empty


def _columns(model: build.Model, slots: dict, native: str = "", stix: bool = True) -> str:
    said = {name: model.annotations(slot) for name, slot in slots.items()}
    owners = {str(a["ecs_field"]): name for name, a in said.items() if a.get("ecs_field") and not _truthy(a.get("ecs_fallback"))}
    return table("Column | What it says | It is | In Elasticsearch" + (" | In STIX" if stix else ""),
                 [(code(name), slot.description, _kind(slot), _elastic(said[name], native + name, owners), *([_stix(said[name])] if stix else []))
                  for name, slot in slots.items()])


def _object(model: build.Model, obj: str) -> list[str]:
    cls = model.cls(obj)
    a = model.annotations(cls)
    elastic = [f"In Elasticsearch its rows are in `{a['es_data_stream']}`, and their `event.category` is {code(*_list(a['ecs_category']))}."]
    elastic += [f"Their `event.outcome` comes from `{a['ecs_outcome_from_field']}`."] if a.get("ecs_outcome_from_field") else []
    elastic += [str(a["ecs_note"])] if a.get("ecs_note") else []
    says = [f"In STIX it is an event: its relationships end on the observation, and the thing it names is a `{a['stix_type']}`."
            if "stix_relationship_end" in a else f"In STIX it is a `{a['stix_type']}`."]
    says += [f"ATT&CK calls it {listed(_list(a['attack_elements']))}."] if a.get("attack_elements") else ["ATT&CK has no word for it."]
    for name in model.header:
        said = model.annotations(model.header_override(obj, name)) if name != "car_action" else {}
        also = [code(path) for key in ("ecs_also", "stix_also") for path in _list(said.get(key, ""))]
        says += [f"Its `{name}` goes to {listed(also)} too."] if also else []
    values = {name: model.annotations(value) for name, value in model.action_enum(obj).permissible_values.items()}
    outcome = any("ecs_event_outcome" in v for v in values.values())
    return [f"### {obj}", cls.description, " ".join(elastic), " ".join(says),
            table("Action | `event.type`" + (" | `event.outcome`" if outcome else ""),
                  [(code(name), code(*_list(v["ecs_event_type"])), *([code(v["ecs_event_outcome"]) if "ecs_event_outcome" in v else ""] if outcome else []))
                   for name, v in values.items()]),
            _columns(model, _own(model, obj), f"car.{obj}.")]


def _notes(model: build.Model) -> list[str]:
    """What the engine adds to the record that a row has of its source."""
    of, on = note_files.column(model), note_files.noted_on(model)
    cls = model.view.get_class(note_files.class_of(model))
    home = model.annotations(model.header_slot(of))

    def kind(slot) -> str:
        if str(slot.range) == note_files.ANY:
            return "a list of records" if slot.multivalued else "a record"
        return _kind(slot)

    return [f"## What the engine adds to `{of}`",
            f"`{of}` is the source's own record, under the names that the source gives its fields. The engine writes there "
            "too, under names of its own, what it worked out and no column holds. These are all of them. Every other key "
            "is the source's.",
            table("Note | What it says | It is | A row of", [(code(name), slot.description, kind(slot), listed([f"[{obj}](#{obj})" for obj in on[name]]) or "any object")
                                                             for name, slot in cls.attributes.items()]),
            f"A note goes where `{of}` goes: under `{home['ecs_field']}` in Elasticsearch, and under `{home['stix_path'].split(':', 1)[1]}` "
            f"of the observation in STIX. The notes are written in `{layers.MODEL}car/native.yaml`. What an [edge that has a name]"
            "(Relationships.md) is made by is a column or one of them, and so is the link that a relationship rule waits for."]


def _forms(model: build.Model) -> list[str]:
    view, actions = model.view, {model.action_enum(obj).name for obj in model.objects}
    return ["## How a value is written",
            "Whatever the source wrote, a row has it in one way. These are texts of one form:",
            table("Form | What it is | It matches", [(code(name), t.description, code(t.pattern) if t.pattern else "")
                                                     for name, t in view.all_types().items() if t.typeof]),
            "And these are one word of a list:",
            table("List | What it says | Its words", [(code(name), enum.description, code(*enum.permissible_values))
                                                      for name, enum in view.all_enums().items() if name not in actions and name != VERBS])]


def objects_page(model: build.Model) -> str:
    other = []
    for cname in [*model.rows.values(), build.LOOKUP_CLASS]:
        cls = model.view.get_class(cname)
        a = model.annotations(cls)
        stix = "stix_type" in a
        other += [f"### {cname}", cls.description,
                  f"In Elasticsearch: `{a.get('es_data_stream') or a['es_lookup_index'] + '-*'}`. In STIX: {code(a['stix_type']) if stix else 'not as such'}.",
                  _columns(model, cls.attributes, stix=stix)]
    return page("The rows", MODULE,
                "Every row that Byakugan writes, column by column. The rows are written in the schema (`SSOT/model/car/` and "
                "`SSOT/model/relationships/rows.yaml`), and this page is made from it.",
                "A place in STIX is written as in STIX's own patterns, and a column in brackets names another object than the one the row "
                "is about: [how a path is written](../../SSOT/model/stix/README.md#how-a-path-is-written). What STIX has no place for is "
                "kept on the observation of the row, under `x_car_fields`.",
                "## Every row of an object", "These columns come first, whatever the object.",
                _columns(model, {name: model.header_slot(name) for name in model.header}),
                *_notes(model),
                "## The objects", *(part for obj in model.objects for part in _object(model, obj)),
                "## The other rows", *other, *_forms(model))


# --------------------------------------------------------------------------- #
# the registry of a case's evidence
# --------------------------------------------------------------------------- #
def registry_page(model: build.Model) -> str:
    of = registry_files.registry(model)
    always = [code(name) for name, slot in of.columns.items() if slot.required]
    return page("The registry of a case's evidence", MODULE,
                f"Each case has one, `{of.file}` in its folder. It is a SQLite file with the table `{of.table}`, and [L1-physical]"
                "(../L1-Physical-Registry.md) says what it is for, and who writes and reads it.",
                of.description,
                table("Column | What it says | Where its value is from | Records of the asset have it",
                      [(code(name), slot.description, slot.readonly or "Whoever registers the asset gives it.",
                        "where they have none of their own" if "stamped" in model.annotations(slot) else "") for name, slot in of.columns.items()]),
                f"Every value is a text. {listed(always)} are always there, and the others where somebody knows them. A row is found by its "
                f"{listed([code(name) for name in of.key])}. This is version {of.version} of the table, which the file has as its `user_version`.",
                f"The table is written in `{layers.MODEL}spindle/l1_physical.yaml`.")


# --------------------------------------------------------------------------- #
# the annotations
# --------------------------------------------------------------------------- #
_ON = {"class": "a class", "slot": "a field or a column", "value": "an action, or another word of a closed set", "type": "a type",
       "layer": "a layer"}


def annotations_page() -> str:
    return page("The annotations", MODULE,
                "What the schema says besides what LinkML has a word for is an annotation. One that is for a target has the target's prefix: "
                "`ecs_` and `es_` are for Elasticsearch, `stix_` for STIX. This is all of them, and the build fails on any other "
                "(`VOCABULARY` in `SSOT/utils/generator/build.py`).",
                *(part for kind, keys in build.VOCABULARY.items() for part in (
                    f"## On {_ON[kind]}", table("Annotation | What it says", [(code(key), re.sub("^true:", "`true`:", text)) for key, text in keys.items()]))))


def pages() -> dict[str, str]:
    """{path below the repository's root: the text}."""
    model = build.Model()
    return {LAYERS: layers_page(model), OBJECTS: objects_page(model), ANNOTATIONS: annotations_page(), REGISTRY: registry_page(model)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 if a page is out of step")
    stale = write(pages(), MODULE, ap.parse_args(argv).check)
    print("\n".join(stale) or "the pages of the model match it", file=sys.stderr if stale else sys.stdout)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
