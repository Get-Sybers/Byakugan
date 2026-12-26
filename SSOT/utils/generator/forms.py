"""How the values of a field are written: the types and the closed sets of the schema, as every consumer has them.

A field whose value has a form of its own names it as its `range` (SSOT/model/car/types.yaml). `forms()` is
each of them by name, as go/internal/carmodel/car_model.json has it:

    around     characters that a value may have around it, which are taken off
    letters    `lower` or `upper`, the case that its letters are given
    dash       what stands in it where a source has a dash
    read_as    `address`: an IP address, which has a short form of its own
    starts     {a beginning, in small letters: how it is written}, for a path that starts with a word of a set
    pattern    what a value has to match then
    words      {a word, in small letters: how it is written}, for a closed set, which has nothing else

The engine writes a row by it (go/internal/carmodel, Form), and the tools read a value by it
(SSOT/utils/tree.py, as_written). SSOT/fixtures/forms.yaml holds the two to each other.
"""

from __future__ import annotations

import os
import re

import yaml

from SSOT.utils import tree

FIXTURES = "forms.yaml"                 # in SSOT/fixtures/
SAID = ("around", "letters", "dash", "read_as")
LETTERS, ADDRESS = ("lower", "upper"), "address"


def _types(model) -> dict:
    """The types that are ours, not LinkML's."""
    return {name: t for name, t in model.view.all_types().items() if t.typeof}


def _ways(enum) -> list[tuple[str, str]]:
    """Every way to write each word of a closed set, in small letters, and the word."""
    return [(way.lower(), word) for word, value in enum.permissible_values.items()
            for way in dict.fromkeys([str(word), *map(str, value.aliases or ())])]


def _slots(model) -> dict[str, dict]:
    """The columns of the header and of each object, by their class. A closed set that the header has is the
    engine's own word, which no source writes, so those columns are not among them."""
    own = {cname: {n: s for n, s in model.cls(obj).attributes.items() if n not in model.header}
           for obj, cname in model.objects.items()}
    return {model.header_class: {n: s for n in model.header if model.enum_of(s := model.header_slot(n)) is None}, **own}


def forms(model) -> dict[str, dict]:
    """The form of each type, and of each closed set that a source's word is one of."""
    out = {}
    for name, t in _types(model).items():
        ann = model.annotations(t)
        out[name] = {**{key: str(ann[key]) for key in SAID if key in ann},
                     **({"starts": dict(_ways(model.view.get_enum(str(ann["starts_with"]))))} if "starts_with" in ann else {}),
                     **({"pattern": str(t.pattern)} if t.pattern else {})}
    for slots in _slots(model).values():
        for slot in slots.values():
            if (enum := model.enum_of(slot)) is not None:
                out[enum.name] = {"words": dict(_ways(enum))}
    return out


def by_column(model) -> dict[str, str]:
    """{a column of a row that has a form: its form}. It is one, whatever the object (`problems`)."""
    return {name: str(slot.range) for slots in _slots(model).values() for name, slot in slots.items()
            if str(slot.range) in model.forms}


def _type_problems(model) -> list[str]:
    found = []
    for name, t in _types(model).items():
        ann, where = model.annotations(t), f"type {name}"
        if not t.description or not t.examples:
            found.append(f"{where}: a type has a description, and examples in its form")
        if str(ann.get("letters", LETTERS[0])) not in LETTERS:
            found.append(f"{where}: `letters` is {' or '.join(LETTERS)}")
        if str(ann.get("read_as", ADDRESS)) != ADDRESS:
            found.append(f"{where}: `read_as` is {ADDRESS}")
        if "starts_with" in ann and str(ann["starts_with"]) not in model.view.all_enums():
            found.append(f"{where}: `starts_with` names {ann['starts_with']}, which is not a closed set")
        try:
            re.compile(str(t.pattern or ""))
        except re.error as e:
            found.append(f"{where}: {t.pattern} is not a pattern: {e}")
    for enum in model.view.all_enums().values():
        ways = [way for way, _ in _ways(enum)]
        for way in sorted({w for w in ways if ways.count(w) > 1}):
            found.append(f"{enum.name}: {way} is two words of it")
    return found


def _of_its_kind(range_: str, form: dict | None, value) -> bool:
    """Whether a value can be one of a field with this range."""
    if form is not None:
        return tree.as_written(form, value) is not None
    if range_ == "integer":
        return tree.to_int(value) is not None
    return range_ != "boolean" or str(value).lower() in ("true", "false")


def problems(model) -> list[str]:
    """What is wrong with the types and the closed sets, and then with the fields that have them: an example that
    is not of its field's kind, or two forms of one column."""
    found = _type_problems(model) or [
        f"type {name}: the example {example.value} is not in its form" for name, t in _types(model).items()
        for example in t.examples if tree.as_written(model.forms[name], example.value) != str(example.value)]
    if found:
        return found
    of: dict[str, str] = {}
    for cname, slots in _slots(model).items():
        for column, slot in slots.items():
            range_ = str(slot.range or "string")
            if of.setdefault(column, range_) != range_ and model.forms.keys() & {of[column], range_}:
                found.append(f"{cname}.{column}: it is {range_} here and {of[column]} on another object: a column has one form")
            for example in slot.examples or ():
                if not _of_its_kind(range_, model.forms.get(range_), example.value):
                    found.append(f"{cname}.{column}: the example {example.value} is not of its range, {range_}")
    return found


def fixtures(folder: str) -> list[dict]:
    """The values of SSOT/fixtures/forms.yaml, for the Go test of the same."""
    with open(os.path.join(folder, FIXTURES), encoding="utf-8") as fh:
        return [{"form": form, "value": str(value), "written": written}
                for form, pairs in yaml.safe_load(fh).items() for value, written in pairs]
