"""What the engine adds to the native record of a row, as the engine and the loader have it.

`native` is a source's own record, and the engine writes there too, under names of its own: the notes. They are a
class of the schema (SSOT/model/car/native.yaml), which says with `car_notes` which column they are in. The build
writes what `files()` returns:

    go/internal/notes/notes.go    their names, and the words of the closed sets that only they have

`kinds()` is what the loader's check of a row has of them (row_types.py).
"""

from __future__ import annotations

import os
import re
import textwrap

from SSOT.utils.generator.registry_files import go_name

GO_NAMES = os.path.join("go", "internal", "notes", "notes.go")
IN, ON = "car_notes", "noted_on"
ANY = "Any"
_MADE = "python -m SSOT.utils.generator.build from SSOT/model/car/native.yaml. DO NOT EDIT."
_SNAKE = re.compile(r"[a-z][a-z0-9_]*")


def class_of(model) -> str | None:
    """The class of the notes: the one that says which column they are in."""
    named = [name for name, cls in model.view.all_classes().items() if IN in model.annotations(cls)]
    return named[0] if len(named) == 1 else None


def notes(model) -> dict:
    """{name: the slot} of every note, in the order of the schema."""
    return dict(model.view.get_class(class_of(model)).attributes)


def column(model) -> str:
    """The column of the header that the notes are in."""
    return str(model.annotations(model.view.get_class(class_of(model)))[IN])


def noted_on(model) -> dict[str, list[str]]:
    """{note: the objects whose rows can have it}. An empty list is a row of any object."""
    return {name: [part.strip() for part in str(model.annotations(slot).get(ON, "")).split(",") if part.strip()]
            for name, slot in notes(model).items()}


def _own_enums(model) -> dict:
    """The closed sets that are written with the notes, and that a note has as its range."""
    cname = class_of(model)
    module = model.view.in_schema(cname)
    ranges = {str(slot.range) for slot in notes(model).values()}
    return {name: enum for name, enum in model.view.all_enums().items() if name in ranges and model.view.in_schema(name) == module}


def misread(model) -> list[str]:
    """What keeps the notes, and the rules that read them, from being read at all."""
    cname = class_of(model)
    if cname is None:
        return [f"one class says which column the engine's notes are in, with `{IN}`"]
    of = column(model)
    if of not in model.header or str(model.header_slot(of).range) != ANY:
        return [f"{cname}: `{IN}` names {of}, which is not a column that holds a source's own record"]
    return []


def problems(model) -> list[str]:
    """What the schema may not say of the notes."""
    if found := misread(model):
        return found
    cname, of = class_of(model), column(model)
    taken = {*model.header, *(field for obj in model.objects for field in model.fields(obj))}
    for name, slot in notes(model).items():
        where, range_ = f"{cname}.{name}", str(slot.range or "string")
        if not _SNAKE.fullmatch(name):
            found.append(f"{where}: a name is lowercase snake_case")
        if name in taken:
            found.append(f"{where}: a column has this name, and a note is what the model has no column for")
        if not slot.description:
            found.append(f"{where}: a note has a description")
        if range_ not in ("string", "integer", ANY) and range_ not in model.view.all_enums():
            found.append(f"{where}: a note is a text, a whole number, a word of a closed set, or a record (`{ANY}`)")
        if slot.multivalued and range_ not in ("string", ANY):
            found.append(f"{where}: a list is of texts or of records")
        if slot.required:
            found.append(f"{where}: no note is `required`: a row has the ones that the engine worked out")
        if extra := sorted(set(model.annotations(slot)) - {ON}):
            found.append(f"{where}: `{extra[0]}` is not for a note. It goes where `{of}` goes")
        for obj in noted_on(model)[name]:
            if obj not in model.objects:
                found.append(f"{where}: `{ON}` names {obj}, which is not an object")
    return found


def kinds(model, column_schema, defs: dict) -> dict:
    """What a row's `native` is held to: each note of its kind, where the row has it. Any other key is the
    source's own, and so is a `native` that is no record. `column_schema` makes a column's schema of LinkML's."""
    return {"properties": {name: column_schema(spec) for name, spec in defs[class_of(model)]["properties"].items()}}


def _comment(text: str, indent: str = "") -> str:
    return "\n".join(f"{indent}// {line}" for line in textwrap.wrap(" ".join(text.split()), 100 - 4 * len(indent)))


def _go_names(model) -> str:
    said = notes(model)
    names = "\n".join(f'{_comment(slot.description, chr(9))}\n\t{go_name(name)} = "{name}"' for name, slot in said.items())
    words = "".join(
        f"\n// The words of {enum_name}: {' '.join(enum.description.split()).rstrip('.')}.\nconst (\n"
        + "\n".join(f'{_comment(value.description, chr(9))}\n\t{enum_name}{go_name(word)} = "{word}"' for word, value in enum.permissible_values.items())
        + "\n)\n" for enum_name, enum in _own_enums(model).items())
    every = "\n".join(f"\t{go_name(name)}," for name in said)
    return (f"// Code generated by {_MADE}\n\n"
            f"// Package notes is the names of what the engine adds to the `{column(model)}` of a row, beside the source's\n"
            "// own fields: which row it linked this one to and how surely, which rows it folded into this one, what\n"
            "// the row's guid was made from, and a value that its column could not hold. The engine writes and reads\n"
            "// a note by its name here, and by no text of its own.\npackage notes\n\n"
            f"// The notes.\nconst (\n{names}\n)\n{words}\n"
            f"// All is every note, in the order of the schema.\nvar All = []string{{\n{every}\n}}\n")


def files(model, gofmt) -> dict[str, str]:
    """{path below the repository's root: the text} of what the build writes."""
    return {GO_NAMES: gofmt(_go_names(model))}
