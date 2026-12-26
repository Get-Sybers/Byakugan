"""The layers of the model: which one each part of it is in, and what may refer to what.

SSOT/model/layers.yaml names them, as subsets of the schema, with the arrows between them: it is the model
canvas, written down. `problems()` holds every file of the model to it:

- a module of the schema names the one layer it is of. What is in it of another one names its own, and a
  field never does, because it is of its class's layer;
- any other file is of the layer of the class that says what it is made of, or of the one that names it
  (`written_in`);
- what is in a layer refers to that layer, or to one that its arrows lead to.

The build runs it. What a reader gets of it is docs/datamodel/Layers.md (model_pages.py).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Iterator
from typing import NamedTuple

import yaml

from SSOT.utils.generator import evidence_files, identity_files, rule_files

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
MODEL = "SSOT/model/"
LAYERS = "layers.yaml"
ARROWS = ("feeds", "acts_on", "made_from")
# the files that are data, by the class that says what each is made of
SHAPES = {f"{folder}/{name}": cname for folder, shapes in (
    ("schema", evidence_files.SHAPES), ("spindle", identity_files.SHAPES),
    ("relationships", {name: cname for name, (cname, _) in rule_files.FILES.items()})) for name, cname in shapes.items()}
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class Layers:
    """The layers, and every module of the schema, of the model in a directory."""

    def __init__(self, folder: str):
        self.folder = folder
        self.subsets: dict[str, dict] = self._read(LAYERS)["subsets"]
        self.files = sorted(os.path.relpath(os.path.join(at, name), folder).replace(os.sep, "/")
                            for at, _, names in os.walk(folder) for name in names
                            if not name.startswith(".") and not name.endswith((".md", ".pyc")))
        self.modules = {file: self._read(file) for file in self.files
                        if file.endswith(".yaml") and file != LAYERS and self.named(file) is None}

    def _read(self, file: str) -> dict:
        with open(os.path.join(self.folder, file), encoding="utf-8") as fh:
            return yaml.load(fh, Loader=_LOADER)  # noqa: S506 (a safe loader)

    def said(self, layer: str, key: str) -> list[str]:
        """What a layer says under a key, as a list."""
        return [part.strip() for part in str((self.subsets[layer].get("annotations") or {}).get(key, "")).split(",") if part.strip()]

    def named(self, file: str) -> str | None:
        """The layer that names a file of the model, or a folder it is in."""
        return next((layer for layer in self.subsets for path in self.said(layer, "written_in")
                     if f"{MODEL}{file}/".startswith(f"{path}/")), None)

    def elements(self) -> Iterator[tuple[str, str, dict]]:
        """(module, name, what the schema says of it) for each class, closed set and type."""
        for file, doc in self.modules.items():
            for kind in ("classes", "enums", "types"):
                for name, said in (doc.get(kind) or {}).items():
                    yield file, name, said or {}

    @property
    def of(self) -> dict[str, str]:
        """{a class, a closed set or a type: its layer}. A class of any value is of none."""
        return {name: tag for file, name, said in self.elements() if said.get("class_uri") != "linkml:Any"
                for tag in (said.get("in_subset") or self.modules[file].get("in_subset") or [])[:1]}

    def of_file(self, file: str) -> str | None:
        """The layer of a file of the model."""
        if file in self.modules:
            return (self.modules[file].get("in_subset") or [None])[0]
        return self.of.get(SHAPES[file]) if file in SHAPES else self.named(file)

    def reach(self, layer: str) -> set[str]:
        """The layers that what is in a layer may refer to."""
        seen, todo = set(), [layer]
        while todo:
            at = todo.pop()
            if at in self.subsets and at not in seen:
                seen.add(at)
                todo += self.subsets if self.said(at, "around") else [to for arrow in ARROWS for to in self.said(at, arrow)]
        return seen


class Source(NamedTuple):
    """What the model is made from: its home, the commit of it, and where that is here."""

    home: str
    commit: str
    path: str


def sources(root: str = ROOT) -> list[Source]:
    """Each source once. A submodule's commit is git's to say. A copy, and what an importer took from a source,
    says in its own first lines where it is from."""
    def git(*args: str) -> list[str]:
        return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, check=True).stdout.splitlines()

    found = []
    said = dict(line.split(" ", 1) for line in git("config", "--file", ".gitmodules", "--get-regexp", r"\.(path|url)$"))
    for key, path in said.items():
        if key.endswith(".path"):
            commit = git("ls-files", "-s", "--", path)[0].split()[1]          # "<mode> <commit> <stage>\t<path>"
            found.append(Source(said[key.removesuffix("path") + "url"].removesuffix(".git"), commit, path + "/"))
    for path in git("ls-files", "--", f"{MODEL}sources", f"{MODEL}schema/vendor"):
        if not os.path.isfile(os.path.join(root, path)):
            continue                                                          # a submodule
        with open(os.path.join(root, path), encoding="utf-8") as fh:
            text = fh.read()
        if path.endswith(".json"):
            origin = json.loads(text).get("generated_from") or []
            found += [Source(o.get("repository", o.get("repo", "")).removesuffix(".git"), o["commit"], path)
                      for o in (origin if isinstance(origin, list) else [origin]) if isinstance(o, dict)]
        elif m := re.search(r"generated_from: (\S+).*?commit: ([0-9a-f]{40})", text[:2000], re.S):
            # a note about a whole folder is written in the folder
            found.append(Source(m[1], m[2], path.removesuffix("VENDOR.md")))
    return list({(s.home, s.commit): s for s in reversed(found)}.values())[::-1]


def _refers_to(said) -> Iterator[str]:
    """Every name that a part of the schema has as what it is, or as what a value of it is."""
    if isinstance(said, dict):
        for key, value in said.items():
            if key in ("range", "is_a", "typeof") and isinstance(value, str):
                yield value
            elif key != "annotations":
                yield from _refers_to(value)
    elif isinstance(said, list):
        for one in said:
            yield from _refers_to(one)


def _tagged_inside(said: dict) -> list[str]:
    """The fields and the words of a part of the schema that name a layer."""
    return [name for key in ("attributes", "slot_usage", "permissible_values") for name, one in (said.get(key) or {}).items()
            if isinstance(one, dict) and "in_subset" in one]


def problems(layers: Layers) -> list[str]:
    """Where the model is not as its layers say."""
    found = []
    for layer in layers.subsets:
        for arrow in ARROWS:
            found += [f"{LAYERS}: {layer}: `{arrow}` names {to}, which is not a layer" for to in layers.said(layer, arrow) if to not in layers.subsets]
    if len([layer for layer in layers.subsets if layers.said(layer, "around")]) != 1:
        found.append(f"{LAYERS}: one layer is `around` the others")

    def tag(where: str, tags) -> str | None:
        if not tags or len(tags) != 1:
            found.append(f"{where} names the one layer it is of, as `in_subset`")
        elif tags[0] not in layers.subsets:
            found.append(f"{where}: {tags[0]} is not a layer ({LAYERS})")
        else:
            return tags[0]
        return None

    module_of = {file: tag(f"{file}: a module of the schema", doc.get("in_subset")) for file, doc in layers.modules.items()}
    for file, name, said in layers.elements():
        if "in_subset" in said and tag(f"{file}: {name}: what is of another layer than its module", said["in_subset"]) == module_of[file]:
            found.append(f"{file}: {name} is of the layer of its module, so it names none")
        found += [f"{file}: {name}.{inside} is of the layer of {name}, so it names none" for inside in _tagged_inside(said)]
    if found:
        return found
    of = layers.of
    for file, name, said in layers.elements():
        found += [f"{file}: {name} ({of[name]}) refers to {other} ({of[other]}), and no arrow of {LAYERS} leads there"
                  for other in dict.fromkeys(_refers_to(said)) if name in of and of.get(other, of[name]) not in layers.reach(of[name])]
    return found + [f"{file}: no layer of {LAYERS} has this file" for file in layers.files if file != LAYERS and layers.of_file(file) is None]
