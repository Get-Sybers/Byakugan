"""The lists of the model's first two layers, held to the schema.

SSOT/model/schema/ has three files written by hand: classes.yml (what each kind of evidence is, and what it
shows), evidence_rules.yml (how far that goes) and profiles.yml (what each parser writes). `problems()`
says what is wrong with them:

- their shape, by LinkML's own validator, against evidence.yaml beside them;
- what a shape cannot say: an object and an action are the model's, a map belongs to one class and one
  parser and a file to one parser, and a class, a parser, a row, a STIX object or a ForensicArtifacts
  definition that an entry names is one there is.

profiles.yml also says which maps read a file, by its name. `files()` is that as the engine's module
embeds it, because it has no YAML reader; the build writes it.

That the lists and the maps fit together is SSOT/utils/generator/evidence_pages.py's to check: the maps are in Go.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from collections.abc import Iterable, Iterator

import yaml

from SSOT.utils import tree
from SSOT.utils.generator import shapes

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
CLASSES, RULES, PROFILES = "classes.yml", "evidence_rules.yml", "profiles.yml"
SHAPES = {CLASSES: "ArtefactClasses", RULES: "EvidenceRules", PROFILES: "ParserProfiles"}
ARTEFACTS = os.path.join("SSOT", "model", "sources", "forensicartifacts.index.json")
GO_PARSERS = os.path.join("go", "internal", "authoring", "parsers.json")
# a rule for every class
ALL = "all"
# the parser whose maps are for event logs, one family that sees every record of a file
EVENT_LOGS = "EvtxECmd"


class Lists:
    """The three files, of the model in a directory."""

    def __init__(self, folder: str = tree.MODEL):
        self.folder = os.path.join(folder, "schema")
        self.docs = {}
        for name in SHAPES:
            with open(os.path.join(self.folder, name), encoding="utf-8") as fh:
                self.docs[name] = yaml.safe_load(fh)

    @property
    def classes(self) -> dict[str, dict]:
        return self.docs[CLASSES]["classes"]

    @property
    def rules(self) -> list[dict]:
        return self.docs[RULES]["rules"]

    @property
    def tools(self) -> dict[str, dict]:
        return self.docs[PROFILES]["tools"]

    @property
    def lanes(self) -> dict[str, str]:
        """{map, or map/variant: its class}."""
        return {lane: family for family, c in self.classes.items() for lane in c["lanes"]}

    @property
    def parser_of(self) -> dict[str, str]:
        """{map: the parser it is for}."""
        return {name: tool for tool, t in self.tools.items() for name in t.get("maps", ())}

    @property
    def routes(self) -> list[tuple[str, str, list[str]]]:
        """What is in the name of a file, the parser that writes it, and what reads it: maps, an adapter,
        or nothing. The longest one comes first, because one can be a part of another."""
        out = []
        for tool, t in self.tools.items():
            read: dict[str, list[str]] = {}
            for name, m in t.get("maps", {}).items():
                for file in m["files"]:
                    read.setdefault(file, []).append(name)
            stand = t.get("stands_in_for")
            if stand is not None:
                maps = [stand["adapter"]] if "adapter" in stand else list(self.tools[stand["tool"]]["maps"])
                read |= {file: maps for file in stand["files"]}
            read |= {file: [] for file in t.get("unread", ())}
            out += [(file, tool, names) for file, names in read.items()]
        return sorted(out, key=lambda route: (-len(route[0]), route[0]))


def files(lists: Lists) -> dict[str, str]:
    """{path below the repository's root: the text} of what the engine embeds: which maps read a file,
    and the maps for event logs."""
    doc = {"routes": [[file, names] for file, _, names in lists.routes], "evtx_maps": list(lists.tools[EVENT_LOGS]["maps"])}
    return {GO_PARSERS: json.dumps(doc, indent=1) + "\n"}


def problems(lists: Lists, model, root: str = ROOT) -> list[str]:
    """Everything that is wrong with the lists, over the model (build.Model). `root` is the repository
    that has the index of ForensicArtifacts."""
    found = shapes.problems(os.path.join(lists.folder, "evidence.yaml"), lists.docs, SHAPES)
    if found:
        return found                  # a file of another shape cannot be read any further
    actions = {obj: set(model.actions(obj)) for obj in model.objects} | {
        obj: set(names) for obj, names in lists.docs[CLASSES]["promoted"].items()}
    return [*_class_problems(lists, actions, root), *_rule_problems(lists, actions), *_profile_problems(lists)]


def _twice(names: Iterable[str]) -> list[str]:
    return sorted(name for name, n in Counter(names).items() if n > 1)


def _class_problems(lists: Lists, actions: dict[str, set[str]], root: str) -> Iterator[str]:
    with open(os.path.join(root, ARTEFACTS), encoding="utf-8") as fh:
        artefacts = {a["name"] for a in json.load(fh)["artifacts"]}
    # the STIX objects that OASIS publishes a schema for
    stix = {name.removesuffix(".json") for name in os.listdir(os.path.join(lists.folder, "vendor", "oasis", "observables"))}
    for lane in _twice(lane for c in lists.classes.values() for lane in c["lanes"]):
        yield f"{CLASSES}: {lane} is a map of two classes"
    for family, c in lists.classes.items():
        if c.get("object") and c["object"] not in stix:
            yield f"{CLASSES}: {family}: STIX has no object {c['object']}"
        for cited in c["fa"]:
            if cited["id"] not in artefacts:
                yield f"{CLASSES}: {family}: ForensicArtifacts has no {cited['id']}"
        rows = c.get("evidences", ())
        for r in rows:
            if r["action"] not in actions.get(r["object"], ()):
                yield f"{CLASSES}: {family}: {r['object']} has no action {r['action']}"
        for obj, action, when in _twice((r["object"], r["action"], r["when"]) for r in rows):
            yield f"{CLASSES}: {family}: two rows of {obj} {action}, {when}"


def _rule_problems(lists: Lists, actions: dict[str, set[str]]) -> Iterator[str]:
    for name in _twice(r["id"] for r in lists.rules):
        yield f"{RULES}: two rules are {name}"
    whens = {family: [r["when"] for r in c.get("evidences", ())] for family, c in lists.classes.items()}
    for r in lists.rules:
        scope = r["scope"]
        for family in scope.get("family", ()):
            if family != ALL and family not in lists.classes:
                yield f"{RULES}: {r['id']}: {family} is not a class"
        for obj in scope.get("object", ()):
            if obj not in actions:
                yield f"{RULES}: {r['id']}: {obj} is not an object"
        for ground in r["grounds"]:
            family, colon, row = ground.partition(":")
            # what is in brackets is a remark, on either side
            row = row.split(" (")[0]
            if colon and family in whens and not any(when.startswith(row) for when in whens[family]):
                yield f"{RULES}: {r['id']}: {family} has no row {row}"


def _files_of(tool: dict) -> set[str]:
    """What is in the names of the files that a parser writes."""
    return {*(file for m in tool.get("maps", {}).values() for file in m["files"]),
            *tool.get("stands_in_for", {}).get("files", ()), *tool.get("unread", ())}


def _profile_problems(lists: Lists) -> Iterator[str]:
    for slug in _twice(t["slug"] for t in lists.tools.values()):
        yield f"{PROFILES}: two parsers are {slug}"
    for name in _twice(name for t in lists.tools.values() for name in t.get("maps", ())):
        yield f"{PROFILES}: {name} is a map of two parsers"
    for file in _twice(file for t in lists.tools.values() for file in _files_of(t)):
        yield f"{PROFILES}: {file} is a file of two parsers"
    if not lists.tools.get(EVENT_LOGS, {}).get("maps"):
        yield f"{PROFILES}: {EVENT_LOGS} has the maps for event logs"
    for tool, t in lists.tools.items():
        where = f"{PROFILES}: {tool}"
        if t["in_house"] != ("fields" in t) or t["in_house"] == ("types" in t):
            yield f"{where}: one of ours lists its `fields`, and any other the `types` of those that are not text"
        for name in _twice(f["name"] for f in t.get("fields", ())):
            yield f"{where}: {name} is in its record twice"
        if t.get("artefact_class", next(iter(lists.classes))) not in lists.classes:
            yield f"{where}: {t['artefact_class']} is not a class"
        if [bool(t.keys() & {"maps", "stands_in_for"}), "artefact_class" in t, "no_class" in t].count(True) != 1:
            yield f"{where}: a parser that no map reads says its `artefact_class`, or with `no_class` why it has none"
        if "stands_in_for" in t and not lists.tools.get(t["stands_in_for"]["tool"], {}).get("maps"):
            yield f"{where}: {t['stands_in_for']['tool']} is not a parser with maps"
