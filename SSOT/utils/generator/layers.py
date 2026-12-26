"""The model's first three layers together: what evidence is, what a parser writes of it, and what the maps
make of that.

The first two are lists, written by hand (SSOT/model/schema/), and the build holds them to the schema
(layer_files.py). The maps are the third. They are logic, written in Go, and read back here from
go/internal/ir/ir.json. `misfits()` says where the lists and the maps do not fit together: every map has a
class, and every map that a class names is one there is; a class that is read has a parser with a profile.

`pages()` is what is made from both: a page for each layer, in docs/ingest-sources/. Only people read
those. A program reads the lists, or the maps.

    python -m SSOT.utils.generator.layers            # write the pages
    python -m SSOT.utils.generator.layers --check    # exit 1 if a page is out of step or something does not fit
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterable
from typing import NamedTuple

from SSOT.utils.generator import mappings, sources_model, spindle
from SSOT.utils.generator.layer_files import CLASSES, PROFILES, ROOT, Lists
from SSOT.utils.generator.mappings import _from_ir

PAGES = os.path.join("docs", "ingest-sources")
# what a leaf of a map reads besides its columns
SLOTS = ("ts", "host", "owning_pid", "owning_guid", "parent_pid")


# --------------------------------------------------------------------------- #
# the lists and the maps
# --------------------------------------------------------------------------- #
class Leaf(NamedTuple):
    """What a map makes of one kind of record."""

    lane: str
    when: str | None              # the predicate that picks the record; None is any other one
    family: str | None            # the class it reads
    object: str
    actions: tuple[str, ...]
    identity: str | None          # the entry of the identity registry its guid is made by
    does: dict                    # the leaf itself (mappings.MAPPINGS)

    @property
    def tool(self) -> str:
        return sources_model.DERIVATIONS[self.lane].tool


def leaves(lists: Lists) -> list[Leaf]:
    """Every leaf of every map, in the order of the maps' names. A map that reads several classes says
    which by the identity of the leaf."""
    out = []
    for lane, entry in sorted(mappings.MAPPINGS.items()):
        for when, does in [*entry["variants"], (None, entry["default"])]:
            if does is not None:
                identity = (does["guid"] or {}).get("spindle")
                out.append(Leaf(lane, when, lists.lanes.get(lane) or lists.lanes.get(identity or ""), does["object"],
                                tuple(sorted(sources_model.resolve_actions(does["action"]))), identity, does))
    return out


def misfits(lists: Lists) -> list[str]:
    """Where the lists and the maps do not fit together."""
    rows = leaves(lists)
    found = [f"{leaf.lane}, {leaf.when or 'any other record'}: no class in {CLASSES} has it"
             for leaf in rows if leaf.family is None]
    there = {leaf.lane for leaf in rows} | {leaf.identity for leaf in rows}
    found += [f"{CLASSES}: {family}: there is no map {lane}" for lane, family in lists.lanes.items() if lane not in there]
    found += [f"{CLASSES}: {leaf.family} is held, and {leaf.lane} reads it" for leaf in rows
              if leaf.family and lists.classes[leaf.family].get("held")]
    read = {leaf.family for leaf in rows if leaf.tool in lists.tools}
    found += [f"{PROFILES}: no parser that {family} is read with has a profile"
              for family in sorted({leaf.family for leaf in rows if leaf.family} - read)]
    return found


def shown(lists: Lists, rows: list[Leaf], family: str) -> list[dict]:
    """What a class shows: its own rows, each with whether a map writes that (`mapped`), and what its maps
    write that no row of its own is about, which has the weight of the class."""
    c = lists.classes[family]
    written = {(leaf.object, action) for leaf in rows if leaf.family == family for action in leaf.actions}
    own = [{**r, "mapped": (r["object"], r["action"]) in written} for r in c.get("evidences", ())]
    rest = written - {(r["object"], r["action"]) for r in own}
    own += [{"object": obj, "action": action, **c["default"], "mapped": True} for obj, action in rest]
    return sorted(own, key=lambda r: (r["object"], r["action"], r.get("when", "")))


def _reads(source) -> set[str]:
    """The fields of the parser's record that one source of a map reads."""
    return {name for name in (sources_model._base_field(source) or "").split(" | ") if name}


def _identified_by(leaf: Leaf) -> set[str]:
    """The fields of the parser's record that a leaf's guid is made of."""
    guid = leaf.does["guid"] or {}
    if leaf.identity is None:
        return {*guid.get("fields", ()), *_reads(guid.get("field")), *_reads(guid.get("marker"))}
    out: set[str] = set()
    for source in spindle.entry(leaf.identity)["identity"].values():
        if source.startswith(spindle.NATIVE):
            key = source.removeprefix(spindle.NATIVE)
            out |= _reads(leaf.does["native_extract"].get(key, key))
        elif source == "timestamp":
            out |= _reads(leaf.does["ts"])
        else:
            out |= _reads(leaf.does["props"].get(source, leaf.does.get(source)))
    return out


# where a field goes, the strongest first
IDENTITY, COLUMN, KEPT, UNREAD = "identity", "column", "kept", "unread"


def fields(lists: Lists, rows: list[Leaf], tool: str, family: str | None) -> list[dict]:
    """What a parser writes for a class: each field's name, kind and use, and for one of ours the line that
    writes it (`at`). Of any other parser, the fields are those the maps read."""
    uses: dict[str, str] = {}
    for leaf in rows:
        if (leaf.tool, leaf.family) != (tool, family):
            continue
        columns = [*leaf.does["props"].values(), *(leaf.does.get(slot) for slot in SLOTS)]
        kept = {*leaf.does["keep"], *(name for s in leaf.does["native_extract"].values() for name in _reads(s))}
        for use, names in ((IDENTITY, _identified_by(leaf)), (COLUMN, {n for s in columns for n in _reads(s)}), (KEPT, kept)):
            for name in names:
                uses[name] = min(use, uses.get(name, use), key=(IDENTITY, COLUMN, KEPT).index)
    t = lists.tools[tool]
    if "fields" in t:
        return [{**f, "use": uses.get(f["name"], UNREAD)} for f in t["fields"]]
    kinds = t["types"] if t["transport"] in ("jsonl", "json") else {}
    return [{"name": name, "type": kinds.get(name, "string"), "use": uses[name]} for name in sorted(uses)]


def profiles(lists: Lists, rows: list[Leaf]) -> list[tuple[str, str, str | None]]:
    """Each profile's name, parser and class. A parser has one for each class that a map reads of what it
    writes, and otherwise one for the class it says it reads, if any."""
    out = []
    for tool, t in lists.tools.items():
        families = sorted({leaf.family for leaf in rows if leaf.tool == tool and leaf.family}) or [t.get("artefact_class")]
        out += [(f"{t['slug']}--{family or 'unrouted'}", tool, family) for family in families]
    return out


# --------------------------------------------------------------------------- #
# the pages
# --------------------------------------------------------------------------- #
_MADE = "<!-- Made by python -m SSOT.utils.generator.layers. Do not edit: the next run writes over it. -->"
_ON = {"filesystem": "a disk", "memory": "an image of memory", "network": "captured traffic", "cloud": "a service's records"}
_SYSTEMS = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}
_FORMS = {"jsonl": "JSON Lines", "json": "JSON", "csv": "CSV", "tsv": "TSV"}


def _code(*names: str) -> str:
    return ", ".join(f"`{name}`" for name in names)


def _and(names: list[str]) -> str:
    return " and ".join(filter(None, (", ".join(names[:-1]), names[-1]))) if names else ""


def _table(head: str, rows: Iterable[Iterable[str]]) -> str:
    """A Markdown table; a cell's bars and line ends are its own no longer."""
    def cell(text: str) -> str:
        return " " + " ".join(text.replace("|", "\\|").split()) + " " if text else " "

    lines = [head.split(" | "), ["---" for _ in head.split(" | ")], *rows]
    return "\n".join("|" + "|".join(map(cell, row)) + "|" for row in lines)


def _page(title: str, *parts: str) -> str:
    return "\n\n".join([f"# {title}", _MADE, *parts]) + "\n"


def classes_page(lists: Lists, rows: list[Leaf]) -> str:
    parts = ["What each kind of evidence is, whichever parser reads it, and what it shows. This is the model's first "
             "layer: the classes and their rows are written in `SSOT/model/schema/classes.yml`, and how far a row goes "
             "in `evidence_rules.yml` beside it.",
             "- **Evidence** is how surely the artefact shows the action: `definitive` when it records it, `heuristic` "
             "when the action is the usual reason for it, `inferred` when it fits the action and other things as well.\n"
             "- **Time** is what the time of the row says: `event-time` is when it happened, `bounded` is a limit on "
             "that, and `none` is no time.\n"
             "- **Map** says whether one of the maps writes such a row today ([Model-Mapping.md](Model-Mapping.md)). A "
             "row without a reason is one that a map writes and nobody has weighed: it has the weight of its class."]
    held = [family for family, c in lists.classes.items() if c.get("held")]
    for family, c in sorted(lists.classes.items()):
        if family in held:
            continue
        where = _and([_SYSTEMS[p] for p in c["platform"]]) or "Any system"
        says = [f"{where}, read from {_ON[c['domain']]}."]
        says += [f"It is about a STIX `{c['object']}`."] if c.get("object") else []
        says += [f"Collected as `{c['surface']}`."] if c.get("surface") else ["Not collected by name."]
        says += [f"ForensicArtifacts: {_code(*(f['id'] for f in c['fa']))}."] if c["fa"] else []
        says += [f"Maps: {_code(*c['lanes'])}."] if c["lanes"] else ["No map reads it yet."]
        parts += [f"## {family}", " ".join(says)]
        table = [(r["object"], r["action"], r["evidence"], r["time"], r.get("when", ""),
                  " ".join(filter(None, (r.get("basis"), r.get("note")))), "yes" if r["mapped"] else "")
                 for r in shown(lists, rows, family)]
        if table:
            parts.append(_table("Object | Action | Evidence | Time | When | Why | Map", table))
    parts += ["## Not classes yet", f"{_code(*sorted(held))}: no map reads them and nothing collects them."]
    return _page("Artefact classes", *parts)


def profiles_page(lists: Lists, rows: list[Leaf]) -> str:
    parts = ["What each parser writes, for each class of evidence it reads. This is the model's second layer: the "
             "parsers are written in `SSOT/model/schema/profiles.yml`. For one of ours, every field of its record is "
             "listed. For any other, the fields are those that the maps read.",
             "- `identity`: it goes into the guid of a row.\n- `column`: it goes into a column of a row.\n- `kept`: it "
             "is only kept, in the row's native record.\n- `unread`: no map reads it."]
    named = profiles(lists, rows)
    for tool, t in lists.tools.items():
        parts += [f"## {tool}", f"Versions `{t['version_range']}`, {_FORMS[t['transport']]}. Its home is <{t['url']}>."]
        parts += [f"It writes more than its fields: {t['dynamic']}."] if "dynamic" in t else []
        parts += [f"It can take the place of {t['alternate_for']}; no map reads it yet."] if "alternate_for" in t else []
        parts += [f"It has no class yet: {t['no_class']}."] if "no_class" in t else []
        for name, of, family in named:
            if of != tool:
                continue
            table = fields(lists, rows, tool, family)
            ours = "fields" in t
            parts += [f"### {name}", _table("Field | Kind | Use" + (" | Written by" if ours else ""),
                                            [(_code(f["name"]), f["type"], f["use"], *([f["at"]] if ours else [])) for f in table])]
    return _page("Parser profiles", *parts)


def maps_page(lists: Lists, rows: list[Leaf]) -> str:
    adapters = sorted(_from_ir.load_ir()["adapters"].items())
    parts = ["What the maps make of each record a parser writes. This is the model's third layer. The maps are written "
             "in Go (`go/internal/authoring/`), and the engine embeds them as `go/internal/ir/ir.json`.",
             "## Which maps read a file",
             "The first pattern that a file's name has in it decides. A `.jsonl` file whose name has none goes by its "
             "folder's. A file with no map is known, and skipped.",
             _table("File | Maps", [(_code(pattern), _code(*lanes) or "none") for pattern, lanes in _from_ir.load_routes()]),
             "Some files are taken apart first, and what comes out goes to the maps:",
             _table("In the table above | Maps", [(_code(name), _code(*spec["maps"])) for name, spec in adapters]),
             "## The maps",
             "A record gets the first row whose condition it meets, and no row when it meets none. The conditions are "
             "functions of the engine (`go/internal/predicates/`). **Identity** is the entry of the identity registry "
             "that the row's guid is made by, for a source that gives its records none."]
    for lane in sorted({leaf.lane for leaf in rows}):
        own = [leaf for leaf in rows if leaf.lane == lane]
        read = _code(*sorted({leaf.family for leaf in own if leaf.family}))
        parts += [f"### {lane}", f"It reads {read}, as {own[0].tool} writes it.",
                  _table("When | Object | Action | Identity | Columns",
                         [(_code(leaf.when) if leaf.when else "any other", leaf.object, ", ".join(leaf.actions),
                           _code(leaf.identity) if leaf.identity else "", ", ".join(leaf.does["props"])) for leaf in own])]
    return _page("Model mapping", *parts)


def pages(lists: Lists) -> dict[str, str]:
    """{path below the repository's root: the text} of what is made from the lists and the maps."""
    rows = leaves(lists)
    return {os.path.join(PAGES, name): page(lists, rows) for name, page in (
        ("Artefact-Classes.md", classes_page), ("Parser-Profiles.md", profiles_page), ("Model-Mapping.md", maps_page))}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 if a page is out of step or something does not fit")
    args = ap.parse_args(argv)
    lists = Lists()
    found = misfits(lists)
    for rel, text in ({} if found else pages(lists)).items():
        path = os.path.join(ROOT, rel)
        have = open(path, encoding="utf-8").read() if os.path.isfile(path) else None
        if have != text and args.check:
            found.append(f"{rel}: out of step; run python -m SSOT.utils.generator.layers")
        elif have != text:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("wrote", rel)
    print("\n".join(found) or "layers: the lists, the maps and the pages fit together", file=sys.stderr if found else sys.stdout)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
