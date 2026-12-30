"""What has changed in the schema since the last release, and whether the version says so.

Whoever reads the rows, writes a query against Elasticsearch, reads a bundle or fills a car.db has a release, and takes
the next one when they choose. Its number has to tell them what to expect:

    what changed                                                          the next version is, at least
    something is gone, or has another name; is required now; takes        the next major one
    fewer values; is written in another way; or goes to another place
    a field, a class, a word or a home is new; or takes more values       the next minor one
    words for a reader                                                    any

Before 1.0.0 the major one is the minor one, and the minor one the patch. The version is the one in pyproject.toml, and
the last release the newest tag. What goes out to Elasticsearch and to STIX has a version of its own besides (`contract`
in SSOT/model/projection/elasticsearch.yml and in SSOT/model/stix/conventions.yml), for whoever wrote a query or a rule:
it goes up when something there goes to another place. So does the table of the registry (`sqlite_version` in
SSOT/model/spindle/l1_physical.yaml), when anything of it changes.

    python -m SSOT.utils.generator.compat                       list the changes, and fail if a version is too low
    python -m SSOT.utils.generator.compat --against v0.3.0      since another release
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from typing import NamedTuple

from linkml_runtime.utils.schemaview import SchemaView

from SSOT.utils import tree

BREAKS, ADDS = "breaks", "adds"
# what a change is noticed in: the rows, by the schema, and where each value of them goes, by what is made from it
ROWS, ELASTIC, STIX = "the rows", "Elasticsearch", "STIX"
GOES = {ELASTIC: "elastic/loader/car_projection.json", STIX: "stix/car_projection.json"}
CONTRACTS = {ELASTIC: "SSOT/model/projection/elasticsearch.yml", STIX: "SSOT/model/stix/conventions.yml"}
# what a field and a type say of a value, and the words that a change of it is told in
SAYS = {"range": "its values are", "pattern": "its values match", "typeof": "it is a kind of",
        "minimum_value": "its least value is", "maximum_value": "its greatest value is"}
IS = ("required", "identifier", "multivalued")
# in GOES: what is not about where a value goes, and what changes a home that was there when it is new on it
BESIDE = ("generated_by", "contract", "note", "form")
MEANS = ("type", "fallback", "separator")


class Change(NamedTuple):
    kind: str           # BREAKS or ADDS
    where: str          # ROWS, ELASTIC or STIX
    what: str
    text: str


class Release:
    """What a release, or this checkout, gives to those who use it."""

    def __init__(self, root: str):
        view = SchemaView(os.path.join(root, "SSOT", "model", "byakugan.yaml"))
        # what is said of each class, closed set and type, under (its name, ""), and of each field and word, under
        # (the name of its class or set, its own)
        self.facts: dict[tuple[str, str], dict] = {}
        for name, cls in view.all_classes().items():
            key = [column for one in cls.unique_keys.values() for column in one.unique_key_slots]
            self.facts[name, ""] = {"is_a": cls.is_a, **({"key": ", ".join(key)} if key else {}), **_annotations(cls)}
            for slot in [*cls.attributes.values(), *cls.slot_usage.values()]:
                self.facts[name, slot.name] = {**{key: getattr(slot, key, None) for key in SAYS}, **{key: bool(getattr(slot, key)) for key in IS},
                                               "range": slot.range or view.schema.default_range}
        for name, enum in view.all_enums().items():
            self.facts |= {(name, ""): {}, **{(name, word): {} for word in enum.permissible_values}}
        for name, t in view.all_types().items():
            self.facts[name, ""] = {"typeof": t.typeof, "pattern": t.pattern, **_annotations(t)}
        self.goes = {}
        for where, path in GOES.items():
            if os.path.exists(os.path.join(root, path)):            # that of STIX is there from 0.4.0 on
                with open(os.path.join(root, path), encoding="utf-8") as fh:
                    self.goes[where] = json.load(fh)

    def is_a(self, kind: str | None, other: str) -> bool:
        """Whether a type is another one, or a kind of it."""
        while kind is not None and kind != other:
            kind = self.facts.get((kind, ""), {}).get("typeof")
        return kind == other


def _annotations(element) -> dict[str, str]:
    """What is said of the rows: the name of a file or a table, and how a value is written. What a target's own
    annotations do is in GOES."""
    return {str(key): str(getattr(a, "value", a)) for key, a in (getattr(element, "annotations", None) or {}).items()
            if not str(key).startswith(("ecs_", "es_", "stix_", "attack_"))}


def _of_the_rows(old: Release, new: Release) -> list[Change]:
    found = []

    def change(kind: str, key: tuple[str, str], text: str) -> None:
        found.append(Change(kind, ROWS, ".".join(filter(None, key)), text))

    for key in old.facts:
        if key not in new.facts and (not key[1] or (key[0], "") in new.facts):      # a class that is gone says it for its fields
            change(BREAKS, key, "is gone")
    for key, facts in new.facts.items():
        if key not in old.facts:
            required = key[1] and facts.get("required")
            if not key[1] or (key[0], "") in old.facts:
                change(BREAKS if required else ADDS, key, "is new, and required" if required else "is new")
            continue
        before = old.facts[key]
        for said in dict.fromkeys([*before, *facts]):
            was, now = before.get(said), facts.get(said)
            if was == now:
                continue
            if said in IS:
                change(ADDS if said == "required" and was else BREAKS, key, f"is {'' if now else 'not '}{said} now")
                continue
            wider = said in SAYS and (now is None or (said == "range" and old.is_a(was, now)) or was is not None and (
                (said == "minimum_value" and now < was) or (said == "maximum_value" and now > was)))
            change(ADDS if wider else BREAKS, key, f"{SAYS.get(said, f'its `{said}` is')} {_told(now)} now, {_told(was)} before")
    return found


def _told(value) -> str:
    return "not said" if value is None else str(value) if str(value).strip() else json.dumps(value)


def _by_name(columns: list[dict]) -> dict[str, dict]:
    """A list of a projection, by the name of the column that each entry is about, and by where it goes, too, in one that
    has a column more than once."""
    return {c["car"] if "car" in c else f"{c['from']} to {c['ecs'] if 'ecs' in c else '.'.join(map(str, c['to']))}": c for c in columns}


def _lost(was, now, at: str = "") -> list[tuple[str, object, object]]:
    """What there was of a projection and is not any more: (where in it, what it was, what it is)."""
    if isinstance(was, list) and was and isinstance(was[0], dict):
        was, now = _by_name(was), _by_name(now or [])
    if isinstance(was, dict) and isinstance(now, dict):
        keys = [key for key in was if key not in BESIDE] + [key for key in MEANS if key in now and key not in was]
        return [lost for key in keys for lost in _lost(was.get(key), now.get(key), f"{at}.{key}" if at else str(key))]
    if isinstance(was, list):
        return [(at, item, None) for item in was if item not in (now or ())]
    return [(at, was, now)] if was != now else []


def changes(old: Release, new: Release) -> list[Change]:
    """Every change that somebody notices."""
    found = _of_the_rows(old, new)
    for where in old.goes:
        lost = _lost(old.goes[where], new.goes[where])
        found += [Change(BREAKS, where, at, "is gone" if isinstance(was, dict) else f"is {_told(now)} now, {_told(was)} before")
                  for at, was, now in lost]
        found += [Change(ADDS, where, at, "is new" if isinstance(now, dict) else f"has {_told(now)} now")
                  for at, now, _was in _lost(new.goes[where], old.goes[where]) if at not in {at for at, _was, _now in lost}]
    return found


def least(released: tuple[int, ...], found: list[Change]) -> tuple[int, ...]:
    """The least version that says what changed since a release."""
    major, minor, patch = released
    kinds = {change.kind for change in found}
    if BREAKS in kinds:
        return (major + 1, 0, 0) if major else (0, minor + 1, 0)
    if ADDS in kinds:
        return (major, minor + 1, 0) if major else (0, minor, patch + 1)
    return released


def problems(old: Release, new: Release, released: str, version: str) -> list[str]:
    """What is too low for the changes between a release and now: the version, or that of what goes out."""
    found = changes(old, new)
    needed = least(_number(released), found)
    out = [] if _number(version) >= needed else [
        f"pyproject.toml has version {version}, and the changes since {released} need {'.'.join(map(str, needed))}"]
    for where, contract in CONTRACTS.items():
        if any(change.kind == BREAKS and change.where == where for change in found):
            now, was = (release.goes[where]["contract"]["version"] for release in (new, old))
            if now <= was:
                out.append(f"{contract} has contract version {now}, as in {released}, and something in {where} is not where it was")
    # a file of a case keeps the table that it was made with, so whoever opens one has to know which it is
    for (name, _), facts in new.facts.items():
        if (version := facts.get("sqlite_version")) and version == old.facts.get((name, ""), {}).get("sqlite_version") \
                and any(change.what.split(".")[0] == name for change in found if change.where == ROWS):
            out.append(f"the table of {name} is not the one of {released}, and its `sqlite_version` is still {version}")
    return out


def _number(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.removeprefix("v").split("."))


# --- the release to compare with
def _git(*args: str, text: bool = True):
    """What git answers, None when it cannot."""
    try:
        ran = subprocess.run(["git", "-C", tree.REPO, *args], capture_output=True, text=text, timeout=60, check=False,
                             env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return ran.stdout if ran.returncode == 0 else None


def last_release() -> str:
    """The newest tag of a release: of origin, or, without a network, of this clone."""
    said = _git("ls-remote", "--tags", "--refs", "origin", "v*") or _git("tag", "--list", "v*") or ""
    tags = re.findall(r"(?:^|refs/tags/)(v\d+\.\d+\.\d+)$", said, re.M)
    if not tags:
        raise SystemExit("compat: there is no release to compare with: neither origin nor this clone has a tag")
    return max(tags, key=_number)


def released(tag: str, folder: str) -> Release:
    """A release, with what is compared of it unpacked into a folder."""
    if _git("rev-parse", "--verify", "--quiet", f"{tag}^{{commit}}") is None:
        # a clone without its history, as in CI, stays without. In one that has it, a depth would cut it off
        depth = ["--depth=1"] if (_git("rev-parse", "--is-shallow-repository") or "").strip() == "true" else []
        _git("fetch", "--quiet", *depth, "origin", f"refs/tags/{tag}:refs/tags/{tag}")
    there = _git("ls-tree", "-r", "--name-only", tag, "--", "SSOT/model/byakugan.yaml", *GOES.values())
    if not there:
        raise SystemExit(f"compat: {tag} has no schema here: it cannot be fetched, or is from before there was one (0.3.0)")
    packed = _git("archive", tag, "SSOT/model", *(path for path in GOES.values() if path in there), text=False)
    with tarfile.open(fileobj=io.BytesIO(packed)) as tar:
        tar.extractall(folder, filter="data")
    return Release(folder)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m SSOT.utils.generator.compat", description=__doc__.split("\n", 1)[0])
    ap.add_argument("--against", metavar="TAG", help="the release to compare with (default: the last one)")
    tag = ap.parse_args(argv).against or last_release()
    with tempfile.TemporaryDirectory() as folder:
        old = released(tag, folder)
    new = Release(tree.REPO)
    found = sorted(changes(old, new), key=lambda change: change.kind != BREAKS)
    for change in found:
        print(f"{change.kind:6}  {change.where}: {change.what} {change.text}")
    low = problems(old, new, tag, tree.version())
    for line in low:
        print(f"compat: {line}", file=sys.stderr)
    if not low:
        breaking = sum(change.kind == BREAKS for change in found)
        print(f"compat OK: {tree.version()} is enough for what changed since {tag} (breaking: {breaking}, new: {len(found) - breaking})")
    return int(bool(low))


if __name__ == "__main__":
    raise SystemExit(main())
