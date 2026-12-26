"""A built CAR tree and the model, as the Python tools read them.

The engine is Go (go/). It builds a source's tree, `car_<object>.jsonl`,
`car_relationships.jsonl` and, with the derived pass, `car_inferred.jsonl` and
`car_content.jsonl`, from the model under SSOT/model. The tools that stay
Python (the Elastic loader, the STIX export) read the tree and the model
through this module, and ask the engine's own binary for what only the engine
computes: the content entities of a set of events, the analytics and the
behaviour hits.

The model's source is the schema (SSOT/model/byakugan.yaml). The tools do not
read it: they read the files generated from it
(`python -m SSOT.utils.generator.build`), the same ones the engine embeds and
the loader ships with, so they need no schema library at run time.

Nothing here re-implements the engine. What is here is either a reader (a
JSONL file, a model file), a rule read straight from the model, or a value
helper with no rule in it (a timestamp, a number).
"""
from __future__ import annotations

import functools
import ipaddress
import json
import os
import re
import shutil
import subprocess
import types
import uuid
from datetime import datetime, timedelta, timezone

import yaml

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
MODEL = os.path.join(REPO, "SSOT", "model")
# generated from the schema: the model as the engine embeds it, the loader's projection and the STIX exporter's
GO_MODEL = os.path.join(REPO, "go", "internal", "carmodel", "car_model.json")
PROJECTION = os.path.join(REPO, "elastic", "loader", "car_projection.json")
STIX_PROJECTION = os.path.join(REPO, "stix", "car_projection.json")
PARSE_BIN_ENV = "BYAKUGAN_PARSE_BIN"


@functools.lru_cache(maxsize=None)
def version() -> str:
    """The version of this checkout, written in pyproject.toml. Not that of the installed package: an
    editable install keeps the number it was installed with."""
    with open(os.path.join(REPO, "pyproject.toml"), encoding="utf-8") as fh:
        return re.search(r'(?m)^version = "(.+)"$', fh.read()).group(1)


# --------------------------------------------------------------------------- #
# the published model
# --------------------------------------------------------------------------- #
@functools.lru_cache(maxsize=None)
def _generated(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except OSError as exc:
        raise SystemExit(f"{os.path.relpath(path, REPO)} is missing: it is generated from the schema "
                         f"(python -m SSOT.utils.generator.build)") from exc


def model() -> dict[str, dict]:
    """The CAR model as generated from the schema, in the order of the model,
    which is that of the object names:
    {object: {"header": [...], "fields": [...], "actions": [...]}}. `fields`
    are the object's own, without the header's."""
    doc = _generated(GO_MODEL)
    columns = list(doc["header"])
    return {o["name"]: {"header": columns,
                        "fields": [f for f in o["fields"] if f not in columns],
                        "actions": list(o["actions"])}
            for o in doc["objects"]}


def declared() -> dict[str, dict]:
    """{object: {"fields": [...], "actions": [...]}}, each as the schema's class
    of the object declares it: every field in its order, a header column that
    the object declares again (a process's `guid`) among them."""
    return {o["name"]: {"fields": list(o["fields"]), "actions": list(o["actions"])}
            for o in _generated(GO_MODEL)["objects"]}


@functools.lru_cache(maxsize=None)
def namespaces() -> dict[str, dict]:
    """The namespaces that ids are made under, by name, as the model writes them."""
    with open(os.path.join(MODEL, "spindle", "namespaces.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)["namespaces"]


@functools.lru_cache(maxsize=None)
def parsers() -> dict[str, dict]:
    """The parsers, by the name of the tool, as the model writes them (SSOT/model/schema/profiles.yml)."""
    with open(os.path.join(MODEL, "schema", "profiles.yml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)["tools"]


def namespace(name: str) -> uuid.UUID:
    """A namespace that ids are made under, by the name the model gives it
    (SSOT/model/spindle/namespaces.yml)."""
    return uuid.UUID(namespaces()[name]["uuid"])


def projection() -> dict:
    """The whole projection to ECS as generated for the loader. Besides what the
    functions below give: `contract` (its name and version), `constants` (what
    every document carries besides its row), `document_id` (how the id of an
    object's row is made) and `lookup` (the row of the relationship lookup
    index: its `index`, `join_keys`, `document_id` and `fields`)."""
    return _generated(PROJECTION)


def projection_header() -> dict[str, dict]:
    """The header's projection to ECS, as generated from the schema for the
    loader: {column: {"ecs", "type", "also", "values", "note", "per_object"}}."""
    return _generated(PROJECTION)["header"]


def projection_types() -> dict[str, dict]:
    """The Elasticsearch type of each path an object's field goes or is copied
    to, where it is not a keyword: {path: {"type": type}}. Generated from the
    `es_type` each field states in the schema."""
    return _generated(PROJECTION)["ecs_types"]


def projection_rows() -> dict[str, dict]:
    """The projection to ECS of each kind of row that is not an object's, as
    generated from the schema for the loader: {"relationships" | "inferred" |
    "content": {"object", "stream", "dataset", "document_id", "fields"}}."""
    return _generated(PROJECTION)["rows"]


def projection_objects() -> dict[str, dict]:
    """Each object's projection to ECS, as generated from the schema for the
    loader: {object: {"object", "data_stream", "event_defaults", "fields", ...}}."""
    return _generated(PROJECTION)["objects"]


def stix_projection() -> dict:
    """The projection to STIX as generated for the exporter: `observation` (where the header goes), `objects`
    (what the row's own object and the others of its observation are filled by, and what each refers to) and
    `rows` (the relationship and inferred-node rows)."""
    return _generated(STIX_PROJECTION)


def objects() -> list[str]:
    return list(model())


def object_fields(obj: str) -> list[str]:
    """The fields that are the object's own, in model order: not the header's."""
    return model()[obj]["fields"]


def actions(obj: str) -> list[str]:
    return model()[obj]["actions"]


@functools.lru_cache(maxsize=None)
def _yaml(*parts: str):
    with open(os.path.join(MODEL, *parts), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def header() -> list[str]:
    """The stored header: the columns every CAR row has, in their order
    (docs/DataModel.md, "The stored header"). The schema writes it down once
    (SSOT/model/car/header.yaml)."""
    return list(_generated(GO_MODEL)["header"])


def rows(name: str) -> list[str]:
    """The columns, in stored order, of the rows that are not an object's:
    "relationships", "inferred" or "content", as in the name of their file.
    The schema writes them down once (SSOT/model/relationships/rows.yaml)."""
    return list(_generated(GO_MODEL)["rows"][name])


def relationship_columns() -> list[str]:
    """The columns of a relationship row, in their order."""
    return rows("relationships")


def relationship_rules() -> dict:
    """The relationship rules of the model as written (relationships.yml):
    what the engine reads, through the copy generated beside its code."""
    return _yaml("relationships", "relationships.yml")


def cascade_rules() -> dict:
    """The cascade's relationship verbs as written (cascade_relationships.yml)."""
    return _yaml("relationships", "cascade_relationships.yml")


@functools.lru_cache(maxsize=None)
def _identity(name: str) -> tuple[list[dict], list[str]]:
    """The forms a value of a strong identity is of, and the patterns it accepts one by."""
    rule = relationship_rules()["derived"]["identities"][name]
    columns = [form_of(column) for column in rule.get("fields", ())]
    return columns or [forms()[rule["value"]] if "value" in rule else {}], rule.get("accept") or [""]


def identified(name: str, value) -> str | None:
    """A value as the strong identity `name` has it (relationships.yml, `derived.identities`): in its form, None
    when it is not one that the identity takes."""
    of, accept = _identity(name)
    text = next((t for t in (as_written(form, value) for form in of) if t is not None), None)
    return text if text is not None and any(_pattern(p).match(text) for p in accept) else None


@functools.lru_cache(maxsize=None)
def _pattern(source: str):
    return re.compile(source)


# --------------------------------------------------------------------------- #
# the built tree
# --------------------------------------------------------------------------- #
def read_jsonl(path: str):
    """Every JSON object on its own line of `path`, in file order. A missing
    file yields nothing; a blank or unparseable line is skipped (a vanished
    or partially-written file never crashes a reader)."""
    try:
        fh = open(path, encoding="utf-8")
    except OSError:
        return
    with fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                yield row


def read_object_jsonl(car_dir: str, obj: str):
    """One source's `car_<obj>.jsonl` under `car_dir`, row by row, each with
    its `car_object`."""
    for row in read_jsonl(os.path.join(car_dir, f"car_{obj}.jsonl")):
        row.setdefault("car_object", obj)
        yield row


def read_events(car_dir: str, only=None) -> list[dict]:
    """Every object's rows under one source's tree, as events: `native` under
    `_native`, a record always. `only` limits which objects are read
    (default: every object of the model, in its order)."""
    out: list[dict] = []
    for obj in (only if only is not None else objects()):
        for row in read_object_jsonl(car_dir, obj):
            native = row.pop("native", None)
            row["_native"] = native if isinstance(native, dict) else {}
            out.append(row)
    return out


# --------------------------------------------------------------------------- #
# values
# --------------------------------------------------------------------------- #
# YYYY-MM-DD, T or space, HH:MM:SS, optional .fraction, optional Z or ±HH[:]MM.
_TS_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?"
    r"(?:(Z)|([+-])(\d{2}):?(\d{2}))?$")


def parse_ts(value):
    """An ISO-8601 timestamp as an aware UTC ``datetime``, or ``None`` if it
    can't be parsed. Tolerant of a trailing ``Z``, a space date/time separator,
    and *any* fractional-second precision. Rows arrive in mixed renderings
    (``+00:00``, ``Z``, other fraction widths, ``YYYY-MM-DD HH:MM:SS.fff``), so
    comparing on the true instant, not the string bytes, is what keeps an
    ordering right. The engine's own parser is go/internal/markers ParseTs."""
    if not value:
        return None
    m = _TS_RE.match(str(value).strip())
    if not m:
        return None
    y, mo, d, hh, mm, ss, frac, _z, sign, oh, om = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(hh), int(mm), int(ss),
                      int((frac or "").ljust(6, "0")[:6]))
    except ValueError:
        return None
    if sign is None:            # Z or no zone: UTC
        tz = timezone.utc
    else:
        off = timedelta(hours=int(oh), minutes=int(om))
        tz = timezone(off if sign == "+" else -off)
    return dt.replace(tzinfo=tz).astimezone(timezone.utc)


def forms() -> dict[str, dict]:
    """How the values of a field are written, by the name of the form, as generated from the types and the
    closed sets of the schema (SSOT/model/car/types.yaml)."""
    return _generated(GO_MODEL)["forms"]


@functools.cache
def form_of(column: str) -> dict | None:
    """The form of a column's values, None for a column that has none."""
    name = _generated(GO_MODEL)["written"].get(column)
    return forms()[name] if name else None


def as_written(form: dict, value) -> str | None:
    """A value in its form, None when it is not of it however it is read. The engine writes every row this way
    (go/internal/carmodel, Form). A tool needs it for a value from elsewhere, and for a tree that an older
    engine wrote."""
    text = str(value).strip()
    if "words" in form:
        return form["words"].get(text.lower())
    while (bare := text.strip(form.get("around", "")).strip()) != text:
        text = bare                     # `. exe`: the space is at the start once the dot is gone
    if "letters" in form:
        text = text.lower() if form["letters"] == "lower" else text.upper()
    text = text.replace("-", form.get("dash", "-"))
    if "read_as" in form:
        try:
            address = ipaddress.ip_address(text.partition("%")[0])         # what follows is the number of an interface
        except ValueError:
            return None
        text = str(getattr(address, "ipv4_mapped", None) or address)
    for start, word in form.get("starts", {}).items():
        head, rest = text[:len(start)], text[len(start):]
        if head.isascii() and head.lower() == start and rest[:1] in ("", "\\"):
            text = word + rest
            break
    return text if text and _pattern(form.get("pattern", "")).search(text) else None


def to_int(v):
    """int() that also accepts Windows hex strings ('0x1FC'): event-log
    payload PIDs arrive hex."""
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        try:
            return int(str(v), 16)
        except (TypeError, ValueError):
            return None


# --------------------------------------------------------------------------- #
# the engine
# --------------------------------------------------------------------------- #
def _repo_binary() -> str:
    return os.path.join(REPO, "go", "bin", "byakugan-parse")


def engine_binary() -> str:
    """The engine's stage binary: $BYAKUGAN_PARSE_BIN, else this checkout's
    go/bin/byakugan-parse, else one on PATH. Missing is fatal and says so."""
    named = os.environ.get(PARSE_BIN_ENV)
    if named:
        if os.path.isfile(named) and os.access(named, os.X_OK):
            return named
        raise SystemExit(f"{PARSE_BIN_ENV}={named!r} is not an executable file: build the engine with "
                         f"`make -C go build` (-> {_repo_binary()}), or unset {PARSE_BIN_ENV}")
    local = _repo_binary()
    if os.path.isfile(local) and os.access(local, os.X_OK):
        return local
    found = shutil.which("byakugan-parse")
    if found:
        return found
    raise SystemExit("byakugan-parse (the engine) not found: build it with `make -C go build` "
                     f"(-> {local}), or set {PARSE_BIN_ENV} to an existing binary")


def engine(args: list[str], rows=None) -> str:
    """What the engine's stage binary prints for `args`. `rows`, when given,
    are written to its stdin, one JSON object a line."""
    stdin = None
    if rows is not None:
        stdin = "".join(json.dumps(row, default=str) + "\n" for row in rows)
    proc = subprocess.run([engine_binary(), *args], input=stdin, capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        why = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f"exit {proc.returncode}"
        raise SystemExit(f"byakugan-parse {args[0]}: {why}")
    return proc.stdout


def _source(events, car_dir) -> tuple[list[str], list | None]:
    """How a stage is given its events: a tree it reads, or rows on stdin."""
    if (events is None) == (car_dir is None):
        raise ValueError("one of events and car_dir")
    return (["--car-dir", car_dir], None) if car_dir is not None else (["--in", "-"], events)


def content_entities(events=None, car_dir: str | None = None) -> tuple[list[dict], list[dict]]:
    """The content entities of a set of events, or of a tree's: one node per
    content identity any record carries, and one reference per record and
    node. It is what the derived pass writes to car_content.jsonl, computed
    again so that a tree built without that pass has them too."""
    where, rows = _source(events, car_dir)
    doc = json.loads(engine(["derive", "--content", *where], rows))
    return doc["nodes"], doc["refs"]


def _records(text: str) -> list:
    """JSON lines as records: every object's fields its attributes."""
    return [json.loads(line, object_hook=lambda d: types.SimpleNamespace(**d))
            for line in text.splitlines() if line.strip()]


@functools.lru_cache(maxsize=None)
def analytics_catalogue() -> tuple:
    """The analytics of the pinned MITRE CAR corpus as the engine compiled
    them: what each is (id, title, pseudocode), what it covers, and whether it
    runs (runnable, car_object, car_action, skip_reason)."""
    return tuple(_records(engine(["analytics", "--catalogue"])))


def behaviour_hits(events=None, car_dir: str | None = None) -> list:
    """The behaviour hits of the analytics over a set of events, or a tree's:
    one per row and clause that matched (analytic_id, title, clause,
    car_object, car_action, guid, timestamp, source_host, coverage)."""
    where, rows = _source(events, car_dir)
    return _records(engine(["analytics", *where], rows))
