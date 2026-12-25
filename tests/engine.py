"""The engine, for the tests: its stages under the names the tests know them by.

The engine is Go. Each namespace here is one of its stages, driven through its
binary (`byakugan-parse`): `enrich.enrich(events)` runs the engine's
enrichment over the events and hands back what it wrote, `pipeline.process_file`
runs a build, and so on. A test states what it expects of the engine and this
module asks the engine. Nothing here re-implements a stage.

The names are the ones the tests have used since the engine was Python, so a
test reads as it always did.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

import pytest

from go_engine import _REPO, _binary

_siblings: dict[str, str] = {}


def sibling_binary(name: str, module: str) -> str:
    """A built binary of one of the engine's sibling modules (`go/<module>`,
    which may use third-party code the engine's own module may not), rebuilt
    once a session like the engine's own (tests/go_engine.py)."""
    if name in _siblings:
        return _siblings[name]
    binary = os.path.join(_REPO, "go", "bin", name)
    if shutil.which("go") is not None:
        proc = subprocess.run(["go", "build", "-o", os.path.join("..", "bin", name), f"./cmd/{name}"],
                              cwd=os.path.join(_REPO, "go", module), capture_output=True, text=True)
        if proc.returncode != 0:
            pytest.fail(f"go build {name} failed:\n{proc.stdout}\n{proc.stderr}", pytrace=False)
    elif not os.path.isfile(binary):
        pytest.skip(f"Go toolchain not installed and no prebuilt {name}")
    _siblings[name] = binary
    return binary


class EngineError(Exception):
    """The engine refused, or failed: what it said on stderr."""


def _dump(rows) -> str:
    return "".join(json.dumps(row, default=str) + "\n" for row in rows)


def run(args: list[str], rows=None, ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
    """The engine's stage binary with `args`; `rows` go to its stdin, one JSON
    object a line. An exit code outside `ok` raises EngineError."""
    proc = subprocess.run([_binary(), *args], input=None if rows is None else _dump(rows),
                          capture_output=True, text=True, encoding="utf-8")
    if proc.returncode not in ok:
        raise EngineError(proc.stderr.strip() or f"byakugan-parse {args[0]} exited {proc.returncode}")
    return proc


def lines(text: str) -> list:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def read_jsonl(path: str) -> list[dict]:
    """The rows of a file the engine wrote; none for a file that is not there."""
    try:
        with open(path, encoding="utf-8") as fh:
            return lines(fh.read())
    except OSError:
        return []


def _onto(originals: list[dict], results: list[dict]) -> list[dict]:
    """The engine's rows, written back onto the rows it was given where it kept
    them one for one: a test that holds a row sees what the engine made of it."""
    if len(originals) != len(results):
        return results
    for original, result in zip(originals, results):
        original.clear()
        original.update(result)
    return originals


def _ir() -> dict:
    with open(os.path.join(_REPO, "go", "internal", "ir", "ir.json"), encoding="utf-8") as fh:
        return json.load(fh)


# --------------------------------------------------------------------------- #
# the model the engine stores rows by
# --------------------------------------------------------------------------- #
class carmodel:                                                       # noqa: N801 (a stage's name)
    _model: dict | None = None

    @classmethod
    def load(cls) -> dict[str, dict]:
        """{object: {"fields": [...], "actions": [...]}}, as the engine embeds it."""
        if cls._model is None:
            with open(os.path.join(_REPO, "go", "internal", "carmodel", "car_model.json"), encoding="utf-8") as fh:
                cls._model = {o["name"]: {"fields": o["fields"], "actions": o["actions"]}
                              for o in json.load(fh)["objects"]}
        return cls._model

    @classmethod
    def objects(cls) -> list[str]:
        return sorted(cls.load())

    @classmethod
    def fields(cls, obj: str) -> list[str]:
        return cls.load()[obj]["fields"]

    @classmethod
    def actions(cls, obj: str) -> list[str]:
        return cls.load()[obj]["actions"]


# --------------------------------------------------------------------------- #
# enrichment
# --------------------------------------------------------------------------- #
class enrich:                                                         # noqa: N801
    FOLD_ADDITIVE, FOLD_MOST_POPULATED = "additive", "most_populated"

    @staticmethod
    def enrich(events: list[dict]) -> list[dict]:
        """Fold, link, inherit: the events as the engine's enrichment leaves them."""
        return _onto(events, lines(run(["enrich", "--in", "-"], events).stdout))

    @staticmethod
    def fold(events: list[dict], mode: str = "most_populated") -> list[dict]:
        return lines(run(["fold", "--in", "-", "--mode", mode], events).stdout)


# --------------------------------------------------------------------------- #
# the build: routing, parsing, one source, a batch
# --------------------------------------------------------------------------- #
class pipeline:                                                       # noqa: N801
    EVTX_MAPS: list[str] = list(_ir()["evtx_maps"])
    ROUTES: list[tuple[str, list[str]]] = [(pattern, list(keys)) for pattern, keys in _ir()["routes"]]

    @staticmethod
    def route(path: str) -> list[str]:
        """The maps the engine routes a file to, by its name and its folder's.
        The file need not exist: a stand-in of the same name is routed."""
        if os.path.isfile(path):
            return lines(run(["route", "--in", path]).stdout)[0]["artefacts"]
        parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".", "..")][-3:]
        with tempfile.TemporaryDirectory() as tmp:
            stand_in = os.path.join(tmp, *parts)
            os.makedirs(os.path.dirname(stand_in), exist_ok=True)
            open(stand_in, "w", encoding="utf-8").close()
            return lines(run(["route", "--in", stand_in]).stdout)[0]["artefacts"]

    @staticmethod
    def parse_events(path: str, artefacts: list[str], adapter: str = "none",
                     default_host: str | None = None) -> list[dict]:
        args = ["parse", "--in", path, "--artefacts", ",".join(artefacts), "--adapter", adapter]
        if default_host is not None:
            args += ["--host", default_host]
        return lines(run(args).stdout)

    @staticmethod
    def process_file(in_path: str, out_dir: str, artefacts: list[str] | None = None,
                     default_host: str | None = None, derive_pass: bool = False) -> dict:
        """One source built into its tree: the build's summary."""
        args = ["build", "--in", in_path, "--out", out_dir]
        if artefacts:
            args += ["--artefacts", ",".join(artefacts)]
        if default_host is not None:
            args += ["--host", default_host]
        if derive_pass:
            args.append("--derive")
        return json.loads(run(args, ok=(0, 1)).stdout)      # 1: a source that held nothing

    @staticmethod
    def run_batch(processed_dir: str, out_root: str, force: bool = False,
                  derive_pass: bool = False, stix_export: bool = False) -> list[dict]:
        """Every source under a processed tree, each into its own tree."""
        args = ["build", "--batch", processed_dir, "--out", out_root]
        for flag, on in (("--force", force), ("--derive", derive_pass), ("--stix", stix_export)):
            if on:
                args.append(flag)
        return json.loads(run(args, ok=(0, 1)).stdout)      # 1: nothing was built

    @staticmethod
    def discover_sources(processed_dir: str) -> list[tuple[str, str, str | None]]:
        return [tuple(found) for found in lines(run(["discover", "--processed", processed_dir]).stdout)]


# --------------------------------------------------------------------------- #
# a memory image's rows
# --------------------------------------------------------------------------- #
class readers:                                                        # noqa: N801
    @staticmethod
    def load_anamnesis_car(car_db: str, image_name: str | None = None) -> list[dict]:
        """The events of an Anamnesis `car.db`, as the engine's reader gives them."""
        args = [sibling_binary("byakugan-anamnesis", "anamnesis"), "--in", car_db]
        if image_name:
            args += ["--image", image_name]
        proc = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        if proc.returncode != 0:
            raise EngineError(proc.stderr.strip())
        return lines(proc.stdout)


# --------------------------------------------------------------------------- #
# the row store
# --------------------------------------------------------------------------- #
class _CarStore:
    """Events on their way to a tree: what is inserted is what the engine's
    store keeps, and `export_jsonl` has the engine write it."""

    def __init__(self):
        self._events: list[dict] = []

    def insert_events(self, events: list[dict]) -> int:
        events = list(events)
        with tempfile.TemporaryDirectory() as tmp:           # the count is the engine's, not ours
            kept = sum(json.loads(run(["store-export", "--in", "-", "--out-dir", tmp], events).stdout)["exported"].values())
        self._events.extend(events)
        return kept

    def export_jsonl(self, out_dir: str) -> dict[str, int]:
        os.makedirs(out_dir, exist_ok=True)
        return json.loads(run(["store-export", "--in", "-", "--out-dir", out_dir], self._events).stdout)["exported"]

    def counts(self) -> dict[str, int]:
        with tempfile.TemporaryDirectory() as tmp:
            return self.export_jsonl(tmp)

    def iter_object(self, obj: str) -> list[dict]:
        """The rows the store holds for one object."""
        with tempfile.TemporaryDirectory() as tmp:
            self.export_jsonl(tmp)
            return store.read_object_jsonl(tmp, obj)

    def close(self) -> None:
        pass


class store:                                                          # noqa: N801
    CarStore = _CarStore

    @staticmethod
    def read_object_jsonl(car_dir: str, obj: str) -> list[dict]:
        """One object's rows of a tree, as the engine reads them back: each
        with its `car_object`, and `native` a record."""
        rows = []
        for row in read_jsonl(os.path.join(car_dir, f"car_{obj}.jsonl")):
            row.setdefault("car_object", obj)
            rows.append(row)
        return rows

    @staticmethod
    def read_events(car_dir: str, objects: list[str] | None = None) -> list[dict]:
        args = ["store-read", "--car-dir", car_dir]
        if objects is not None:
            args += ["--objects", ",".join(objects)]
        return lines(run(args).stdout)


def write_events(out_dir: str, events: list[dict]) -> dict[str, int]:
    """Have the engine's store write these events as a tree."""
    st = store.CarStore()
    st.insert_events(events)
    return st.export_jsonl(out_dir)


# --------------------------------------------------------------------------- #
# across sources
# --------------------------------------------------------------------------- #
class crosssource:                                                    # noqa: N801
    @staticmethod
    def converge(case_dir: str, registry: str | None = None) -> list[dict]:
        """The convergences of a case's sources. The engine exits 1 when it
        finds none, which is an answer."""
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "crosssource.jsonl")
            args = ["crosssource", case_dir, "--out", out]
            if registry is not None:
                args += ["--registry", registry]
            run(args, ok=(0, 1))
            return read_jsonl(out)


# --------------------------------------------------------------------------- #
# relationships: the declared edges, then the derived pass
# --------------------------------------------------------------------------- #
def _model_yaml(*parts: str) -> dict:
    import yaml
    with open(os.path.join(_REPO, "SSOT", "model", *parts), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


_shapes: dict[str, list[str]] = {}


def _row_shapes() -> dict[str, list[str]]:
    """The columns of the engine's own relationship, inferred-node and
    content-node rows, read off rows it writes for a source that has one of
    each."""
    if not _shapes:
        events = [      # a parent no record is (an inferred node), a hash (a content node), an owned file (an edge)
            {"car_object": "process", "car_action": "create", "guid": "P1", "source_host": "H",
             "timestamp": "2020-01-01T00:00:00Z", "sha256_hash": "ab" * 32, "_native": {"ParentProcessGuid": "{GONE}"}},
            {"car_object": "file", "car_action": "create", "guid": "F1", "source_host": "H",
             "timestamp": "2020-01-01T00:00:01Z", "owning_guid": "P1", "link_confidence": "definitive"}]
        with tempfile.TemporaryDirectory() as tmp:
            run(["relationships", "--in", "-", "--out-dir", tmp, "--derive"], events)
            for name in ("relationships", "inferred", "content"):
                _shapes[name] = list(read_jsonl(os.path.join(tmp, f"car_{name}.jsonl"))[0])
    return _shapes


class _SupersetStore:
    """What the engine's relationship stages wrote for one source."""

    def __init__(self, out_dir: str | None = None, events: list[dict] | None = None):
        self._dir, self._events = out_dir, events

    def _rows(self, name: str) -> list[dict]:
        return read_jsonl(os.path.join(self._dir, name)) if self._dir else []

    @property
    def relationships(self) -> list[dict]:
        """The edges, oldest first, as car_relationships.jsonl has them."""
        return self._rows("car_relationships.jsonl")

    @property
    def inferred_nodes(self) -> dict[str, dict]:
        return {n["node_id"]: n for n in self._rows("car_inferred.jsonl")}

    @property
    def content_nodes(self) -> dict[str, dict]:
        return {n["node_id"]: n for n in self._rows("car_content.jsonl")}

    @property
    def entity_refs(self) -> list[dict]:
        return derive.content_entities(self._events or [])[1]

    def counts(self) -> dict:
        edges = self.relationships
        return {"relationships": len(edges), "derived": sum(1 for e in edges if e.get("class") == "derived"),
                "inferred_nodes": len(self.inferred_nodes), "content_nodes": len(self.content_nodes),
                "entity_refs": len(self.entity_refs) if self.content_nodes else 0}

    def close(self) -> None:
        pass


class superset:                                                       # noqa: N801
    SupersetStore = _SupersetStore
    DECLARED, DERIVED = "declared", "derived"

    class _Columns:
        def __init__(self, name: str):
            self.name = name

        def __get__(self, obj, owner) -> list[str]:
            return _row_shapes()[self.name]

    REL_COLUMNS, INFERRED_COLUMNS, CONTENT_COLUMNS = _Columns("relationships"), _Columns("inferred"), _Columns("content")

    @staticmethod
    def rules() -> dict:
        """The cascade's relationship verbs, as the model writes them."""
        return _model_yaml("relationships", "cascade_relationships.yml")

    @staticmethod
    def edges_from_events(events: list[dict]) -> list[dict]:
        """The declared edges the enriched events imply, as the engine makes them."""
        return lines(run(["relationships", "--in", "-", "--print"], events).stdout)

    @staticmethod
    def build_from_events(out_dir: str, events: list[dict]) -> _SupersetStore:
        """Have the engine write the declared edges as car_relationships.jsonl."""
        run(["relationships", "--in", "-", "--out-dir", out_dir], events)
        return _SupersetStore(out_dir, events)


class derive:                                                         # noqa: N801
    @staticmethod
    def rules() -> dict:
        """The `derived:` block of the model's relationship rules."""
        return _model_yaml("relationships", "relationships.yml")["derived"]

    @staticmethod
    def coalesce(events: list[dict]) -> list[dict]:
        """Rows that are the same event, folded into one: the additive fold."""
        return enrich.fold(events, enrich.FOLD_ADDITIVE)

    @staticmethod
    def content_entities(events: list[dict]) -> tuple[list[dict], list[dict]]:
        doc = json.loads(run(["derive", "--content", "--in", "-"], events).stdout)
        return doc["nodes"], doc["refs"]

    @staticmethod
    def link_edges(events: list[dict]) -> list[dict]:
        return lines(run(["derive", "--stage", "links", "--in", "-"], events).stdout)

    @staticmethod
    def actor_edges(events: list[dict]) -> list[dict]:
        return lines(run(["derive", "--stage", "actors", "--in", "-"], events).stdout)

    @staticmethod
    def reconstruct(events: list[dict], observed) -> tuple[list[dict], list[dict]]:
        """The inferred nodes and the edges that end on them, given what is
        observed: (host, object, guid) of each thing."""
        triples = json.dumps([list(t) for t in sorted(observed, key=repr)])
        doc = json.loads(run(["derive", "--stage", "reconstruct", "--in", "-", "--observed", triples], events).stdout)
        return doc["nodes"], doc["edges"]

    @staticmethod
    def derive(events: list[dict], sup_store: _SupersetStore, out_dir: str | None = None) -> dict:
        """The derived pass over a source's events: the engine writes the
        declared and the derived edges, the inferred nodes and the content
        nodes under `out_dir`, and `sup_store` then reads them."""
        target = out_dir or tempfile.mkdtemp()
        summary = json.loads(run(["relationships", "--in", "-", "--out-dir", target, "--derive"], events).stdout)
        sup_store._dir, sup_store._events = target, events                # noqa: SLF001
        return summary

    @staticmethod
    def run(car_dir: str) -> dict:
        """The derived pass over a tree that is already written."""
        return json.loads(run(["derive", "--car-dir", car_dir]).stdout)

    @staticmethod
    def load_events(car_dir: str) -> list[dict]:
        return store.read_events(car_dir)


# --------------------------------------------------------------------------- #
# the timeline
# --------------------------------------------------------------------------- #
class timeline:                                                       # noqa: N801
    @staticmethod
    def _made(args: list[str], rows=None) -> tuple[list[dict], dict]:
        """A timeline the engine writes, and its summary. The engine stops on
        a message for a bound it cannot read or a tree that is not there."""
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "timeline.jsonl")
            proc = run(["timeline", *args, "--out", out], rows, ok=(0, 1))
            if not proc.stdout.strip():
                raise SystemExit(proc.stderr.strip())
            return read_jsonl(out), json.loads(proc.stdout)

    @classmethod
    def build_timeline(cls, car_dir: str, host: str | None = None, after: str | None = None,
                       before: str | None = None, objects_only: bool = False, edges_only: bool = False) -> list[dict]:
        args = [car_dir]
        for flag, value in (("--host", host), ("--after", after), ("--before", before)):
            if value is not None:
                args += [flag, value]
        args += ["--objects-only"] * objects_only + ["--edges-only"] * edges_only
        return cls._made(args)[0]

    @staticmethod
    def write_jsonl(rows: list[dict], out_path: str) -> int:
        """Have the engine write these entries as a timeline file."""
        proc = run(["timeline", os.path.dirname(out_path) or ".", "--entries", "-", "--out", out_path], rows, ok=(0, 1))
        return json.loads(proc.stdout)["entries"]

    @classmethod
    def span(cls, rows: list[dict]) -> dict:
        """When the entries run from and to, and how many fall outside the
        window an event can be in."""
        summary = cls._made([tempfile.gettempdir(), "--entries", "-"], rows)[1]
        return {key: summary[key] for key in ("first", "last", "out_of_range")}

    @staticmethod
    def main(argv: list[str]) -> int:
        """The timeline command as it is run: its exit code."""
        proc = subprocess.run([_binary(), "timeline", *argv], capture_output=True, text=True, encoding="utf-8")
        import sys
        sys.stdout.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        return proc.returncode


# --------------------------------------------------------------------------- #
# the identifiers lifted out of a row's native record
# --------------------------------------------------------------------------- #
class native_ids:                                                     # noqa: N801
    # the node set as it is written down, and as the engine embeds it
    _NODES_PATH = os.path.join(_REPO, "byakugan", "wellknown_guid_nodes.json")
    _EMBEDDED = os.path.join(_REPO, "go", "internal", "nativeids", "wellknown_guid_nodes.json")

    @staticmethod
    def _found(native) -> dict:
        return lines(run(["native-ids", "--in", "-"], [{"_native": native}]).stdout)[0]

    @staticmethod
    def _made_of(value) -> dict:
        return lines(run(["native-ids", "--values", "--in", "-"], [{"value": value}]).stdout)[0]

    @classmethod
    def volume_guids(cls, native) -> list[str]:
        return cls._found(native)["volume_guids"]

    @classmethod
    def mac_addresses(cls, native) -> list[str]:
        return cls._found(native)["mac_addresses"]

    @classmethod
    def device_serials(cls, native) -> list[str]:
        return cls._found(native)["device_serials"]

    @classmethod
    def canonical(cls, value):
        return cls._made_of(value)["canonical"]

    @classmethod
    def as_mac(cls, value):
        return cls._made_of(value)["as_mac"]

    @classmethod
    def as_serial(cls, value):
        return cls._made_of(value)["as_serial"]

    @classmethod
    def v1_guid_time(cls, value):
        return cls._made_of(value)["v1_guid_time"]

    @classmethod
    def mac_from_v1_guid(cls, value):
        return cls._made_of(value)["mac_from_v1_guid"]

    @classmethod
    def wellknown_nodes(cls) -> frozenset:
        """The nodes of the well-known version-1 GUIDs, as the engine embeds them."""
        with open(cls._EMBEDDED, encoding="utf-8") as fh:
            return frozenset(json.load(fh)["nodes"])
