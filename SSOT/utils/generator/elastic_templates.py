"""The Elasticsearch templates of the CAR streams, from the projection the build makes of the schema.

`SSOT/utils/generator/build.py` writes what `files` returns under elastic/:

    elasticsearch/templates/component/logs-car@header.json     the header, composed first into every stream
    elasticsearch/templates/component/logs-car@<object>.json   one object's own fields (13)
    elasticsearch/templates/component/logs-car@<rows>.json     rel, inferred and content: the other rows
    elasticsearch/templates/index/logs-car-<stream>.json       one for each data stream (16)
    elasticsearch/templates/lookup/car-relationships.json      the lookup index of relationships

A component template is `<family>@<model>` and an index template `<family>-<stream>`: Elastic's
own convention, and the one of DX_DFIR's tree.

Where a field goes and its type come from the schema, and what is not about a field from
SSOT/model/projection/elasticsearch.yml. Nothing here decides either, reads a file or talks to
a cluster: `elastic.loader.load --setup` is what applies the templates.
"""
from __future__ import annotations

import json

TEMPLATES = "elasticsearch/templates"
HEADER_COMPONENT = "logs-car@header"
SETTINGS_FILE = "SSOT/model/projection/elasticsearch.yml"
HEADER_FILE = "SSOT/model/car/header.yaml"
ROWS_FILE = "SSOT/model/relationships/rows.yaml"
LOOKUP_FILE = "SSOT/model/relationships/lookup.yaml"
GENERATED_BY = "python -m SSOT.utils.generator.build"


def dump(obj) -> str:
    """Byte-deterministic: stable key order, 2-space indent, trailing newline."""
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def _nest(flat: dict[str, dict]) -> dict:
    """{"a.b": spec} as the {"properties": ...} tree of a mapping."""
    root: dict = {}
    for path, spec in flat.items():
        *parents, leaf = path.split(".")
        node = root
        for parent in parents:
            node = node.setdefault(parent, {}).setdefault("properties", {})
        node[leaf] = spec
    return root


def _type_of(path: str, ecs_types: dict) -> str:
    """The type the field that goes to a path states in the schema; a keyword if it states none."""
    return (ecs_types.get(path) or {}).get("type", "keyword")


class Templates:
    """The templates of one projection."""

    def __init__(self, projection: dict, settings: dict, generated_from: str):
        self.doc, self.settings, self.generated_from = projection, settings, generated_from
        self.types: dict = projection["ecs_types"]

    def meta(self, *sources: str) -> dict:
        contract = self.settings["contract"]
        return {"contract": contract["name"], "version": contract["version"],
                "generated_by": GENERATED_BY, "generated_from": self.generated_from,
                "source": [*sources, SETTINGS_FILE]}

    def header_targets(self) -> tuple[dict[str, str], dict[str, str]]:
        """({path: type}, {car.<column>: the path it is an alias of}) of the header.

        The paths: each column's home, with its type; its copies, and those an object adds for its
        own rows (a keyword, unless an object's field gives the path another type); the constants (a
        data_stream.* field is a constant_keyword, as in every data stream, and the others vary by
        stream); and what the loader stamps.

        A column whose home is not car.<column> gets that name as an alias, so that a query can use
        it. The timestamp does not: car.timestamp is a field, the value as the row has it."""
        paths: dict[str, str] = {}
        aliases: dict[str, str] = {}
        for column, entry in self.doc["header"].items():
            paths[entry["ecs"]] = entry["type"]
            copies = list(entry.get("also") or [])
            for override in (entry.get("per_object") or {}).values():
                copies += override.get("also") or []
            for path in copies:
                paths.setdefault(path, _type_of(path, self.types))
            if entry["ecs"] != f"car.{column}" and column != "timestamp":
                aliases[f"car.{column}"] = entry["ecs"]
        for path in self.settings["constants"]:
            paths.setdefault(path, "constant_keyword" if path.startswith("data_stream.") else "keyword")
        paths.update(self.settings["stamped"])
        return paths, aliases

    def object_targets(self, name: str, doc: dict) -> tuple[dict[str, str], dict[str, str]]:
        """The same of one object's own fields: each mapped field's home, its copies and the field
        derived from it, each native field at car.<object>.<field>, and that name as an alias for
        every mapped field that has its home to itself or owns it.

        Elasticsearch refuses a whole document that writes to an alias, so a name the loader writes a
        value to is a field: a native field's, and that of a field which is a fallback for its home
        (the loader keeps its value under its own name too, whether or not the home was free)."""
        paths: dict[str, str] = {}
        mapped: list[tuple[str, str]] = []
        for field in doc["fields"]:
            own = f"car.{name}.{field['car']}"
            if field.get("native") is True:
                paths[own] = field["type"]
            elif field["ecs"] == "event.outcome":
                # the outcome is worked out from the field, never copied from it: the loader keeps
                # the value it was worked out from here, so the name is a field and not an alias
                paths[own] = "keyword"
            else:
                for path in [field["ecs"], *(field.get("also") or [])]:
                    paths.setdefault(path, _type_of(path, self.types))
                if field.get("fallback"):
                    paths[own] = _type_of(field["ecs"], self.types)
                else:
                    mapped.append((own, field["ecs"]))
        for derived in doc.get("derived") or []:
            paths.setdefault(derived["ecs"], _type_of(derived["ecs"], self.types))
        return paths, dict(mapped)

    def component(self, paths: dict[str, str], aliases: dict[str, str], *sources: str) -> dict:
        flat: dict[str, dict] = {path: {"type": es_type} for path, es_type in paths.items()}
        flat.update({path: {"type": "alias", "path": home} for path, home in aliases.items()})
        return {"template": {"mappings": {"properties": _nest(flat)}}, "_meta": self.meta(*sources)}

    def index(self, stream: str, component: str, *sources: str) -> dict:
        settings = self.settings["index_templates"]
        custom = settings["custom_component"]
        meta = self.meta(*sources)
        meta["notes"] = (f"{custom} is the operator's own component (DX_DFIR's customization hook); "
                         "ignore_missing_component_templates lets this template apply before it exists.")
        return {"index_patterns": [stream], "data_stream": {}, "priority": settings["priority"],
                "composed_of": [HEADER_COMPONENT, component, custom],
                "ignore_missing_component_templates": [custom], "_meta": meta}

    def lookup(self, doc: dict) -> dict:
        """The lookup index's template: not a data stream and not composed. `dynamic: strict`: a row
        carries the columns of its class and nothing else."""
        meta = self.meta(LOOKUP_FILE)
        meta["description"] = (
            "One row for each end of a relationship, over the same edges as logs-car.rel-*. ES|QL `LOOKUP JOIN "
            f"{doc['index']}-<namespace> ON event.id` stamps an object's rows with its relationships (car.related.*).")
        meta["join_keys"] = doc["join_keys"]
        meta["document_id"] = doc["document_id"]["recipe"]
        return {"index_patterns": [f"{doc['index']}-*"], "priority": self.settings["index_templates"]["priority"],
                "_meta": meta,
                "template": {"settings": dict(self.settings["lookup_index"]["settings"]),
                             "mappings": {"dynamic": "strict",
                                          "properties": _nest({f["ecs"]: {"type": f["type"]} for f in doc["fields"]})}}}

    def files(self) -> dict[str, str]:
        """{path under elastic/: content} of every template."""
        out: dict[str, dict] = {}
        header, aliases = self.header_targets()
        shared = set(header) | set(aliases)           # the header's component has these already
        body = self.component(header, aliases, HEADER_FILE)
        body["template"]["mappings"].update(dynamic=False, _meta={
            "note": "evidence is never rejected for its shape: a field no template names is stored, not indexed"})
        out[f"component/{HEADER_COMPONENT}"] = body
        for name, doc in self.doc["objects"].items():
            source = f"SSOT/model/car/objects/{name}.yaml"
            paths, own = self.object_targets(name, doc)
            out[f"component/logs-car@{name}"] = self.component(
                {p: t for p, t in paths.items() if p not in shared}, own, source)
            out[f"index/logs-car-{name}"] = self.index(doc["data_stream"], f"logs-car@{name}", source)
        for doc in self.doc["rows"].values():
            paths = {}
            for field in doc["fields"]:
                paths.setdefault(field["ecs"], field["type"])
                if field.get("also"):
                    paths.setdefault(field["also"], field["also_type"])
            out[f"component/logs-car@{doc['object']}"] = self.component(
                {p: t for p, t in paths.items() if p not in shared}, {}, ROWS_FILE)
            out[f"index/logs-car-{doc['object']}"] = self.index(doc["stream"], f"logs-car@{doc['object']}", ROWS_FILE)
        out[f"lookup/{self.doc['lookup']['index']}"] = self.lookup(self.doc["lookup"])
        return {f"{TEMPLATES}/{name}.json": dump(body) for name, body in out.items()}
