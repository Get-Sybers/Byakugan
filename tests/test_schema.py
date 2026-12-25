"""The schema (SSOT/model/byakugan.yaml) is the model's one source.

- it keeps its own rules, and the build reports a break of one;
- the files generated from it are the ones committed: a hand edit to one
  fails here, as it does in `make drift`;
- it holds the objects, fields and actions of the pinned MITRE model it began
  as a copy of;
- the fixtures are the contract (SSOT/fixtures/): the valid rows are accepted
  and the invalid ones rejected by the schema, and the engine's run-through
  agrees on the ones it can tell apart;
- every row the engine builds from the test sources is valid against it: the
  rows of the objects, and the relationship, inferred-node and content-node
  rows, whose columns are the schema's;
- the rows of a car.db, the finished CAR Anamnesis hands over, start as it
  says.
"""
from __future__ import annotations

import functools
import glob
import json
import os
import re
import shutil
import subprocess

import jsonschema
import yaml
from linkml.generators.jsonschemagen import JsonSchemaGenerator

import port_sources
import test_anamnesis_interchange as interchange
from engine import superset
from go_engine import _REPO, _binary
from SSOT.utils import tree
from SSOT.utils.generator import build, build_data_model

FIXTURES = os.path.join(_REPO, "SSOT", "fixtures")


@functools.lru_cache(maxsize=1)
def _model() -> build.Model:
    return build.Model()


@functools.lru_cache(maxsize=1)
def _json_schema() -> dict:
    """The schema as a JSON Schema: LinkML's own generator, closed (a key that
    is no field of the class is an error)."""
    return json.loads(JsonSchemaGenerator(build.SCHEMA, not_closed=False).serialize())


@functools.lru_cache(maxsize=None)
def _validator(cname: str) -> jsonschema.Draft201909Validator:
    return jsonschema.Draft201909Validator({**_json_schema(), "$ref": f"#/$defs/{cname}"})


def _errors(row: dict, rows: str | None = None) -> list[str]:
    """What the schema has against a stored row. A row of an object carries
    `car_object` after its columns, which names the class it is held to. A
    relationship, an inferred node or a content node is held to the class of
    its `rows` (the name in its file's name)."""
    row = dict(row)
    cname = _model().rows[rows] if rows else _model().objects[row.pop("car_object")]
    return [f"{'.'.join(map(str, e.path)) or '(row)'}: {e.message}" for e in _validator(cname).iter_errors(row)]


def _rows_of(name: str) -> str | None:
    """The rows a fixture is of, when it is not a row of an object: the first
    part of its file's name (relationships.declared.yaml)."""
    head = name.split(".", 1)[0]
    return head if head in _model().rows else None


def _fixtures(kind: str) -> list[tuple[str, dict]]:
    out = []
    for path in sorted(glob.glob(os.path.join(FIXTURES, kind, "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            out.append((os.path.basename(path), yaml.safe_load(fh)))
    return out


def _broken_copy(tmp_path, module: str, old: str, new: str) -> list[str]:
    """The problems the build finds in a copy of the schema with one edit to one module."""
    root = tmp_path / f"copy{len(list(tmp_path.iterdir()))}"
    shutil.copytree(os.path.dirname(build.SCHEMA), root,
                    ignore=shutil.ignore_patterns("sources", "schema", "__pycache__"))
    path = root / module
    text = path.read_text(encoding="utf-8")
    assert text.count(old) == 1, (module, old)
    path.write_text(text.replace(old, new), encoding="utf-8")
    return build.problems(build.Model(str(root / "byakugan.yaml")))


def test_the_schema_keeps_its_own_rules(tmp_path):
    assert build.problems(_model()) == []
    # an annotation that is not in the vocabulary: the build says which, and where
    assert _broken_copy(tmp_path, "car/objects/process.yaml",
                        "          ecs_field: process.command_line\n",
                        "          ecs_field: process.command_line\n          es_colour: blue\n") == [
        "Process.command_line: annotation `es_colour` is not in the vocabulary for a slot"]
    # a header column without its type
    assert _broken_copy(tmp_path, "car/header.yaml", "          es_type: flattened\n", "") == [
        "CarRow.native: a header column states its `ecs_field` and its `es_type`"]
    # an object may add to a header column's home for its own rows; it may not move the column
    found = _broken_copy(tmp_path, "car/objects/process.yaml",
                         "          ecs_also: process.entity_id\n",
                         "          ecs_also: process.entity_id\n          ecs_field: event.code\n")
    assert len(found) == 1 and found[0].startswith("Process.guid: an object may add") and "`ecs_field`" in found[0]
    # one path in Elasticsearch has one type, whichever field goes there
    found = _broken_copy(tmp_path, "car/objects/flow.yaml",
                         "          ecs_field: source.port\n          es_type: long\n",
                         "          ecs_field: source.port\n          es_type: ip\n")
    assert len(found) == 1 and found[0].startswith("source.port: one field in Elasticsearch has one type"), found
    assert "ip (Flow.src_port)" in found[0] and "long (" in found[0]
    # a field that is a number where it goes says that it arrives as a number or as text
    found = _broken_copy(tmp_path, "car/objects/process.yaml",
                         "          ecs_field: process.command_line\n",
                         "          ecs_field: process.command_line\n          es_type: long\n")
    assert "Process.command_line: its `es_type` is a number, so it is `any_of` a number and a string" in found
    assert len(found) == 2      # and the service object's command line goes to the same path, as a keyword
    # a row in an object's table of a car.db has one key, and its columns have no Elasticsearch home
    assert _broken_copy(tmp_path, "car/car_db.yaml", "        identifier: true\n", "") == [
        "CarDbRow: a row has one key, an `identifier`: it has 0"]
    found = _broken_copy(tmp_path, "car/car_db.yaml",
                         "        description: The producer's plugin that gave the record.\n      source_image:\n",
                         "        description: The producer's plugin that gave the record.\n"
                         "        annotations:\n          ecs_field: event.provider\n      source_image:\n")
    assert found == ["CarDbRow.source_plugin: a car.db is read, not loaded into Elasticsearch: "
                     "its columns state no home"]
    # a document id is made from columns the row has
    assert _broken_copy(tmp_path, "relationships/rows.yaml",
                        "      es_document_id: sha1(source_host | source_guid |",
                        "      es_document_id: sha1(source_host | no_such_column | source_guid |") == [
        "Relationship: `es_document_id` names no_such_column, which is not one of its columns"]


def test_the_type_of_a_path_is_the_type_its_field_states():
    """The loader and the renderer look a path's type up in a table. The table
    is generated: a path is there because a field that goes there says so."""
    table = tree.projection_types()
    assert table["process.pid"] == {"type": "long"} and table["source.ip"] == {"type": "ip"}
    assert table["related.ip"] == {"type": "ip"}                   # a copy has its field's type
    assert "user.name" not in table and "@timestamp" not in table  # a keyword is not listed; a column states its own
    stated = {(obj, f["car"]) for obj, doc in tree.projection_objects().items() for f in doc["fields"]
              if "ecs" in f and f["ecs"] in table}
    assert len(stated) == 48


def test_the_header_projection_is_the_schemas():
    """What the loader reads of the header is what the schema says on its columns."""
    header = tree.projection_header()
    assert list(header) == _model().header == tree.header()
    assert header["timestamp"]["ecs"] == "@timestamp" and header["timestamp"]["type"] == "date"
    # a closed set of values is an enum, and its numbers are the enum's
    assert header["link_confidence"]["values"] == {"definitive": 1.0, "heuristic": 0.5}
    assert header["link_confidence"]["also"] == ["labels.link_confidence"]
    # the one object that adds to a column's home says so in its own module
    assert {column: sorted(entry["per_object"]) for column, entry in header.items() if "per_object" in entry} == {
        "guid": ["process"], "owning_guid": ["process"]}
    assert header["guid"]["per_object"]["process"]["also"] == ["process.entity_id"]
    assert header["guid"]["per_object"]["process"]["fallback"] is True


def test_the_generated_files_are_the_ones_the_schema_gives():
    for rel, text in build.outputs(_model()).items():
        with open(os.path.join(_REPO, rel), encoding="utf-8") as fh:
            assert fh.read() == text, f"{rel}: run python -m SSOT.utils.generator.build"
    assert set(build.outputs(_model())) == {os.path.relpath(tree.GO_MODEL, _REPO), build.GO_SHARED_MODEL,
                                            os.path.relpath(tree.PROJECTION, _REPO)}


def test_the_shared_go_module_has_the_model_the_engine_embeds():
    """go/carmodel is the Go module other repositories import (Anamnesis does).
    Its model is the same generated file, and it says which schema it is of."""
    with open(os.path.join(_REPO, build.GO_SHARED_MODEL), encoding="utf-8") as fh:
        shared = fh.read()
    with open(tree.GO_MODEL, encoding="utf-8") as fh:
        assert shared == fh.read()
    assert json.loads(shared)["version"] == str(_model().view.schema.version)


def test_the_schema_holds_the_pinned_upstream_model():
    """MITRE's objects, fields and actions, as pinned under SSOT/model/sources/.
    A bump of the pin that changes one fails here until the schema takes it."""
    upstream = build_data_model.car_model()
    model = _model()
    assert list(model.objects) == sorted(upstream)
    for obj, spec in upstream.items():
        assert model.fields(obj) == spec["fields"], obj
        assert model.actions(obj) == spec["actions"], obj


def test_the_schema_accepts_the_valid_fixtures_and_rejects_the_invalid_ones():
    valid, invalid = _fixtures("valid"), _fixtures("invalid")
    assert len(valid) >= 9 and len(invalid) >= 8
    for name, row in valid:
        assert _errors(row, _rows_of(name)) == [], name
    for name, row in invalid:
        assert _errors(row, _rows_of(name)), f"{name} is accepted"
    # each kind of row has a fixture on both sides
    for kind in list(_model().rows) + ["process"]:
        assert any(name.startswith(kind + ".") for name, _ in valid), kind
        assert any(name.startswith(kind + ".") for name, _ in invalid), kind


def _run_through(tmp_path, rows: list[dict]) -> subprocess.CompletedProcess:
    """The engine's run-through over the rows, laid out as a tree. Its checks
    are of a tree, not of a row: one asks that some process has a command line."""
    tree_dir = tmp_path / "car"
    tree_dir.mkdir()
    for row in rows:
        with open(tree_dir / f"car_{row['car_object']}.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    return subprocess.run([_binary(), "verify", str(tree_dir)], capture_output=True, text=True, encoding="utf-8")


def _object_rows(kind: str) -> list[dict]:
    """The fixtures that are rows of an object: what the run-through checks."""
    return [row for name, row in _fixtures(kind) if _rows_of(name) is None]


def test_the_engine_accepts_the_valid_fixtures(tmp_path):
    proc = _run_through(tmp_path, _object_rows("valid"))
    assert proc.returncode == 0, proc.stdout[-800:]


def test_the_engine_rejects_an_action_the_schema_does_not_have(tmp_path):
    unknown = dict(_fixtures("invalid"))["process.unknown-action.yaml"]
    proc = _run_through(tmp_path, _object_rows("valid") + [unknown])
    failed = [line.strip() for line in proc.stdout.splitlines() if line.strip().startswith("✗")]
    assert proc.returncode == 1 and len(failed) == 1 and "process" in failed[0] and "action" in failed[0], failed


def test_the_engine_writes_the_rows_the_schema_declares():
    """The columns of a relationship, an inferred node and a content node are
    written once, in the schema. The engine embeds them, and the rows it
    writes have exactly those keys, in that order."""
    written = {"relationships": superset.REL_COLUMNS, "inferred": superset.INFERRED_COLUMNS,
               "content": superset.CONTENT_COLUMNS}                # read off rows the engine writes
    assert list(_model().rows) == list(written)
    for rows, columns in written.items():
        assert list(columns) == _model().columns(rows) == tree.rows(rows), rows
        assert [f["car"] for f in tree.projection_rows()[rows]["fields"]] == tree.rows(rows)


def test_every_row_the_engine_builds_is_valid_against_the_schema(tmp_path):
    builds = port_sources.builds(tmp_path, derive_pass=True)
    builds.append(port_sources.build("bulk", port_sources.bulk_source(tmp_path, 1), None,
                                     str(tmp_path / "car-bulk"), derive_pass=True))
    rows, objects, wrong = 0, set(), []
    others = dict.fromkeys(_model().rows, 0)
    for b in builds:
        for obj in tree.objects():
            for row in tree.read_jsonl(os.path.join(b.car_dir, f"car_{obj}.jsonl")):
                rows += 1
                objects.add(obj)
                assert row["car_object"] == obj
                wrong += [f"{b.name} {obj} {e}" for e in _errors(row)]
        for kind in others:
            for row in tree.read_jsonl(os.path.join(b.car_dir, f"car_{kind}.jsonl")):
                others[kind] += 1
                assert list(row) == tree.rows(kind)
                wrong += [f"{b.name} {kind} {e}" for e in _errors(row, kind)]
    assert wrong == [], wrong[:5]
    # the claim is about real rows, of most of the objects and of each other kind of row
    assert rows >= 3000 and len(objects) >= 9, (rows, sorted(objects))
    assert others["relationships"] >= 3000 and others["inferred"] >= 5 and others["content"] >= 20, others


def test_the_rows_of_a_car_db_start_as_the_schema_says():
    """A car.db is written by Anamnesis and read by the engine, and both take
    its shape from the schema. The rows the interchange tests are made of are
    valid against it, and a column it does not have is not."""
    with open(tree.GO_MODEL, encoding="utf-8") as fh:
        shape = json.load(fh)["car_db"]
    assert list(_model().car_db) == [shape["key"]] + shape["header"]
    validator = _validator(build.CAR_DB_CLASS)
    rows = [row for table in interchange._fixture_tables().values() for row in table]
    assert len(rows) == 4
    for n, row in enumerate(rows, 1):
        start = {shape["key"]: n, **{column: row.get(column) for column in shape["header"]}}
        assert [e.message for e in validator.iter_errors(start)] == [], row
        assert list(validator.iter_errors({**start, "source_plugins": "pslist"}))
        assert list(validator.iter_errors({**start, "link_confidence": "probably"}))
    # the parser profile's seed lists the same columns, with where Anamnesis sets each
    with open(os.path.join(_REPO, "SSOT", "model", "schema", "profiles-seed.yaml"), encoding="utf-8") as fh:
        seed = fh.read()
    listed = seed[seed.index("    # the CAR-event interchange record"):seed.index("  godaemonhunter:")]
    names = re.findall(r"- \{name: ([a-z_]+),", listed)
    assert sorted(names) == sorted(["car_object", *shape["header"]])
