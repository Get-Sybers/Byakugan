"""The schema (SSOT/model/byakugan.yaml) is the model's one source.

- it keeps its own rules, and the build reports a break of one;
- the files generated from it are the ones committed, and nothing else is in
  the folders they fill: a hand edit to one fails here, as in `make drift`;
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
import pydantic
import pytest
import yaml
from linkml.generators.jsonschemagen import JsonSchemaGenerator

import port_sources
import test_anamnesis_interchange as interchange
from engine import superset
from go_engine import _REPO, _binary
from SSOT.utils import tree
from SSOT.utils.generator import build, build_data_model, note_files
from elastic.loader import car_models, projection
from elastic.loader import load as elload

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


def _broken_copy(tmp_path, module: str, *edit: str | tuple[str, str]) -> list[str]:
    """The problems the build finds in a copy of the schema with one edit to one module
    (the old text and the new), or with several, each such a pair."""
    root = tmp_path / f"copy{len(list(tmp_path.iterdir()))}"
    shutil.copytree(os.path.dirname(build.SCHEMA), root,
                    ignore=shutil.ignore_patterns("sources", "__pycache__"))
    path = root / module
    text = path.read_text(encoding="utf-8")
    for old, new in [edit] if isinstance(edit[0], str) else edit:
        assert text.count(old) == 1, (module, old)
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")
    return build.problems(build.Model(str(root / "byakugan.yaml")))


def test_the_schema_keeps_its_own_rules(tmp_path):
    assert build.problems(_model()) == []
    # an annotation that is not in the vocabulary: the build says which, and where
    assert _broken_copy(tmp_path, "car/objects/process.yaml",
                        "          ecs_field: process.command_line\n",
                        "          ecs_field: process.command_line\n          es_colour: blue\n") == [
        "Process.command_line: annotation `es_colour` is not in the vocabulary for a slot"]
    # on a word of any closed set as well, not only on an action
    assert _broken_copy(tmp_path, os.path.join("relationships", "vocabulary.yaml"),
                        "          attack_elements: user\n", "          attack_element: user\n") == [
        "ContentKind.user_account: annotation `attack_element` is not in the vocabulary for a value"]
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
                         "          ecs_field: source.port\n",
                         "          ecs_field: source.port\n          es_type: ip\n")
    assert found[0] == "Flow.src_port: its `es_type` is ip, so its `range` is an address"
    assert len(found) == 2 and found[1].startswith("source.port: one field in Elasticsearch has one type"), found
    assert "ip (Flow.src_port)" in found[1] and "long (" in found[1]
    # a field that is a number where it goes holds a number
    found = _broken_copy(tmp_path, "car/objects/process.yaml",
                         "          ecs_field: process.command_line\n",
                         "          ecs_field: process.command_line\n          es_type: long\n")
    assert "Process.command_line: its `es_type` is a number, so its `range` is integer" in found
    assert len(found) == 2      # and the service object's command line goes to the same path, as a keyword
    # a field holds one kind of value: neither "a number or a text", nor a kind the engine does not know
    one_kind = "a field has one kind of value, its `range`: string, integer, boolean, or a type or a closed set of car/types.yaml"
    pid = "        range: integer\n        annotations:\n          ecs_field: process.pid\n"
    for other in ("        range: Any\n        any_of:\n        - range: integer\n        - range: string\n",
                  "        range: datetime\n"):
        found = _broken_copy(tmp_path, "car/objects/process.yaml", pid, pid.replace("        range: integer\n", other))
        assert f"Process.pid: {one_kind}" in found, found
    # what a range gives is not said twice, and a list is of texts
    assert _broken_copy(tmp_path, "car/objects/process.yaml", pid, pid + "          es_type: long\n") == [
        "Process.pid: long is what its range gives: leave the `es_type` out"]
    assert _broken_copy(tmp_path, "car/objects/process.yaml", pid, "        multivalued: true\n" + pid) == [
        "Process.pid: a list is of texts"]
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
    assert _broken_copy(tmp_path, "car/header.yaml", "sha1(source_host | <object> |", "sha1(source_host | <object> | nobody |") == [
        "CarRow: `es_document_id` names nobody, which is not one of its columns"]


def test_the_schema_says_where_a_field_goes_and_says_it_right(tmp_path):
    # a path is one of ECS's: a slip in the first part of a name is caught
    assert _broken_copy(tmp_path, "car/objects/process.yaml", "ecs_field: process.command_line\n",
                        "ecs_field: proccess.command_line\n") == [
        "Process.command_line: proccess.command_line is not a field of ECS"]
    # a field ECS has no home for says so: it is not mapped to a name of ours
    assert _broken_copy(tmp_path, "car/objects/process.yaml", "ecs_field: process.command_line\n",
                        "ecs_field: car.process.command_line\n") == [
        "Process.command_line: car.process.command_line is ours, not a field of ECS: "
        "a field that ECS has no home for is `es_native`"]
    # two fields of an object may share a home when one of them owns it
    found = _broken_copy(tmp_path, "car/objects/process.yaml", "          ecs_field: process.command_line\n",
                         "          ecs_field: process.executable\n")
    assert len(found) == 1 and found[0].startswith("Process: process.executable is the home of "), found
    assert found[0].endswith("one of them owns it, and every other is an `ecs_fallback`")
    # every action says what kind of event it is, and an outcome is one ECS has
    assert _broken_copy(tmp_path, "car/objects/file.yaml", "          ecs_event_type: deletion\n", "          ecs_event_outcome: maybe\n") == [
        "FileAction.delete: an action names its `ecs_event_type`",
        "FileAction.delete: `ecs_event_outcome` is one of success, failure, unknown"]
    # success or failure is worked out from a truth value
    assert _broken_copy(tmp_path, "car/objects/socket.yaml", "        range: boolean\n", "") == [
        "Socket.success: `event.outcome` is worked out from it, so it is a boolean",
        "Socket.success: keyword is what its range gives: leave the `es_type` out"]
    # the two sides of a join have one type
    found = _broken_copy(tmp_path, "relationships/lookup.yaml", "          ecs_field: event.id\n          es_type: keyword\n",
                         "          ecs_field: event.id\n          es_type: text\n")
    assert len(found) == 1 and found[0].startswith("event.id: one field in Elasticsearch has one type"), found
    # a column of the lookup row has one home
    assert _broken_copy(tmp_path, "relationships/lookup.yaml", "          ecs_field: car.related.method\n          es_type: keyword\n",
                        "          ecs_field: car.related.method\n          es_type: keyword\n"
                        "          ecs_also: labels.method\n          es_also_type: keyword\n") == [
        "RelationshipEnd.method: `ecs_also` is not for a column of a row that is not an object's",
        "RelationshipEnd.method: `es_also_type` is not for a column of a row that is not an object's"]


def test_the_hand_written_settings_are_held_too(tmp_path):
    """SSOT/model/projection/elasticsearch.yml is the one file about Elasticsearch
    that is not the schema. It stays small, and what the streams need is in it."""
    settings = "projection/elasticsearch.yml"
    assert _broken_copy(tmp_path, settings, "    index.mode: lookup\n", "    index.mode: standard\n") == [
        f"{settings}: a lookup index sets `index.mode: lookup`: ES|QL joins no other"]
    assert _broken_copy(tmp_path, settings, "  event.kind: event\n", "") == [
        f"{settings}: `constants` has no event.kind, which every data stream's document carries"]
    assert _broken_copy(tmp_path, settings, "\nlookup_index:\n", "\nfields:\n  process.name: keyword\nlookup_index:\n") == [
        f"{settings}: it has `contract`, `constants`, `stamped`, `index_templates` and `lookup_index`, and nothing else"]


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
    files = build.outputs(_model())
    assert {os.path.relpath(tree.GO_MODEL, _REPO), os.path.relpath(tree.PROJECTION, _REPO)} < set(files)
    # the loader's projection, models and row check, a component template for the header, each object
    # and each other row, an index template for each stream, the lookup index's, and the Kibana space
    kinds = [rel.split(os.sep)[-2] for rel in files if rel.startswith("elastic" + os.sep)]
    assert {k: kinds.count(k) for k in set(kinds)} == {"loader": 3, "component": 17, "index": 16, "lookup": 1, "byakugan": 3}
    assert build.strays(files) == []


def test_a_file_nothing_generates_is_found(tmp_path):
    files = build.outputs(_model())
    left = os.path.join("elastic", "elasticsearch", "templates", "index", "logs-car-old.json")
    for rel in [*files, left]:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("{}", encoding="utf-8")
    assert build.strays(files, str(tmp_path)) == [left]


def test_the_model_of_the_go_module_says_which_schema_it_is_of():
    """The engine embeds it, and gives it to the programs that import go/carmodel (Anamnesis does)."""
    with open(tree.GO_MODEL, encoding="utf-8") as fh:
        assert json.load(fh)["version"] == str(_model().view.schema.version)
    # written once: no other file of the module holds the model
    held = subprocess.run(["git", "-C", _REPO, "ls-files", "--", "go/**/car_model.json"], capture_output=True, text=True, check=True).stdout
    assert held.split() == [os.path.relpath(tree.GO_MODEL, _REPO).replace(os.sep, "/")]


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
    assert len(valid) >= 13 and len(invalid) >= 17
    for name, row in valid:
        assert _errors(row, _rows_of(name)) == [], name
    for name, row in invalid:
        assert _errors(row, _rows_of(name)), f"{name} is accepted"
    # each kind of row has a fixture on both sides
    for kind in list(_model().rows) + ["process"]:
        assert any(name.startswith(kind + ".") for name, _ in valid), kind
        assert any(name.startswith(kind + ".") for name, _ in invalid), kind


def _typed(cname: str, row: dict):
    """The row as the generated Python model of its class. The check is strict: a model takes the
    text "100" for a number if it is asked nicely, and a stored row has the number."""
    text = json.dumps({column: value for column, value in row.items() if column != "car_object"})
    return getattr(car_models, cname).model_validate_json(text, strict=True)


def test_the_python_models_hold_the_fixtures():
    """Every valid row goes into its generated model and comes back the same;
    every invalid one is refused, but for a text that is not in its form: LinkML
    puts the pattern of a type in the JSON Schema and not in these models. The Go
    types have the same test, in their own package (go/carmodel/types_test.go)."""
    for name, row in _fixtures("valid"):
        back = _typed(_model().fixture_class(name, row), row).model_dump(exclude_none=True)
        assert back == {c: v for c, v in row.items() if v is not None and c != "car_object"}, name
    taken = []
    for name, row in _fixtures("invalid"):
        try:
            _typed(_model().fixture_class(name, row), row)
        except pydantic.ValidationError:
            continue
        taken.append(name)
    assert taken == ["file.hash-in-capital-letters.yaml", "flow.address-is-none.yaml"]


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
    others, ends = dict.fromkeys(_model().rows, 0), 0
    # what the engine added to a row's own record of its source: each note of its kind (the loader's check
    # has them), and on a row that can have it
    noted_on, noted = note_files.noted_on(_model()), {}
    for b in builds:
        for obj in tree.objects():
            for row in tree.read_jsonl(os.path.join(b.car_dir, f"car_{obj}.jsonl")):
                rows += 1
                objects.add(obj)
                assert row["car_object"] == obj
                wrong += [f"{b.name} {obj} {e}" for e in _errors(row)]
                wrong += [f"{b.name} {obj} {e}" for e in [elload.jsonschema_first_error(elload._row_validator(f"car_{obj}.jsonl"), row)] if e]
                for note in noted_on.keys() & (row.get("native") or {}).keys():
                    noted.setdefault(note, set()).add(obj)
                _typed(_model().objects[obj], row)
        for kind in others:
            for row in tree.read_jsonl(os.path.join(b.car_dir, f"car_{kind}.jsonl")):
                others[kind] += 1
                assert list(row) == tree.rows(kind)
                wrong += [f"{b.name} {kind} {e}" for e in _errors(row, kind)]
                _typed(_model().rows[kind], row)
                # the loader makes the rows of the lookup index from the relationships
                for end in projection.relationship_ends(row) if kind == "relationships" else ():
                    ends += 1
                    assert set(end) == set(_model().lookup())
                    wrong += [f"{b.name} {build.LOOKUP_CLASS} {e.message}" for e in _validator(build.LOOKUP_CLASS).iter_errors(end)]
    assert wrong == [], wrong[:5]
    assert {note: sorted(on - set(noted_on[note])) for note, on in noted.items() if noted_on[note] and on - set(noted_on[note])} == {}
    # the claim is about real rows, of most of the objects and of each other kind of row, with most of the notes
    assert rows >= 3000 and len(objects) >= 9, (rows, sorted(objects))
    assert len(noted) >= 20, sorted(noted)
    assert others["relationships"] >= 3000 and others["inferred"] >= 5 and others["content"] >= 20, others
    assert ends >= 6000, ends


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
    # Anamnesis's profile lists the same columns, with where each is set
    listed = [f["name"] for f in _model().lists.tools["anamnesis (MemProcFS)"]["fields"]]
    assert sorted(listed) == sorted(["car_object", *shape["header"]])
