"""The schema (SSOT/model/byakugan.yaml) is the model's one source.

- it keeps its own rules, and the build reports a break of one;
- the files generated from it are the ones committed: a hand edit to one
  fails here, as it does in `make drift`;
- it holds the objects, fields and actions of the pinned MITRE model it began
  as a copy of;
- the fixtures are the contract (SSOT/fixtures/): the valid rows are accepted
  and the invalid ones rejected by the schema, and the engine's run-through
  agrees on the ones it can tell apart;
- every row the engine builds from the test sources is valid against it.
"""
from __future__ import annotations

import functools
import glob
import json
import os
import shutil
import subprocess

import jsonschema
import yaml
from linkml.generators.jsonschemagen import JsonSchemaGenerator

import port_sources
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
def _validator(obj: str) -> jsonschema.Draft201909Validator:
    return jsonschema.Draft201909Validator({**_json_schema(), "$ref": f"#/$defs/{_model().objects[obj]}"})


def _errors(row: dict) -> list[str]:
    """What the schema has against a stored row. `car_object`, which every
    stored row carries after its columns, names the class the row is held to."""
    row = dict(row)
    obj = row.pop("car_object")
    return [f"{'.'.join(map(str, e.path)) or '(row)'}: {e.message}" for e in _validator(obj).iter_errors(row)]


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
    assert set(build.outputs(_model())) == {os.path.relpath(tree.GO_MODEL, _REPO), os.path.relpath(tree.PROJECTION, _REPO)}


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
    assert len(valid) >= 5 and len(invalid) >= 4
    for name, row in valid:
        assert _errors(row) == [], name
    for name, row in invalid:
        assert _errors(row), f"{name} is accepted"


def _run_through(tmp_path, rows: list[dict]) -> subprocess.CompletedProcess:
    """The engine's run-through over the rows, laid out as a tree. Its checks
    are of a tree, not of a row: one asks that some process has a command line."""
    tree_dir = tmp_path / "car"
    tree_dir.mkdir()
    for row in rows:
        with open(tree_dir / f"car_{row['car_object']}.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    return subprocess.run([_binary(), "verify", str(tree_dir)], capture_output=True, text=True, encoding="utf-8")


def test_the_engine_accepts_the_valid_fixtures(tmp_path):
    proc = _run_through(tmp_path, [row for _name, row in _fixtures("valid")])
    assert proc.returncode == 0, proc.stdout[-800:]


def test_the_engine_rejects_an_action_the_schema_does_not_have(tmp_path):
    unknown = dict(_fixtures("invalid"))["process.unknown-action.yaml"]
    proc = _run_through(tmp_path, [row for _name, row in _fixtures("valid")] + [unknown])
    failed = [line.strip() for line in proc.stdout.splitlines() if line.strip().startswith("✗")]
    assert proc.returncode == 1 and len(failed) == 1 and "process" in failed[0] and "action" in failed[0], failed


def test_every_row_the_engine_builds_is_valid_against_the_schema(tmp_path):
    builds = port_sources.builds(tmp_path, derive_pass=True)
    builds.append(port_sources.build("bulk", port_sources.bulk_source(tmp_path, 1), None,
                                     str(tmp_path / "car-bulk"), derive_pass=True))
    rows, objects, wrong = 0, set(), []
    for b in builds:
        for obj in tree.objects():
            for row in tree.read_jsonl(os.path.join(b.car_dir, f"car_{obj}.jsonl")):
                rows += 1
                objects.add(obj)
                assert row["car_object"] == obj
                wrong += [f"{b.name} {obj} {e}" for e in _errors(row)]
    assert wrong == [], wrong[:5]
    # the claim is about real rows, of most of the objects
    assert rows >= 3000 and len(objects) >= 9, (rows, sorted(objects))
