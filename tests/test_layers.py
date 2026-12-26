"""The layers of the model (SSOT/model/layers.yaml), and the pages that show the model to a reader.

- what the build finds when a file is not as the layers say (SSOT/utils/generator/layers.py), each on a copy
  with one thing broken;
- that docs/datamodel/Layers.md, Objects.md and Annotations.md have what the model has
  (SSOT/utils/generator/model_pages.py). That they are up to date, `make drift` says."""
from __future__ import annotations

import functools
import os
import re
import shutil

import pytest

from SSOT.utils.generator import build, layers, model_pages

MODULE = "a module of the schema"


@functools.lru_cache(maxsize=None)
def _model() -> build.Model:
    return build.Model()


@functools.lru_cache(maxsize=None)
def _pages() -> dict[str, str]:
    return model_pages.pages()


def _problems(tmp_path, file: str, old: str | None, new: str) -> list[str]:
    """What is wrong with a copy of the model with one edit to one file, or with a new one."""
    root = tmp_path / "model"
    shutil.copytree(os.path.dirname(build.SCHEMA), root, ignore=shutil.ignore_patterns("sources", "vendor", "__pycache__"))
    text = "" if old is None else (root / file).read_text(encoding="utf-8")
    if old is not None:
        assert text.count(old) == 1, (file, old)
        text = text.replace(old, new)
    (root / file).write_text(text or new, encoding="utf-8")
    return layers.problems(layers.Layers(str(root)))


def test_every_file_of_the_model_is_in_a_layer():
    of = _model().layers
    assert layers.problems(of) == []
    assert {of.of_file(file) for file in of.files} == {None, *of.subsets} - {"model_mapping"}            # the maps are in Go
    assert [file for file in of.files if of.of_file(file) is None] == [layers.LAYERS]
    # a module can hold what is of another layer than most of it
    assert of.of_file("schema/evidence.yaml") == of.of["ArtefactClass"] == "artefact_class"
    assert (of.of["ParserProfile"], of.of["ParserMap"]) == ("parser_profile", "model_mapping")


@pytest.mark.parametrize(("file", "old", "new", "found"), [
    ("car/types.yaml", "in_subset:\n- object_model\n", "", f"car/types.yaml: {MODULE} names the one layer it is of, as `in_subset`"),
    ("car/types.yaml", "in_subset:\n- object_model\n", "in_subset:\n- object_model\n- projection\n",
     f"car/types.yaml: {MODULE} names the one layer it is of, as `in_subset`"),
    ("car/types.yaml", "in_subset:\n- object_model\n", "in_subset:\n- objects\n", f"car/types.yaml: {MODULE}: objects is not a layer (layers.yaml)"),
    ("schema/evidence.yaml", "\n  Citation:\n", "\n  Citation:\n    in_subset:\n    - artefact_class\n",
     "schema/evidence.yaml: Citation is of the layer of its module, so it names none"),
    ("schema/evidence.yaml", "\n  Citation:\n", "\n  Citation:\n    in_subset:\n    - citations\n",
     "schema/evidence.yaml: Citation: what is of another layer than its module: citations is not a layer (layers.yaml)"),
    ("car/header.yaml", "      source_host:\n", "      source_host:\n        in_subset:\n        - identity_rules\n",
     "car/header.yaml: CarRow.source_host is of the layer of CarRow, so it names none"),
    # against the arrows: a class does not know who reads it, and a row does not know the parsers, whatever leads to them
    ("schema/evidence.yaml", "        range: Citation\n", "        range: ParserProfile\n",
     "schema/evidence.yaml: ArtefactClass (artefact_class) refers to ParserProfile (parser_profile), and no arrow of layers.yaml leads there"),
    ("car/header.yaml", "        range: LinkConfidence\n", "        range: RuleConfidence\n",
     "car/header.yaml: CarRow (object_model) refers to RuleConfidence (enrichment_rules), and no arrow of layers.yaml leads there"),
    ("schema/more.yml", None, "a: 1\n", "schema/more.yml: no layer of layers.yaml has this file"),
    ("layers.yaml", "      made_from: object_model\n", "      made_from: rows\n", "layers.yaml: projection: `made_from` names rows, which is not a layer"),
    ("layers.yaml", ", SSOT/model/stix/conventions.yml,\n", ",\n", "stix/conventions.yml: no layer of layers.yaml has this file"),
    ("layers.yaml", "      around: true\n", "", "layers.yaml: one layer is `around` the others"),
])
def test_what_is_not_as_the_layers_say_is_found(tmp_path, file, old, new, found):
    assert found in _problems(tmp_path, file, old, new)


def test_the_build_holds_the_layers(tmp_path):
    root = tmp_path / "model"
    shutil.copytree(os.path.dirname(build.SCHEMA), root, ignore=shutil.ignore_patterns("sources", "__pycache__"))
    (root / "schema" / "more.yml").write_text("a: 1\n", encoding="utf-8")
    assert build.problems(build.Model(str(root / "byakugan.yaml"))) == ["schema/more.yml: no layer of layers.yaml has this file"]
    path = root / "layers.yaml"
    path.write_text(path.read_text(encoding="utf-8").replace("      around: true\n", "      around: true\n      colour: blue\n"), encoding="utf-8")
    assert "layer schema_envelope: annotation `colour` is not in the vocabulary for a layer" in build.problems(build.Model(str(root / "byakugan.yaml")))


def test_an_arrow_leads_on_to_where_the_next_one_goes():
    of = _model().layers
    assert of.reach("object_model") == {"object_model"}
    assert of.reach("parser_profile") == {"parser_profile", "artefact_class", "model_mapping", "object_model"}
    assert of.reach("projection") == {"projection", "object_model"}
    assert of.reach("schema_envelope") == set(of.subsets)


def test_a_source_is_known_by_its_commit():
    found = {s.home.removeprefix("https://github.com/"): s for s in layers.sources()}
    assert set(found) == {"mitre-attack/car", "mitre-attack/attack-datasources", "ForensicArtifacts/artifacts", "oasis-open/cti-stix2-json-schemas",
                          "EricZimmerman/GuidMapping", "marlersoft/win32json"}
    assert all(re.fullmatch("[0-9a-f]{40}", s.commit) and os.path.exists(os.path.join(build.ROOT, s.path)) for s in found.values())


# --------------------------------------------------------------------------- #
# the pages
# --------------------------------------------------------------------------- #
def _section(page: str, title: str) -> str:
    level = re.search(rf"(?m)^(#+) {re.escape(title)}$", page)[1]
    return re.split(rf"(?m)^#{{1,{len(level)}}} ", page.split(f"\n{level} {title}\n", 1)[1])[0]


def _rows(text: str) -> dict[str, list[str]]:
    """The rows of the tables of a section, by their first cell."""
    cells = [[c.strip() for c in re.split(r"(?<!\\)\|", line)[1:-1]] for line in text.splitlines() if line.startswith("| ")]
    return {row[0].strip("`"): row[1:] for row in cells}


def test_the_page_of_the_layers_has_each_with_what_is_in_it():
    model, page = _model(), _pages()[model_pages.LAYERS]
    for layer, said in model.layers.subsets.items():
        text = _section(page, model_pages._named(said))
        assert text.strip().startswith(said["description"])
        assert f'\n    {layer}["{model_pages._named(said)}"]' in page or f'subgraph {layer}["{model_pages._named(said)}"]' in page
    # the numbers are those of the files, whatever form an entry has there
    lists, spindle, rules = model.lists, model.identity, model.rules.docs["cascade_relationships.yml"]
    counts = {name: row[0] for name, row in _rows(page).items()}
    assert counts["ArtefactClass"] == str(len(lists.classes))
    assert counts["Evidence"] == str(sum(len(c.get("evidences", ())) for c in lists.classes.values()))
    assert counts["ParserMap"] == str(len(lists.parser_of))
    assert counts["RecordField"] == str(sum(len(t.get("fields", ())) for t in lists.tools.values()))
    assert counts["RowIdentity"] == str(len(spindle.registry["identities"]))
    assert counts["KeyField"] == str(sum(len(e["identity"]) for e in spindle.registry["identities"].values()))
    assert counts["ActionVerb"] == str(sum(len(verbs) for verbs in rules["spoke_owner"].values()))
    assert counts["Relationship"] == str(len(model.columns("relationships")))
    assert "The 13 objects, with 218 fields and 73 actions:" in page


def test_the_page_of_the_rows_has_every_column_with_its_places():
    model, page = _model(), _pages()[model_pages.OBJECTS]
    for obj in model.objects:
        actions, fields = _section(page, obj).split("\n| Column |")
        assert list(_rows(actions))[2:] == model.actions(obj)
        assert list(_rows(fields))[1:] == [name for name in model.fields(obj) if name not in model.header]
    for cname in [*model.rows.values(), build.LOOKUP_CLASS]:
        assert set(model.view.get_class(cname).attributes) <= set(_rows(_section(page, cname)))
    assert list(_rows(_section(page, "Every row of an object")))[2:] == model.header
    process = _rows(_section(page, "process"))
    assert process["pid"][1:] == ["a whole number", "`process.pid`", "`process:pid`"]
    # one that stands in for another says for which
    assert process["uid"][1:] == ["[`user_id`](#how-a-value-is-written)", "`user.id`, when `sid` is empty",
                                  "`process:creator_user_ref[sid].user_id`, when no other column gives it"]
    assert process["integrity_level"][2] == "`car.process.integrity_level`, because ECS has no field for it"
    assert process["env_vars"][3] == "kept on the observation"
    assert "Its `guid` goes to `process.entity_id`, `process:x_car_entity_id` and `observed-data:x_car_process_entity_id` too." in page
    # an object that is an event, and one whose outcome a field says
    assert "In STIX it is an event: its relationships end on the observation, and the thing it names is a `user-account`." in _section(page, "authentication")
    assert "Their `event.outcome` comes from `success`." in _section(page, "socket")
    assert _rows(_section(page, "authentication"))["failure"] == ["`start`", "`failure`"]


def test_the_page_of_the_rows_says_how_a_value_is_written():
    model, page = _model(), _section(_pages()[model_pages.OBJECTS], "How a value is written")
    assert set(model.forms) <= set(_rows(page))
    assert _rows(page)["RegistryHive"][1].startswith("`HKLM`, `HKU`")
    assert _rows(page)["user_id"][1] == "`^(S-1-[0-9]+(-[0-9]+)*\\|[0-9]+)$`"           # a bar in a cell


def test_what_is_in_angle_brackets_is_shown():
    """GitHub leaves out what looks like a tag, but for what is written as code."""
    for name, page in _pages().items():
        text = re.sub(r"(?s)```.*?```|<!--.*?-->|`[^`]*`", "", page)
        assert re.findall(r"<(?!https?:)[A-Za-z][^>]*>", text) == [], name
    assert 'Formatted with "&lt;DOMAIN>\\&lt;USER>".' in _pages()[model_pages.OBJECTS]


def test_the_page_of_the_annotations_has_all_of_them():
    page = _pages()[model_pages.ANNOTATIONS]
    assert {kind: list(_rows(_section(page, f"On {on}")))[2:] for kind, on in model_pages._ON.items()} == {
        kind: list(keys) for kind, keys in build.VOCABULARY.items()}
