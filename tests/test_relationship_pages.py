"""The relationships the engine can write: the edges as the schema and the rules have them, and the pages.

`SSOT/utils/generator/edges.py` puts the rule files and the schema together. What a named edge has at its
ends, and which of ATT&CK's data elements an object is, are written in the schema: held here to the engine
and to ATT&CK's own list. The pages are docs/datamodel/Relationships.md and
docs/authoritative-sources/Superset.md.
"""

import functools
import os

import pytest

from SSOT.utils.generator import build, pages, relationship_pages, rule_files
from SSOT.utils.generator.edges import Edge, Edges
from engine import superset
from test_schema import _broken_copy, _model
from test_superset import NAMED_EDGES


@functools.lru_cache(maxsize=1)
def _edges() -> Edges:
    return Edges(_model())


def test_every_row_a_process_owns_has_an_edge():
    owned = _edges().owned()
    assert [(e.target, action) for action, e in owned] == [
        (obj, action) for obj in _model().objects if obj != "process" for action in _model().actions(obj)]
    assert ("load", Edge("process", "loaded", "driver")) in owned
    assert _edges().facts("file/access") == {"access_level": ["native.GrantedAccess"], "handle_value": ["native.HandleValue"]}


def test_the_ends_in_the_schema_are_the_ones_the_engine_writes():
    """Each edge that has a name, from every kind of row the schema says makes it: those ends, and no others."""
    assert set(NAMED_EDGES) == set(_model().rules.edges)
    owned = {edge for _, edge in _edges().owned()}
    for name, said in _edges().named().items():
        written = set()
        for on in _model().rules.edges[name]["edge_on"]:
            obj, _, action = on.partition("/")
            row = {**NAMED_EDGES[name], "car_object": obj, "car_action": action or _model().actions(obj)[0]}
            written |= {Edge(e["source_object"], e["relationship"], e["target_object"]) for e in superset.edges_from_events([row])}
        # a row that says its own process has the edge from that too
        assert written - (owned - set(said)) == set(said), name


def test_which_actions_of_a_process_make_an_edge():
    """Those the schema has in `edge_on`; the page says of the others that they make none."""
    by_action = {on.split("/")[1]: name for name, said in _model().rules.edges.items() for on in said["edge_on"]
                 if on.startswith("process/")}
    for action in _model().actions("process"):
        edges = superset.edges_from_events([{
            "car_object": "process", "car_action": action, "guid": "G", "source_host": "H", "timestamp": "t",
            "parent_guid": "P", "owning_guid": "O", "target_guid": "T", "_native": {"modifier_process_guid": "M"}}])
        assert [e["relationship"] for e in edges] == [
            edge.verb for edge in _edges().named().get(by_action.get(action), [])], action


def test_the_elements_of_an_object_are_attacks():
    """`attack_elements` in the schema: a name ATT&CK has. A logon and an email are CAR's alone."""
    named = {name: _model().attack_elements(name) for name in [*_model().objects, "user_account"]}
    known = {end for source, _, target in _edges().catalogue for end in (source, target)}
    assert {element for elements in named.values() for element in elements} <= known
    assert [name for name, elements in named.items() if not elements] == ["authentication", "email"]
    assert named["registry"] == ["windows registry key", "windows registry key value"] and named["user_account"] == ["user"]


def test_whether_attack_has_an_edge():
    edges = _edges()
    assert edges.in_attack(Edge("process", "loaded", "module")) and edges.in_attack(Edge("user_account", "created", "process"))
    assert not edges.in_attack(Edge("process", "executed", "file"))            # its elements are a command, a script, a call
    assert not edges.in_attack(Edge("process", "requested", "authentication"))    # no element of ATT&CK's
    assert {verb for _, verb, _ in edges.all()} <= {verb for _, verb, _ in edges.catalogue}
    assert len(edges.all()) == len(set(edges.all())) > 50


def test_the_ends_of_a_reconstructed_edge():
    assert _edges().reconstructed() == {
        "owning_process": None, "owning_process_memory": None,                 # those of the row that is missing its owner
        "parent_process": Edge("process", "created", "process"),
        "injection_target": Edge("process", "accessed", "process"),            # from the thread's process, not the thread
        "auth_session_target": Edge("authentication", "created", "user_session")}


@pytest.mark.parametrize(("old", "new", "found"), [
    ("          edge_from: flow\n", "          edge_from: connection\n", "SpecialEdge.flow_contains: connection is not an object"),
    ("          edge_on: process/access\n", "          edge_on: process/open\n", "SpecialEdge.process_access: open is not an action of process"),
    ("          edge_by: parent_guid\n", "          edge_by: parent\n", "SpecialEdge.parent_process: parent is not a field of process"),
    ("          edge_from: flow\n", "", "SpecialEdge.flow_contains: it says its edge_by, edge_from, edge_on, edge_to"),
])
def test_a_wrong_end_is_found(tmp_path, old, new, found):
    assert _broken_copy(tmp_path, os.path.join("relationships", "rules.yaml"), old, new) == [f"rules.yaml: {found}"]


def test_the_pages_are_what_the_model_gives():
    made = relationship_pages.pages()
    assert sorted(made) == ["docs/authoritative-sources/Superset.md", "docs/datamodel/Relationships.md"]
    for rel, text in made.items():
        with open(os.path.join(build.ROOT, rel), encoding="utf-8") as fh:
            assert fh.read() == text, f"{rel}: run python -m SSOT.utils.generator.relationship_pages"
    relationships, both = made[relationship_pages.RELATIONSHIPS], made[relationship_pages.SUPERSET]
    assert "\n| driver | load | loaded | yes | `base_address` |\n" in relationships
    for name in [*_model().rules.edges, *(rule["name"] for kind in ("links", "actors", "reconstruct") for rule in _edges().derived[kind])]:
        assert f"\n| `{name}` | " in relationships, name
    assert all(f"\n| {obj} | " in both for obj in [*_model().objects, "user_account", "volume"])
    assert rule_files.CASCADE in relationships


def test_a_page_that_was_edited_by_hand_is_found(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pages, "ROOT", str(tmp_path))
    assert pages.write({"docs/a.md": "made\n", "docs/b.md": "made\n"}, "evidence_pages", check=False) == []
    assert capsys.readouterr().out == "wrote docs/a.md\nwrote docs/b.md\n"
    assert pages.write({"docs/a.md": "made\n", "docs/b.md": "made\n"}, "evidence_pages", check=True) == []
    (tmp_path / "docs" / "b.md").write_text("made, and edited\n", encoding="utf-8")
    assert pages.write({"docs/a.md": "made\n", "docs/b.md": "made\n"}, "evidence_pages", check=True) == [
        "docs/b.md: out of step; run python -m SSOT.utils.generator.evidence_pages"]
    # and nothing was written: the edit is still there
    assert (tmp_path / "docs" / "b.md").read_text(encoding="utf-8") == "made, and edited\n"
