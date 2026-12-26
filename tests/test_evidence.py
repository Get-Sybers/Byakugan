"""The model's first three layers: what evidence is, what a parser writes of it, and what the maps make of that.

The first two are lists, written by hand (SSOT/model/schema/). Held here:

- what the build finds wrong in a list (SSOT/utils/generator/evidence_files.py);
- where the lists and the maps do not fit together (SSOT/utils/generator/evidence_pages.py);
- that the engine routes files by the list of the parsers;
- what is made from both, the pages in docs/ingest-sources/.
"""

import copy
import functools
import os

import pytest

from SSOT.utils.generator import build, build_data_model, evidence_files, evidence_pages, mappings, pages, sources_model
from SSOT.utils.generator.mappings import _from_ir
from test_schema import _broken_copy, _model

CLASSES, RULES, PROFILES = evidence_files.CLASSES, evidence_files.RULES, evidence_files.PROFILES


def _lists(change=None) -> evidence_files.Lists:
    """The lists, or a copy of them that `change` was made to."""
    lists = evidence_files.Lists()
    if change is not None:
        lists.docs = copy.deepcopy(lists.docs)
        change(lists)
    return lists


@functools.lru_cache(maxsize=1)
def _rows() -> list[evidence_pages.Leaf]:
    return evidence_pages.leaves(_lists())


def _fields(profile: str) -> dict[str, dict]:
    """The fields of a profile, by name."""
    (tool, family), = [(t, f) for name, t, f in evidence_pages.profiles(_lists(), _rows()) if name == profile]
    return {f["name"]: f for f in evidence_pages.fields(_lists(), _rows(), tool, family)}


def _uses(profile: str) -> dict[str, str]:
    return {name: f["use"] for name, f in _fields(profile).items()}


# --------------------------------------------------------------------------- #
# the lists
# --------------------------------------------------------------------------- #
def test_the_lists_are_sound_and_fit_the_maps():
    assert evidence_files.problems(_lists(), _model()) == []
    assert evidence_pages.misfits(_lists()) == []


def _row(lists, family: str, n: int = 0) -> dict:
    return lists.classes[family]["evidences"][n]


@pytest.mark.parametrize(("change", "found"), [
    # the shape: a word outside its closed set, a key there is not, and one that has to be there
    (lambda x: x.classes["mft"].update(platform=["dos"]), f"{CLASSES}: 'dos' is not one of ['windows', 'linux', 'macos'] in /classes/mft/platform/0"),
    (lambda x: _row(x, "evtx").update(evidence="certain"), f"{CLASSES}: 'certain' is not one of ['definitive', 'heuristic', 'inferred']"),
    (lambda x: _row(x, "evtx").update(time="sometimes"), f"{CLASSES}: 'sometimes' is not one of ['event-time', 'bounded', 'none']"),
    (lambda x: _row(x, "evtx").update(sources=[]), f"{CLASSES}: [] should be non-empty"),
    (lambda x: _row(x, "evtx").pop("basis"), f"{CLASSES}: 'basis' is a required property"),
    (lambda x: x.classes["mft"].update(colour="blue"), f"{CLASSES}: Additional properties are not allowed ('colour' was unexpected)"),
    (lambda x: x.rules[0].update(level="SHOULD"), f"{RULES}: 'SHOULD' is not one of ['MUST', 'MAY', 'MUST NOT']"),
    (lambda x: x.tools["Zeek"]["types"].update(ts="date"), f"{PROFILES}: "),
    (lambda x: x.classes["mft"].update({True: "x"}), f"{CLASSES}.classes.mft: the key True is not a string"),
    # what a shape cannot say: a name is one there is, and is there once
    (lambda x: _row(x, "evtx").update(action="fly"), f"{CLASSES}: evtx: authentication has no action fly"),
    (lambda x: _row(x, "evtx").update(object="aeroplane"), f"{CLASSES}: evtx: aeroplane has no action success"),
    (lambda x: x.classes["mft"].update(object="binary"), f"{CLASSES}: mft: STIX has no object binary"),
    (lambda x: x.classes["mft"]["fa"][0].update(id="NTFSNothing"), f"{CLASSES}: mft: ForensicArtifacts has no NTFSNothing"),
    (lambda x: x.classes["mft"]["lanes"].append("l2t_usnjrnl"), f"{CLASSES}: l2t_usnjrnl is a map of two classes"),
    (lambda x: x.classes["evtx"]["evidences"].append(dict(_row(x, "evtx"))), f"{CLASSES}: evtx: two rows of authentication success, Security 4624"),
    (lambda x: x.rules[1].update(id=x.rules[0]["id"]), f"{RULES}: two rules are evtx-auth-backbone"),
    (lambda x: x.rules[0]["scope"].update(family=["evt"]), f"{RULES}: evtx-auth-backbone: evt is not a class"),
    (lambda x: x.rules[0]["scope"].update(object=["aeroplane"]), f"{RULES}: evtx-auth-backbone: aeroplane is not an object"),
    (lambda x: x.rules[0].update(grounds=["evtx:Security 9999 (never)"]), f"{RULES}: evtx-auth-backbone: evtx has no row Security 9999"),
    (lambda x: x.tools["Zeek"].update(slug="plaso"), f"{PROFILES}: two parsers are plaso"),
    (lambda x: x.tools["Zeek"].pop("developer"), f"{PROFILES}: 'developer' is a required property"),
    (lambda x: x.tools["Zeek"]["maps"]["zeek_dns"].update(files=[]), f"{PROFILES}: [] should be non-empty"),
    (lambda x: x.tools["goevtx"]["stands_in_for"].update(tool="LECmd"), f"{PROFILES}: goevtx: LECmd is not a parser with maps"),
    (lambda x: x.tools["goevtx"]["stands_in_for"].update(tool="Evtx"), f"{PROFILES}: goevtx: Evtx is not a parser with maps"),
    (lambda x: x.tools["goevtx"].pop("stands_in_for"), f"{PROFILES}: goevtx: a parser that no map reads says its `artefact_class`"),
    (lambda x: x.tools["gorb"].update(artefact_class="recyclebin"), f"{PROFILES}: gorb: a parser that no map reads says its `artefact_class`"),
    (lambda x: x.tools["gomft"].update(artefact_class="mtf"), f"{PROFILES}: gomft: mtf is not a class"),
    (lambda x: x.tools["goprefetch"].pop("fields"), f"{PROFILES}: goprefetch: one of ours lists its `fields`"),
    (lambda x: x.tools["goprefetch"]["fields"].append(x.tools["goprefetch"]["fields"][0]), f"{PROFILES}: goprefetch: SourceFilename is in its record twice"),
    (lambda x: x.tools["gorb"]["maps"].update(gole_read=x.tools["gole"]["maps"]["gole_read"]), f"{PROFILES}: gole_read is a map of two parsers"),
    (lambda x: x.tools["gomft"]["unread"].update({"conn.json": "why"}), f"{PROFILES}: conn.json is a file of two parsers"),
    (lambda x: x.tools["EvtxECmd"].update(maps={}), f"{PROFILES}: EvtxECmd has the maps for event logs"),
])
def test_a_list_that_is_wrong_is_found(change, found):
    problems = evidence_files.problems(_lists(change), _model())
    assert problems and any(p.startswith(found) for p in problems), problems


def test_the_build_holds_the_lists(tmp_path):
    assert _broken_copy(tmp_path, os.path.join("schema", CLASSES), "    surface: prefetch\n", "    surface: prefetch\n    weight: 1\n") == [
        f"{CLASSES}: Additional properties are not allowed ('weight' was unexpected) in /classes/prefetch"]


def test_the_objects_taken_in_from_attack_are_attacks():
    """classes.yml says which objects of ATT&CK's a row can be of, and what can happen to them."""
    superset = {o["name"][0]: set(o["actions"]) for o in build_data_model.build_superset()[0]["objects"]}
    promoted = _lists().docs[CLASSES]["promoted"]
    assert set(promoted) == {"group", "scheduled_job", "user_account"}
    assert not set(promoted) & set(_model().objects)
    for obj, actions in promoted.items():
        # an account's authentication is an object of its own
        assert set(actions) == superset[obj] - ({"authenticate"} if obj == "user_account" else set()), obj


# --------------------------------------------------------------------------- #
# the lists and the maps
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(("change", "found"), [
    (lambda x: x.classes["mft"].update(lanes=[]), "l2t_mft, l2t_td_create: no class in classes.yml has it"),
    # a map of several classes: each of its variants has one
    (lambda x: x.classes["shimcache"]["lanes"].remove("plaso_exec_winreg/appcompatcache"),
     "plaso_exec_winreg, plaso_is_appcompatcache: no class in classes.yml has it"),
    (lambda x: x.classes["mft"]["lanes"].append("l2t_mtf"), "classes.yml: mft: there is no map l2t_mtf"),
    (lambda x: x.classes["mft"].update(held=True), "classes.yml: mft is held, and l2t_mft reads it"),
    (lambda x: x.tools["Zeek"]["maps"].pop("zeek_dns"), "zeek_dns: no parser in profiles.yml has it"),
    (lambda x: x.tools["Zeek"]["maps"].update(zeek_ftp={}), "profiles.yml: Zeek: there is no map zeek_ftp"),
    (lambda x: x.tools["log2timeline / Plaso"]["stands_in_for"].update(adapter="winevtx"), "profiles.yml: log2timeline / Plaso: there is no adapter winevtx"),
    # one of our own parsers: its maps read nothing that its record does not have
    (lambda x: x.tools["gorb"]["fields"].pop(2), "profiles.yml: gorb: gorb reads FileName, which its record does not have"),
])
def test_a_list_that_does_not_fit_the_maps_is_found(change, found):
    assert found in evidence_pages.misfits(_lists(change))


def test_every_map_is_read_with_its_conditions():
    """The third layer is the maps as the IR has them: all of them, and each condition the engine
    registers is one that a map uses."""
    ir = _from_ir.load_ir()
    assert {leaf.lane for leaf in _rows()} == set(ir["mappings"])
    assert {leaf.when for leaf in _rows() if leaf.when} == set(ir["predicate_names"])
    assert len(_rows()) == sum(len(sources_model._leaves(entry)) for entry in mappings.MAPPINGS.values())   # noqa: SLF001


def test_what_a_map_makes_of_a_record():
    first = next(leaf for leaf in _rows() if leaf.lane == "l2t_mft")
    assert (first.when, first.object, first.actions, first.identity, first.family) == (
        "l2t_td_create", "file", ("create",), "l2t_mft", "mft")
    assert "file_path" in first.does["props"]
    # a map of several classes says which by the identity of the row
    split = {leaf.when: leaf.family for leaf in _rows() if leaf.lane == "plaso_exec_winreg"}
    assert split["plaso_is_amcache"] == "amcache" and split["plaso_is_appcompatcache"] == "shimcache"
    assert split["plaso_is_userassist_run"] == "userassist" and split["plaso_is_bam"] == "registry-hives"
    # an action the map looks up in a table is one of that table's, and no other
    http = {leaf.when: leaf.actions for leaf in _rows() if leaf.lane == "zeek_http"}
    assert http["is_http_origin"] == ("get", "post", "put")


def test_what_a_class_shows():
    """Its own rows, and what its maps write that none of them is about."""
    prefetch = {r["action"]: r for r in evidence_pages.shown(_lists(), _rows(), "prefetch")}
    assert set(prefetch) == {"create", "execute"}
    # weighed by hand, and no map writes it
    assert prefetch["execute"]["evidence"] == "heuristic" and not prefetch["execute"]["mapped"]
    # written by a map, with the weight of the class
    assert "when" not in prefetch["create"] and prefetch["create"]["mapped"]
    assert (prefetch["create"]["evidence"], prefetch["create"]["time"]) == ("definitive", "event-time")
    failed, = [r for r in evidence_pages.shown(_lists(), _rows(), "evtx") if r.get("when") == "Security 4625"]
    assert failed["mapped"] and len(failed["sources"]) >= 4


# --------------------------------------------------------------------------- #
# the profiles
# --------------------------------------------------------------------------- #
def test_every_class_that_is_read_has_a_profile():
    covered = {family for _, _, family in evidence_pages.profiles(_lists(), _rows())}
    assert {f for f, c in _lists().classes.items() if c["lanes"]} <= covered


def test_a_parser_of_ours_lists_its_whole_record():
    record = _fields("goprefetch--prefetch")
    assert record["RunCount"]["type"] == "int" and record["LastRun"]["type"] == "timestamp"
    assert all(f["at"].startswith("gowindowlicker ") for f in record.values())
    assert record["Path"]["use"] == "column" and record["Executable"]["use"] == "identity"
    # every record of the family says which evidence it is of
    ours = [t for t in _lists().tools.values() if t["url"].endswith("/gowindowlicker")]
    assert len(ours) == 12 and all({"Origin", "Host"} <= {f["name"] for f in t["fields"]} for t in ours)
    # the key as it is written, with what JSON makes of it
    assert "SI<FN" in _fields("gomft--mft")


def test_any_other_parser_has_the_fields_the_maps_read():
    mft = _fields("plaso--mft")
    assert {"Timestamp", "name", "filename", "image_hostname"} <= set(mft)
    assert mft["Timestamp"]["type"] == "timestamp" and "at" not in mft["Timestamp"]
    # the names are the parser's: Byakugan keeps Plaso's display_name as artefact_file, and time_meaning is its own
    shimcache = _uses("plaso--shimcache")
    assert shimcache["display_name"] == "kept" and not {"artefact_file", "time_meaning"} & set(shimcache)
    # CSV is text
    for profile in ("recmd--registry-hives", "jlecmd--lnk-jumplists"):
        assert {f["type"] for f in _fields(profile).values()} == {"string"}, profile


def test_a_field_that_goes_into_the_guid_says_so():
    assert _uses("plaso--mft")["file_reference"] == "identity"              # native.file_reference
    prefetch = _uses("plaso--prefetch")
    assert prefetch["executable"] == "identity"                              # it becomes the column exe
    assert prefetch["prefetch_hash"] == "identity"
    # an event log's own id, which the registry takes as it is
    assert _uses("evtxecmd--evtx")["EventRecordId"] == "identity"


def test_a_map_of_several_classes_gives_each_its_own_fields():
    amcache, shimcache, userassist = (_uses(f"plaso--{family}") for family in ("amcache", "shimcache", "userassist"))
    assert "company_name" in amcache and "company_name" not in shimcache
    assert userassist["value_name"] == "identity" and "value_name" not in amcache


def test_a_parser_can_stand_in_for_another():
    """goevtx writes the record of EvtxECmd, whose maps read it. What they take out of the payload, such as
    the guid Sysmon gives a process, is in the field `Payload` of its own record."""
    uses = _uses("goevtx--evtx")
    assert uses["Payload"] == "identity" and uses["TimeCreated"] == "column" and uses["Level"] == "unread"
    assert _uses("evtxecmd--evtx")["ProcessGuid"] == "identity"
    # gojle's record is a list in a record: the engine takes it apart, and the maps know a field by another name
    assert _fields("gojle--lnk-jumplists")["AppId.Description"]["known_as"] == "AppDescription"
    assert _uses("gojle--lnk-jumplists")["AppId.Description"] == "kept"
    assert _uses("gore--registry-hives")["KeyPath"] == "identity"
    # an adapter gives Plaso's event-log tables that record, so they have no profile of their own
    assert "plaso--evtx" not in [name for name, _, _ in evidence_pages.profiles(_lists(), _rows())]


def test_a_parser_that_nothing_reads_yet_says_why():
    lists = _lists()
    named = {name: (tool, family) for name, tool, family in evidence_pages.profiles(lists, _rows())}
    for profile in ("godaemonhunter--unrouted", "anamnesis--unrouted", "gopinfo--unrouted"):
        tool, family = named[profile]
        assert family is None and lists.tools[tool]["no_class"]
    assert "held" in lists.tools["godaemonhunter"]["no_class"] and lists.classes["journal"]["held"]
    assert named["gomft--mft"][1] == "mft" and lists.tools["gomft"]["unread"]["gomft.jsonl"]
    assert set(_uses("gomft--mft").values()) == {"unread"}
    # a car.db is finished CAR: it goes in without a map
    assert set(_uses("anamnesis--unrouted").values()) == {"as it is"}
    # what a parser writes besides its fields is said, not left out
    assert "ESE" in lists.tools["goese"]["dynamic"]


# --------------------------------------------------------------------------- #
# the files
# --------------------------------------------------------------------------- #
def test_the_engine_routes_files_by_the_list():
    """profiles.yml says which maps read a file: the engine has the same table, and no other one."""
    lists = _lists()
    assert _from_ir.load_routes() == [(file, names) for file, _, names in lists.routes]
    assert _from_ir.load_evtx_maps() == list(lists.tools[evidence_files.EVENT_LOGS]["maps"])
    by_file = {file: (tool, names) for file, tool, names in lists.routes}
    assert by_file["goevtx.jsonl"] == ("goevtx", _from_ir.load_evtx_maps())
    assert by_file[".L2tWinevt"] == ("log2timeline / Plaso", ["l2t_winevt"])
    assert by_file[".L2tWinreg"][1] == ["plaso_exec_winreg", "plaso_registry", "plaso_shellitem", "plaso_services", "plaso_service_drivers"]
    assert by_file["dhcp.json"] == ("Zeek", [])
    # the longest first: the first one in a file's name is the right one
    assert [len(file) for file in by_file] == sorted((len(file) for file in by_file), reverse=True)


# --------------------------------------------------------------------------- #
# the pages
# --------------------------------------------------------------------------- #
def test_the_pages_are_what_the_lists_and_the_maps_give():
    made = evidence_pages.pages(_lists())
    assert sorted(os.listdir(os.path.join(build.ROOT, evidence_pages.PAGES))) == sorted(os.path.basename(p) for p in made)
    for rel, text in made.items():
        with open(os.path.join(build.ROOT, rel), encoding="utf-8") as fh:
            assert fh.read() == text, f"{rel}: run python -m SSOT.utils.generator.evidence_pages"


def test_a_page_has_a_section_for_each_class_parser_and_map():
    classes, profiles, maps = evidence_pages.pages(_lists()).values()
    held = {f for f, c in _lists().classes.items() if c.get("held")}
    assert held == {"journal", "scheduled-tasks"}                            # no map, and nothing collects them
    for family in _lists().classes:
        assert (f"\n## {family}\n" in classes) == (family not in held), family
    assert all(f"\n### {name}\n" in profiles for name, _, _ in evidence_pages.profiles(_lists(), _rows()))
    assert all(f"\n### {lane}\n" in maps for lane in mappings.MAPPINGS)
    # a file that is known and has no map, and one that is taken apart first
    assert "\n| `dhcp.json` | Zeek | none |\n" in maps
    assert "\n| `.L2tWinevt` | log2timeline / Plaso | `l2t_winevt` |\n" in maps
    assert "\n| `jlecmd_dest` | `jlecmd_dest` |\n" in maps
    # why no map reads a file
    assert "\n| `_LECmd_Output` | no map: Plaso's map reads the same shortcuts |\n" in profiles


def test_a_cell_keeps_its_table_whole():
    assert pages.table("A | B", [("x | y", ""), ("one\ntwo", "z")]) == (
        "| A | B |\n| --- | --- |\n| x \\| y | |\n| one two | z |")
