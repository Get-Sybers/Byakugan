"""What the engine adds to the `native` of a row is written once, in the schema (SSOT/model/car/native.yaml).

- the build holds the notes to their rules, and what reads one in the rules to the notes;
- the engine has no name of a note but the generated ones;
- the loader holds a note on a row to its kind, and leaves the source's own keys alone.
"""
from __future__ import annotations

import glob
import os
import re

import pytest

from go_engine import _REPO
from SSOT.utils.generator import note_files
from test_schema import _broken_copy, _model

NOTES, EDGES, RULES = "car/native.yaml", "relationships/rules.yaml", "relationships/relationships.yml"
FLOW = "          noted_on: http, file\n      flow_link:"


def test_the_notes_are_the_ones_the_engine_has():
    notes = note_files.notes(_model())
    assert note_files.class_of(_model()) == "NativeNotes" and note_files.column(_model()) == "native"
    with open(os.path.join(_REPO, note_files.GO_NAMES), encoding="utf-8") as fh:
        text = fh.read()
    assert re.findall(r'^\t\w+ += "(\w+)"$', text, re.M)[:len(notes)] == list(notes)
    assert len(notes) == 29 and {"flow_guid", "executed_as_process_guid", "coalesced_sources", "spindle_key", "unconverted"} <= set(notes)


@pytest.mark.parametrize(("module", "old", "new", "found"), [
    # a note states no home: it goes where `native` goes
    (NOTES, FLOW, FLOW.replace("\n      flow_link:", "\n          ecs_field: car.flow_guid\n      flow_link:"),
     "NativeNotes.flow_guid: `ecs_field` is not for a note. It goes where `native` goes"),
    (NOTES, "      session_end:\n", "      timestamp:\n",
     "NativeNotes.timestamp: a column has this name, and a note is what the model has no column for"),
    (NOTES, "      transfer_end:\n", "      transferEnd:\n", "NativeNotes.transferEnd: a name is lowercase snake_case"),
    (NOTES, "      transfer_end:\n        description: On the row that starts a BITS transfer, when the transfer ended.\n",
     "      transfer_end: {}\n", "NativeNotes.transfer_end: a note has a description"),
    (NOTES, "        range: integer\n        annotations:\n          noted_on: file\n", "        range: datetime\n        annotations:\n          noted_on: file\n",
     "NativeNotes.executed_as_process_count: a note is a text, a whole number, a word of a closed set, or a record (`Any`)"),
    (NOTES, "        range: integer\n        annotations:\n          noted_on: file\n",
     "        range: integer\n        multivalued: true\n        annotations:\n          noted_on: file\n",
     "NativeNotes.executed_as_process_count: a list is of texts or of records"),
    (NOTES, "          noted_on: flow\n", "          noted_on: flows\n",
     "NativeNotes.server_cert_subject: `noted_on` names flows, which is not an object"),
    (NOTES, "      car_notes: native\n", "      car_notes: guid\n",
     "NativeNotes: `car_notes` names guid, which is not a column that holds a source's own record"),
    (NOTES, "    annotations:\n      car_notes: native\n", "", "one class says which column the engine's notes are in, with `car_notes`"),
    # what an edge that has a name is made by is a column or a note, on a row that can have it
    (EDGES, "          edge_by: native.flow_guid\n", "          edge_by: native.flow_gid\n",
     "rules.yaml: SpecialEdge.flow_contains: native.flow_gid is not a note of the engine (car/native.yaml)"),
    (EDGES, "          edge_by: native.target_process_guid\n", "          edge_by: native.flow_guid\n",
     "rules.yaml: SpecialEdge.thread_injection: native.flow_guid is not on a row of thread"),
    (EDGES, "          edge_by: native.target_session_guid, native.subject_session_guid\n",
     "          edge_by: native.target_session_guid, native.SubjectLogonId\n",
     "rules.yaml: SpecialEdge.auth_session: native.SubjectLogonId is not a note of the engine (car/native.yaml)"),
    # the record itself is no column that a rule can go by
    (RULES, "    - access_level\n  fold", "    - native\n  fold", "relationships.yml: dedupe.key: native is not a field of any such object"),
    # and so is the link that a rule waits for
    (RULES, "      unless_linked: native.target_process_guid\n", "      unless_linked: native.target_proces_guid\n",
     "relationships.yml: rule injection_target: native.target_proces_guid is not a note of the engine (car/native.yaml)"),
    (RULES, "      unless_linked: native.target_session_guid\n", "      unless_linked: native.session_login_guid\n",
     "relationships.yml: rule auth_session_target: native.session_login_guid is not on a row of authentication"),
], ids=lambda v: None)
def test_the_build_says_what_is_wrong_with_a_note(tmp_path, module, old, new, found):
    problems = _broken_copy(tmp_path, module, old, new)
    assert problems == [found], problems


def test_a_source_s_own_key_is_not_held_to_the_notes(tmp_path):
    # where a rule reads what the source wrote, the build knows no name: only the engine's own are known
    assert _broken_copy(tmp_path, RULES, "      reference: native.TargetProcessGuid\n", "      reference: native.AnotherGuid\n") == []


def test_the_engine_names_a_note_by_the_schema_alone():
    """No file of the engine has the name of a note as a text of its own, so a note is written and read under
    the name that the schema gives it, or the engine does not compile."""
    names = "|".join(note_files.notes(_model()))
    written = []
    for folder in ("internal", "cmd", "carmodel", "anamnesis", "l1physical"):
        for path in glob.glob(os.path.join(_REPO, "go", folder, "**", "*.go"), recursive=True):
            rel = os.path.relpath(path, _REPO)
            if rel == note_files.GO_NAMES or rel == os.path.join("go", "carmodel", "types.go") or path.endswith("_test.go"):
                continue
            with open(path, encoding="utf-8") as fh:
                written += [f"{rel}:{n}: {found[0]}" for n, line in enumerate(fh, 1)
                            if (found := re.findall(rf'"(?:{names})"', line.split("//", 1)[0]))]
    assert written == []


@pytest.mark.parametrize(("native", "found"), [
    ({"flow_link": "sure"}, "$.native.flow_link: enum"),
    ({"executed_as_process_count": "two"}, "$.native.executed_as_process_count: type"),
    ({"coalesced_sources": "evtx_sysmon"}, "$.native.coalesced_sources: type"),
    ({"contributed_by": {"source_artefact": "evtx_sysmon"}}, "$.native.contributed_by: type"),
    ({"spindle_scope": "somewhere"}, "$.native.spindle_scope: enum"),
    ({"target_process_guid": 7}, "$.native.target_process_guid: type"),
])
def test_a_row_is_held_to_the_kind_of_each_note(native, found):
    from elastic.loader import load as elload
    row = {"car_object": "file", "car_action": "create", "guid": "F1", "timestamp": "2020-01-01T00:00:00Z", "source_host": "h",
           "source_artefact": "zeek_files", "native": {"uid": "C1", "flow_guid": "C1", "flow_link": "definitive", "contributions": 2,
                                                       "coalesced_sources": ["zeek_files", "zeek_http"], "contributed_by": [{"source_artefact": "zeek_files"}],
                                                       "spindle_key": {"_obj": "file", "_v": 1}, "spindle_scope": "intrinsic",
                                                       "unconverted": {"pid": "N/A"}, "flow_guid_of_the_source": 7}}
    check = elload._row_validator("car_file.jsonl")
    assert elload.jsonschema_first_error(check, row) is None
    assert elload.jsonschema_first_error(check, {**row, "native": {**row["native"], **native}}) == found
    # a `native` that is no record is the source's too, and a row without one is a row
    assert elload.jsonschema_first_error(check, {**row, "native": "text"}) is None
    assert elload.jsonschema_first_error(check, {k: v for k, v in row.items() if k != "native"}) is None
