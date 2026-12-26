"""Where a column goes in STIX is written in the schema (`stix_path`), and the build holds it to the standard.

Each rule is tried on a copy of the schema with one mistake in it. The exporter is made by what is generated
from there, so its own tests (tests/test_stix.py) say that the homes are used."""

import pytest

from SSOT.utils import tree
from SSOT.utils.generator import build, stix_files
from test_schema import _broken_copy, _model

PROCESS, FILE, FLOW = ("car/objects/%s.yaml" % name for name in ("process", "file", "flow"))
CONVENTIONS = "stix/conventions.yml"


def _path(text: str) -> str:
    return f"          stix_path: {text}\n"


@pytest.mark.parametrize("module, old, new, found", [
    # every field has a home, or says that it has none
    (PROCESS, _path("process:command_line"), "", ["Process.command_line: a column has a `stix_path`, or is `stix_native`, and not both"]),
    (PROCESS, _path("process:command_line"), _path("process:command_line") + "          stix_native: true\n",
     ["Process.command_line: a column has a `stix_path`, or is `stix_native`, and not both"]),
    ("relationships/rows.yaml", _path("relationship:x_car_method"), "",
     ["Relationship.method: a column has a `stix_path`, or is `stix_skip`, and not both"]),
    # a type is one of the standard's or one of ours, and an event's relationships end on its observation
    (PROCESS, "      stix_type: process\n", "      stix_type: proces\n",
     ["Process: an object names its `stix_type`, a type of STIX or of the extension"]),
    (PROCESS, "      stix_type: process\n", "", ["Process: an object names its `stix_type`, a type of STIX or of the extension"]),
    ("car/objects/user_session.yaml", "      stix_relationship_end: observed-data\n", "      stix_relationship_end: sco\n",
     ["UserSession: `stix_relationship_end` is observed-data, for an object that is an event"]),
    # a property is one the type has: of the object itself, of one it refers to, of an extension, of ours
    (PROCESS, _path("process:command_line"), _path("process:command_lin"), ["Process.command_line: process:command_lin: a process has no command_lin"]),
    (PROCESS, _path("process:image_ref.hashes.MD5"), _path("process:image_ref.hashes.MD55"),
     ["Process.md5_hash: process:image_ref.hashes.MD55: a file has no hashes.MD55"]),
    (PROCESS, _path("process:image_ref.name"), _path("process:imag_ref.name"), ["Process.exe: process:imag_ref.name: a process has no imag_ref"]),
    (PROCESS, "windows-process-ext.integrity_level", "windows-process-ext.integrity",
     ["Process.integrity_level: process:extensions.windows-process-ext.integrity: a process has no extensions.windows-process-ext.integrity"]),
    (FILE, _path("file:x_car_signer"), _path("file:x_car_signed_by"), ["File.signer: file:x_car_signed_by: a file has no x_car_signed_by"]),
    ("car/objects/thread.yaml", _path("x-car-thread:start_address"), _path("x-car-thread:start"),
     ["Thread.start_address: x-car-thread:start: an x-car-thread has no start"]),
    (PROCESS, _path("process:command_line"), _path("command_line"),
     ["Process.command_line: command_line is not a path of a STIX pattern, such as process:image_ref.name"]),
    # another object than the row's own is named by a column of the row
    (FILE, _path("process[owning_guid]:x_car_ppid"), _path("process:x_car_ppid"),
     ["File.ppid: process:x_car_ppid starts at another object than the row's own, a file: say which column names it, "
      "as in process[owning_guid]:pid"]),
    (FILE, _path("process[owning_guid]:x_car_ppid"), _path("process[parent]:x_car_ppid"),
     ["File.ppid: process[parent]:x_car_ppid: parent is not a column of the row"]),
    (FILE, _path("process[owning_guid]:x_car_ppid"), _path("process[gid]:x_car_ppid"),
     [f"File.ppid: process[gid]:x_car_ppid: gid is not one of the `roles` in {CONVENTIONS}"]),
    (FILE, _path("user-account[owner_uid]:user_id"), "          stix_native: true\n",
     ["File: owner_uid does not say which object user-account[owner_uid] is"]),
    # a number goes where there is a number, and a time where there is a time
    (FILE, _path("file:mime_type"), _path("file:size"), ["File.mime_type: file:size holds a whole number, and the column does not"]),
    (FLOW, _path("network-traffic:src_port"), _path("network-traffic:start"),
     ["Flow.src_port: network-traffic:start holds a time, and the column does not"]),
    ("car/objects/http.yaml", _path("network-traffic:x_car_url_ref.value"), _path("ipv4-addr[url_domain]:value"),
     [f"Http.url_full: ipv4-addr[url_domain]:value: url_domain is not one of the `roles` in {CONVENTIONS}",
      "Http.url_full: ipv4-addr[url_domain]:value is an address, so the `range` of the column is ip_address"]),
    # a property has one owner, and a hash is of a file whose path the row gives
    (PROCESS, _path("process:cwd"), _path("process:command_line"),
     ["Process: process:command_line is the home of command_line, current_working_directory: one column owns it, and every "
      "other is a `stix_fallback`"]),
    (PROCESS, _path("process:cwd"), _path("process:cwd") + "          stix_fallback: true\n",
     ["Process: process:cwd is the home of current_working_directory: one column owns it, and every other is a `stix_fallback`"]),
    (FILE, _path("file:x_car_path"), "          stix_native: true\n",
     ["File: file:hashes.MD5: no column is the path of the file that the hash is of"]),
    (PROCESS, "          stix_else: process:x_car_parent.pid\n", "          stix_else: process:parent_ref.x_car_ppid\n",
     ["Process.ppid: `stix_else` is a property of the object that refers to the one of `stix_path`"]),
    ("car/objects/email.yaml", _path("email-message:to_refs[*].value"), _path("email-message:to_refs[*].display_name"),
     ["Email.to: email-message:to_refs[*].display_name: a list of objects is one of values, such as to_refs[*].value"]),
    # the header's homes are the header's, and every row is an observation
    (PROCESS, "          stix_also: process:x_car_entity_id\n", "          stix_path: process:x_car_entity_id\n",
     ["Process.owning_guid: an object may add ecs_also, ecs_fallback, ecs_note, stix_also, stix_fallback to a header column's "
      "home, not `stix_path`: the home is the header's",
      "Process: process:x_car_entity_id is the home of guid: one column owns it, and every other is a `stix_fallback`"]),
    ("car/objects/http.yaml", "          stix_also: network-traffic:extensions.http-request-ext.request_method\n",
     "          stix_path: network-traffic:extensions.http-request-ext.request_method\n",
     ["Http.car_action: an object may give a header column a `stix_also`, and say that it is a `stix_fallback`: its "
      "`stix_path` is the header's"]),
    ("car/header.yaml", "      stix_type: observed-data\n", "", ["CarRow: `stix_type` is observed-data: every row is one"]),
    # what an action or a word is there
    (PROCESS, "          stix_time: created_time\n", "          stix_time: created\n",
     ["Process: the action create has a `stix_time` that is not a time of a process: created"]),
    ("relationships/rows.yaml", "          stix_value: 100\n", "",
     ["Relationship.confidence: relationship:confidence holds a whole number, and the column does not",
      "RelationshipConfidence: every value has a `stix_value`, or none has"]),
    ("car/objects/socket.yaml", "          ecs_event_type: start\n          stix_value: true\n", "          ecs_event_type: start\n          stix_value: 1\n",
     ["Socket.car_action: network-traffic:extensions.socket-ext.is_listening holds a truth value, and the column does not"]),
    # what the schema cannot say has its own file, and it holds nothing that is not used
    (CONVENTIONS, "  parent_ref: {to: process}\n", "  parent_ref: {to: process}\n  child_refs: {to: process}\n",
     [f"{CONVENTIONS}: `references` has child_refs, which no path follows"]),
    (CONVENTIONS, "roles: [target_guid, ", "roles: [target_guid, gid, ", [f"{CONVENTIONS}: `roles` has gid, which no path starts at"]),
    (CONVENTIONS, "  version: 8", "  version: 9",
     [f"{CONVENTIONS}: the contract is version 9, and the extension's schema is version 8.0.0",
      f"{CONVENTIONS}: version 9 of the contract has no change log, stix/changelog/v9.md"]),
])
def test_a_mistake_is_found_and_named(tmp_path, module, old, new, found):
    assert _broken_copy(tmp_path, module, old, new) == found


def test_a_path_is_read_as_stix_writes_it():
    p = stix_files.parse("process[owning_guid]:image_ref.x_car_path")
    assert (p.type, p.of, p.refs, p.at, p.each) == ("process", "owning_guid", ("image_ref",), ("x_car_path",), False)
    p = stix_files.parse("process:creator_user_ref[uid].account_login")
    assert (p.of, p.refs, p.named, p.at) == (None, ("creator_user_ref",), "uid", ("account_login",))
    assert stix_files.parse("network-traffic:protocols[1]").at == ("protocols", 1)
    assert stix_files.parse("windows-registry-key:values[0].data_type").at == ("values", 0, "data_type")
    p = stix_files.parse("email-message:to_refs[*].value")
    assert p.each and p.refs == ("to_refs",) and p.at == ("value",)
    # a reference at the end is the property itself
    assert stix_files.parse("relationship:source_ref").at == ("source_ref",)
    for text in ("process", "process:", ":pid", "process:image ref.name", "process[*]:pid", "process[0]:pid", "process:pid[uid]"):
        assert stix_files.parse(text) is None, text


def test_the_standard_says_what_a_property_holds():
    std = _model().standard
    assert std.property("process", ("pid",)) == {"kind": "integer"}
    assert std.property("file", ("ctime",)) == {"kind": "timestamp"} == std.property("x-car-inferred-node", ("created",))
    assert std.property("process", ("extensions", "windows-process-ext", "integrity_level")) == {
        "kind": "word", "words": ["low", "medium", "high", "system"]}
    assert std.property("network-traffic", ("extensions", "http-request-ext", "request_header", "Any-Header")) == {"kind": "text"}
    assert std.property("email-message", ("body",)) == {"kind": "text"}       # in one of the two shapes a message has
    assert std.property("file", ("x_car_path",)) == {"kind": "ours"} == std.property("x-car-thread", ("src_tid",))
    assert std.property("process", ("src_tid",)) is None
    assert std.required("network-traffic", "http-request-ext") == ["request_method", "request_value"]


def test_the_exporter_is_given_every_column_of_the_schema():
    """Each column of the header and each field is in the projection where the schema says, or says it has no home."""
    model, doc = _model(), tree.stix_projection()
    assert doc["contract"] == {"name": "car-stix-projection", "version": 8} and list(doc["objects"]) == list(model.objects)

    def columns(spec: dict):
        for field in spec["fields"]:
            yield field["from"]
        for part in spec.get("refs", {}).values():
            yield from columns(part)

    homed = 0
    for obj, spec in doc["objects"].items():
        given = {f["from"] for f in doc["observation"] + spec.get("observation", [])}
        for part in ([spec["own"]] if "own" in spec else []) + list(spec["others"].values()):
            given |= set(columns(part))
        ann = {name: model.annotations(slot) for name, slot in {**{n: model.header_slot(n) for n in model.header},
               **{n: s for n, s in model.cls(obj).attributes.items() if n not in model.header}}.items()}
        native = {name for name, a in ann.items() if "stix_native" in a}
        # `car_action` has a home of its own on two objects, and the header's on every one
        assert given == set(ann) - native, obj
        homed += len(set(model.fields(obj)) - native - set(model.header))
    assert homed == 138 and sum(len(model.fields(o)) for o in model.objects) == 219


def test_the_schemas_types_are_what_the_rows_become():
    ends = {obj: (spec["type"], spec["end"]) for obj, spec in tree.stix_projection()["objects"].items()}
    assert {obj for obj, (_, end) in ends.items() if end == stix_files.OBSERVATION} == {"authentication", "user_session"}
    assert ends["service"] == ("process", "process") and ends["thread"] == ("x-car-thread", "x-car-thread")
    assert build.HEADER_CLASS == "CarRow" and _model().annotations(_model().view.get_class("CarRow"))["stix_type"] == "observed-data"
