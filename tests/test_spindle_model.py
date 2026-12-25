"""The identity registry (SSOT/model/spindle/spindle.yml): the rules that say which
fields identify a row that comes without an id of its own.

Three things hold it. The build holds the file to the schema and to the model, and
makes each guid in it again; the maps, in Go, have to fit it; and the rows that the
engine writes have to be what it says. Here is a broken copy for each rule of the
first two, and the third on rows of every kind and on a whole build.
"""
import json
import pathlib
import subprocess
import sys
import uuid

import pytest

from SSOT.utils.generator import identity_files, ids, mappings, sources_model, spindle
from engine import pipeline
from go_engine import go_normalize
from spindle_rows import validate_record
from test_schema import _broken_copy, _model

ROOT = pathlib.Path(__file__).resolve().parent.parent
_TS = "2020-09-16T13:14:30.462820Z"


def _wrap(parser, record, ts=_TS, record_id=7):
    row = {"SourceImage": "M57-JO.jsonl", "RecordId": record_id, "Parser": parser,
           "Record": dict(record, parser=parser)}
    if ts:
        row["Timestamp"] = ts
    return row


_ROWS = {  # one real-shaped record per artefact family (values from the sibling fixtures)
    "l2t_mft": ("mft", {"data_type": "fs:stat:ntfs", "display_name": "NTFS:\\$MFT", "filename": "\\$MFT",
                        "name": "notes.txt", "file_reference": 843, "image_hostname": "M57-JO",
                        "timestamp_desc": "Creation Time"}),
    "l2t_usnjrnl": ("usnjrnl", {"data_type": "fs:ntfs:usn_change", "filename": "a.tmp",
                                "image_hostname": "M57-JO", "file_reference": 281474976727294,
                                "update_reason_flags": 0x100, "update_sequence_number": 1048576,
                                "timestamp_desc": "Metadata Modification Time"}),
    "plaso_exec_prefetch": ("prefetch", {"data_type": "windows:prefetch:execution",
                                         "display_name": "NTFS:\\WINDOWS\\Prefetch\\SVCHOST.EXE-3530F672.pf",
                                         "executable": "SVCHOST.EXE", "image_hostname": "M57-JO",
                                         "prefetch_hash": 892401266}),
    "plaso_registry": ("winreg/winreg_default", {"data_type": "windows:registry:key_value",
                                                 "display_name": "NTFS:\\WINDOWS\\system32\\config\\software",
                                                 "key_path": "HKEY_LOCAL_MACHINE\\Software\\X",
                                                 "image_hostname": "M57-JO"}),
    "l2t_utmp": ("utmp", {"data_type": "linux:utmp:event", "hostname": "localhost", "image_hostname": "",
                          "ip_address": "0.0.0.0", "login_type": 7, "pid": 3401, "terminal": "tty7",
                          "username": "logserv"}),
    "l2t_msiecf": ("msiecf", {"data_type": "msiecf:url", "timestamp_desc": "Last Visited Time",
                              "url": "Visited: Administrator@http://windowsupdate.microsoft.com/x",
                              "image_hostname": "M57-JO", "display_name": "NTFS:\\...\\index.dat"}),
    "l2t_srum": ("esedb/srum", {"data_type": "windows:srum:network_usage", "application": "DiagTrack",
                                "bytes_received": 1, "bytes_sent": 2, "user_identifier": "S-1-5-21-1-2-3-1001",
                                "interface_luid": 19985273102270464}),
}


# --------------------------------------------------------------------------- #
# the file: held to the schema, to the model and to the recipe
# --------------------------------------------------------------------------- #
REGISTRY, SPACES, ACCOUNTS = "spindle/spindle.yml", "spindle/namespaces.yml", "spindle/accounts.yml"
_MFT_GUID = "068d2085-7fa8-5c23-b8a0-708ad624c773"


def test_the_files_keep_to_their_shape_and_to_the_recipe():
    assert identity_files.problems(_model().identity, _model(), str(ROOT)) == []


@pytest.mark.parametrize(("module", "old", "new", "found"), [
    # the shape: LinkML's own validator
    (REGISTRY, "    kind: record\n    version: 1\n    identity: {usn:", "    kind: row\n    version: 1\n    identity: {usn:",
     "'row' is not one of ['record', 'entity'] in /identities/l2t_usnjrnl/kind"),
    (REGISTRY, "    version: 1\n    identity: {usn:", "    version: one\n    identity: {usn:",
     "'one' is not of type 'integer' in /identities/l2t_usnjrnl/version"),
    (REGISTRY, "      source: synthetic          # no real mft row", "      source: guess          # no real mft row",
     "'guess' is not one of ['real', 'synthetic'] in /identities/l2t_mft/golden/source"),
    (REGISTRY, "    form: {fields: [Computer, Channel, EventRecordId]}\n", "",
     "'form' is a required property in /external/evtx_record"),
    (REGISTRY, "      tools, runs and sources: path + content hash; no stamp\n", "", "'' does not match '\\\\S' in /identities/plaso_pecoff/stable_across"),
    # the names: what a shape cannot say
    (REGISTRY, "  l2t_filestat:\n    object: file\n    kind: entity\n    version: 1\n    identity: {file_path: file_path,",
     "  l2t_filestat:\n    object: file\n    kind: entity\n    version: 1\n    identity: {file_path: file_pth,",
     "spindle.yml: l2t_filestat: file_pth is not a field of file"),
    (REGISTRY, "  l2t_mft:\n    object: file\n", "  l2t_mft:\n    object: fil\n", "spindle.yml: l2t_mft: fil is not an object"),
    (REGISTRY, "      values: {usn: '1048576', file_reference:", "      values: {us: '1048576', file_reference:",
     "spindle.yml: l2t_usnjrnl: the sample has file_reference, us; the guid is made of file_reference, usn"),
    (REGISTRY, "      values: {usn: '1048576', file_reference:", "      values: {usn: '', file_reference:",
     "spindle.yml: l2t_usnjrnl: a value of the sample is blank"),
    (REGISTRY, "    form: {field: fingerprint}\n", "    form: {field: fingerprint, fields: [fuid]}\n",
     "spindle.yml: external zeek_cert_fp: a form is one of field, fields, marker and form"),
    (REGISTRY, "      guid: process-WIN-1M3263ACE5D-Security-2623\n", "      guid: process-WIN-1M3263ACE5D-Security-2624\n",
     "spindle.yml: external evtx_record: the sample gives process-WIN-1M3263ACE5D-Security-2623, and"),
    # the namespaces: they never change
    (SPACES, "    uuid: afab0259-176f-58d2-9e88-8f508fb46232\n", "    uuid: afab0259-176f-58d2-9e88-8f508fb46233\n",
     "namespaces.yml: SPINDLE_NS: its parent and its seed give afab0259-176f-58d2-9e88-8f508fb46232. A namespace never changes"),
    (SPACES, "    seed: catalogue\n", "", "namespaces.yml: CATALOGUE_NS: a `parent` and a `seed` go together"),
    (SPACES, "    parent: CAR_NS\n    seed: catalogue\n", "    parent: CAR\n    seed: catalogue\n",
     "namespaces.yml: CATALOGUE_NS: CAR is not a namespace"),
    # the accounts: one way to write one means one
    (ACCOUNTS, "    read_as: [LOCAL SERVICE, LOCALSERVICE]\n", "    read_as: [LOCAL SERVICE, LOCALSYSTEM]\n",
     "accounts.yml: LOCALSYSTEM is the `read_as` of two accounts"),
    (ACCOUNTS, "  S-1-1-0: {name: EVERYONE,", "  S-1-1-0: {name: GUESTS,", "accounts.yml: GUESTS is the `name` of two accounts"),
    (ACCOUNTS, "  S-1-1-0: {name: EVERYONE,", "  S-1-1-X: {name: EVERYONE,", "accounts.yml: S-1-1-X is not a SID"),
    (ACCOUNTS, "    name: LOCAL SERVICE\n", "    name: Local Service\n", "'Local Service' does not match '^[A-Z][A-Z ]*$' in /accounts/S-1-5-19/name"),
], ids=lambda v: None)
def test_the_build_says_which_identity_is_wrong(tmp_path, module, old, new, found):
    problems = _broken_copy(tmp_path, module, old, new)
    assert problems and found in problems[0], problems


def test_a_guid_moves_only_with_the_version_of_its_entry(tmp_path):
    """The change protocol. Stores hold rows with the guid an entry gives today, so
    another way to identify a row needs another version. What is written beside the
    sample, and what the engine has, make sure that nobody does it unseen."""
    def changed(n: int, *pairs: tuple[str, str]) -> list[str]:
        folder = tmp_path / str(n)
        folder.mkdir()
        return _broken_copy(folder, REGISTRY, *pairs)
    sample = "values: {file_reference: '843', event_time: '2020-09-16T13:14:30.462820Z'}"
    other = sample.replace("843", "844")
    by_hand = str(ids.mint("file", {"file_reference": "844", "event_time": _TS}, 1)[0])
    raised = str(ids.mint("file", {"file_reference": "844", "event_time": _TS}, 2)[0])
    # changed, and the guid beside it is the old one
    assert [p for p in changed(1, (sample, other)) if f"the sample gives {by_hand}, and {_MFT_GUID} is written" in p]
    # changed with its guid, and the version is still the same: the engine's copy tells
    [problem] = changed(2, (sample, other), (_MFT_GUID, by_hand))
    assert "l2t_mft: the guid of its sample changes, and its version is still 1. Raise `version`" in problem
    # changed with its guid and its version: that is how it is done
    entry = "    kind: record\n    version: 1\n    identity: {file_reference: native.file_reference, event_time: timestamp}\n"
    assert changed(3, (sample, other), (_MFT_GUID, raised), (entry, entry.replace("version: 1", "version: 2"))) == []


def test_the_engine_gives_real_rows_the_guids_in_the_registry():
    want = {name: e["golden"]["guid"] for name, e in spindle.identities().items()}
    usn = go_normalize("l2t_usnjrnl", _wrap(*_ROWS["l2t_usnjrnl"]))
    assert usn["guid"] == want["l2t_usnjrnl"]
    pf = go_normalize("plaso_exec_prefetch", _wrap("prefetch", _ROWS["plaso_exec_prefetch"][1], ts="2009-11-20T09:31:29.671875Z"))
    assert pf["guid"] == want["plaso_exec_prefetch"]
    fs = go_normalize("l2t_filestat", _wrap("filestat", {
        "data_type": "fs:stat", "display_name": "NTFS:\\Program Files\\app\\FPEXT.MSG",
        "filename": "\\Program Files\\app\\FPEXT.MSG", "image_hostname": "M57-JO",
        "timestamp_desc": "Content Modification Time"}))
    assert fs["guid"] == want["l2t_filestat"]
    # without what identifies it, a row has its place in its source
    pos = go_normalize("l2t_mft", _wrap("mft", {k: v for k, v in _ROWS["l2t_mft"][1].items() if k != "file_reference"}, record_id=42))
    assert pos["guid"] == spindle.registry()["positional"]["golden"]["guid"]
    # and a log's own record has the id the log gave it
    ev = go_normalize("evtx_process", {
        "EventId": 4688, "Channel": "Security", "Computer": "WIN-1M3263ACE5D", "EventRecordId": 2623,
        "TimeCreated": "2018-03-27T12:11:42Z",
        "Payload": json.dumps({"EventData": {"Data": [{"@Name": "NewProcessName", "#text": r"C:\smss.exe"},
                                                      {"@Name": "NewProcessId", "#text": "0x174"}]}})})
    assert ev["guid"] == spindle.externals()["evtx_record"]["golden"]["guid"]


def test_an_account_has_one_name_whatever_the_source_wrote():
    """By a map, for each way the list has; and by the enrichment, for a row that has
    only the SID or another text. Any other name is evidence, and stays."""
    from engine import enrich
    accounts = _model().identity.accounts
    def named(user, **fields) -> str | None:
        [row] = enrich.enrich([{"car_object": "service", "car_action": "start", "guid": "S1", "source_host": "H", "timestamp": "2020-01-01T00:00:00Z",
                                "user": user, "_native": {}, **fields}])
        return row.get("user")
    for sid, account in accounts.items():
        service = bool(account.get("service"))
        assert named(None, uid=sid) == (account["name"] if service else None), sid
        for text in account.get("read_as", ()):
            assert named(text.title(), uid=sid) == (account["name"] if service else text.title()), text
        assert named("CORP\\alice", uid=sid) == "CORP\\alice"
    assert set(identity_files._canon_user(accounts)["wellknown_names"].values()) <= {a["name"] for a in accounts.values()}


def test_a_key_is_written_in_the_order_of_its_entry():
    for name, (parser, rec) in _ROWS.items():
        ev = go_normalize(name, _wrap(parser, rec))
        key = ev["_native"]["spindle_key"]
        [entry] = [e for n, e in spindle.identities().items() if n.split("/")[0] == name and list(e["identity"]) == list(key)[2:]]
        assert list(key)[:2] == ["_obj", "_v"] and (key["_obj"], key["_v"]) == (ev["car_object"], entry["version"])


# --------------------------------------------------------------------------- #
# the maps: they and the registry fit together
# --------------------------------------------------------------------------- #
def test_the_registry_and_the_maps_fit_together():
    assert spindle.problems() == []
    proc = subprocess.run([sys.executable, "-m", "SSOT.utils.generator.spindle"], capture_output=True, text=True, check=False, cwd=str(ROOT))
    assert proc.returncode == 0 and proc.stdout.startswith("OK: 28 identities and 29 external forms"), proc.stdout + proc.stderr


def test_every_plaso_map_mints_from_the_registry_and_no_evtx_map_does():
    plaso = {k for k, d in sources_model.DERIVATIONS.items() if d.tool == sources_model.PLASO_TOOL}
    named = set()
    for key in plaso:
        for leaf in sources_model._leaves(mappings.MAPPINGS[key]):   # noqa: SLF001
            name = leaf["guid"]["spindle"]
            assert name == key or name.startswith(key + "/"), (key, name)
            assert spindle.entry(name)["object"] == leaf["object"]
            named.add(name)
    assert named == set(spindle.identities())                      # no unused entry, no unnamed leaf
    for key in pipeline.EVTX_MAPS:
        for leaf in sources_model._leaves(mappings.MAPPINGS[key]):   # noqa: SLF001
            assert "spindle" not in (leaf.get("guid") or {}), key


def test_the_check_says_what_does_not_fit(monkeypatch):
    registry = json.loads(json.dumps(spindle.registry()))
    entries, external = registry["identities"], registry["external"]
    entries["l2t_mft"]["object"] = "registry"
    entries["l2t_usnjrnl"]["identity"]["usn"] = "native.no_such_key"
    entries["nobody_names_me"] = entries["l2t_text"]
    del entries["l2t_lnk"], external["zeek_fuid"]
    external["nobody_has_me"] = dict(external["jlecmd_entry"], form={"field": "Nope"})
    external["memory_proc_offset"]["form"] = {"form": "eprocess-{hex}"}
    monkeypatch.setattr(spindle, "registry", lambda: registry)
    problems = "\n".join(spindle.problems())
    for found in ("l2t_mft is for registry, and the map makes a file",
                  "l2t_usnjrnl reads native.no_such_key for its usn, which the map does not emit",
                  "nobody_names_me: no map names this identity",
                  "l2t_lnk is not an identity of the registry",
                  "zeek_files[zeek_is_file]: its guid {'fields': ['fuid']} has 0 of the registry's external forms, not one",
                  "external nobody_has_me: no map has a guid of this form",
                  "external memory_proc_offset: no map has a guid of this form"):
        assert found in problems, problems


def test_no_mapped_row_is_without_a_guid(monkeypatch):
    leaf = sources_model._leaves(mappings.MAPPINGS["zeek_conn"])[0]    # noqa: SLF001
    monkeypatch.setitem(leaf, "guid", {"none": True})
    assert any(p.startswith("zeek_conn") and "no row is without one" in p for p in spindle.problems())


# --------------------------------------------------------------------------- #
# the rows: what the engine writes is what the registry says
# --------------------------------------------------------------------------- #
def test_a_minted_row_is_what_the_registry_says_and_tampering_is_caught():
    for name, (parser, rec) in _ROWS.items():
        ev = go_normalize(name, _wrap(parser, rec))
        assert validate_record(ev) == [], name
        # the stored form (native, not _native) validates the same way
        stored = dict(ev, native=ev["_native"])
        del stored["_native"]
        assert validate_record(stored) == [], name
    ev = go_normalize("l2t_mft", _wrap(*_ROWS["l2t_mft"]))
    # a positional row validates too
    pos = go_normalize("l2t_mft", _wrap("mft", {k: v for k, v in _ROWS["l2t_mft"][1].items()
                                                       if k != "file_reference"}))
    assert pos["_native"]["spindle_scope"] == "positional" and validate_record(pos) == []
    # tampering: a non-v5 guid, a foreign v5 guid, a wrong scope, a key naming no entry, a wrong object
    assert any("version-5" in p for p in validate_record(dict(ev, guid=str(uuid.uuid4()))))
    foreign = ids.mint("file", {"file_reference": "844", "event_time": _TS}, 1)[0]
    assert any("re-mint" in p for p in validate_record(dict(ev, guid=foreign)))
    nat = dict(ev["_native"], spindle_scope="artefact")
    assert any("spindle_scope" in p for p in validate_record(dict(ev, _native=nat)))
    nat = dict(ev["_native"], spindle_key={"_obj": "file", "_v": 1, "something_else": "1"})
    problems = validate_record(dict(ev, _native=nat))
    assert any("match no registry entry" in p for p in problems) and any("re-mint" in p for p in problems)
    assert any("!= car_object" in p for p in validate_record(dict(ev, car_object="registry")))
    # a key at another identity-key version than the entry's: neither re-mints nor matches
    nat = dict(ev["_native"], spindle_key=dict(ev["_native"]["spindle_key"], _v=2))
    problems = validate_record(dict(ev, _native=nat))
    assert any("re-mint" in p for p in problems) and any("version 2" in p for p in problems)
    nat = dict(ev["_native"], spindle_key={k: v for k, v in ev["_native"]["spindle_key"].items() if k != "_v"})
    assert any("_v: missing" in p for p in validate_record(dict(ev, _native=nat)))
    # the provenance outside the key is part of the shape: every minted row carries it
    assert ev["_native"]["spindle_ref"] == {"SourceImage": "M57-JO.jsonl", "RecordId": 7}
    nat = {k: v for k, v in ev["_native"].items() if k != "spindle_ref"}
    assert any("spindle_ref: missing" in p for p in validate_record(dict(ev, _native=nat)))
    # a row that never had a minted identity (Sysmon) is not a spindle
    assert validate_record({"car_object": "process", "guid": "{x}", "_native": {}})


def _raw_l2t(rec, parser, ts_us=1600262070462820):
    return json.dumps(dict(rec, parser=parser, timestamp=ts_us))


def test_every_minted_row_of_a_full_pipeline_run_remints_from_its_own_key(tmp_path):
    """The invariant over a REAL run — a raw l2t container split, routed,
    normalized, enriched, materialised — read back from the JSONL tree: every
    row carrying native.spindle_key re-mints to its guid (ids.guid_of == the
    one seam), validates as a spindle, and every other row (Sysmon) keeps its
    raw guid."""
    from engine import derive, pipeline
    src = tmp_path / "in"
    src.mkdir()
    rows = [_raw_l2t(_ROWS["l2t_usnjrnl"][1], "usnjrnl"),
            _raw_l2t(_ROWS["l2t_usnjrnl"][1], "usnjrnl"),                   # a duplicate line
            _raw_l2t(_ROWS["l2t_mft"][1], "mft"),
            _raw_l2t(dict(_ROWS["l2t_mft"][1], name=None), "mft"),           # the $FN twin, same time
            _raw_l2t(_ROWS["plaso_exec_prefetch"][1], "prefetch"),
            _raw_l2t(_ROWS["plaso_registry"][1], "winreg/winreg_default"),
            _raw_l2t(_ROWS["l2t_msiecf"][1], "msiecf"),
            _raw_l2t(_ROWS["l2t_utmp"][1], "utmp"),
            _raw_l2t({"data_type": "pe_coff:file", "display_name": "NTFS:\\Windows\\System32\\evil.dll",
                      "image_hostname": "M57-JO", "sha256_hash": "b5de10a0" + "0" * 56,
                      "timestamp_desc": "Creation Time"}, "pe"),
            _raw_l2t({"data_type": "pe_coff:file", "display_name": "NTFS:\\Windows\\System32\\evil.dll",
                      "image_hostname": "M57-JO", "sha256_hash": "b5de10a0" + "0" * 56,
                      "timestamp_desc": "Content Modification Time"}, "pe", 1600262070462821),
            _raw_l2t(dict(_ROWS["l2t_mft"][1], file_reference=None), "mft")]   # -> positional
    (src / "image.jsonl").write_text("\n".join(rows) + "\n", encoding="utf-8")
    (src / "Sysmon_EvtxECmd_Output.json").write_text(json.dumps({
        "EventId": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "M57-JO",
        "Provider": "Microsoft-Windows-Sysmon", "EventRecordId": 7, "TimeCreated": "2020-09-16T13:00:00Z",
        "Payload": json.dumps({"EventData": {"Data": [{"@Name": "ProcessGuid", "#text": "{P-1}"},
                                                      {"@Name": "ProcessId", "#text": "100"},
                                                      {"@Name": "Image", "#text": r"C:\a.exe"}]}})}) + "\n",
        encoding="utf-8")
    s = pipeline.process_file(str(src), str(tmp_path / "out"))
    events = derive.load_events(str(tmp_path / "out"))
    assert s["events"] == len(events) >= 8
    minted = [e for e in events if "spindle_key" in e["_native"]]
    assert len(minted) >= 7 and all(e["guid"] for e in events)
    for ev in minted:
        assert ev["guid"] == ids.guid_of(ev["_native"]["spindle_key"]), ev["source_artefact"]
        assert validate_record(ev) == [], ev["source_artefact"]
        assert ev["_native"]["spindle_ref"]["SourceImage"] == "image.jsonl"        # provenance, outside the key
    assert {e["_native"]["spindle_scope"] for e in minted} == {"intrinsic", "positional"}
    # the duplicate usnjrnl line, the $SI/$FN mft twins and the two PE stamp rows
    # FOLDED additively, each counting its contributors
    folded = {e["source_artefact"]: e["_native"] for e in minted if "contributions" in e["_native"]}
    assert set(folded) == {"l2t_usnjrnl", "l2t_mft", "plaso_pecoff"}
    assert folded["l2t_mft"]["contributions"] == 2
    assert folded["l2t_usnjrnl"]["contributions"] == 2 and \
        [c["spindle_ref"]["RecordId"] for c in folded["l2t_usnjrnl"]["contributed_by"]] == [1, 2]
    assert folded["plaso_pecoff"]["contributions"] == 2 and "compile_time" in folded["plaso_pecoff"] \
        and "pe_table_time" in folded["plaso_pecoff"]
    sysmon = [e for e in events if "spindle_key" not in e["_native"]]
    assert [e["guid"] for e in sysmon] == ["{P-1}"] and "spindle_ref" not in sysmon[0]["_native"]
