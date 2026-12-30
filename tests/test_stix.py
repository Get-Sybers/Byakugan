"""The STIX 2.1 projection of a built tree —
spec-deterministic global ids for content, case-scoped ids for instances, both
relationship classes as labelled SROs, inferred ends flagged, never asserted."""
import json
import os
import pathlib
import re
import subprocess
import sys
import uuid

import golden
import port_sources
from SSOT.utils.stix_export import stix
from SSOT.utils.stix_export.exchange import export as exchange
from engine import derive, enrich, pipeline, store, superset

ROOT = pathlib.Path(__file__).resolve().parent.parent
_H = "H"
_T0 = "2020-01-01T00:00:00Z"
_SHA = "a" * 64
_MD5 = "b" * 32
_ID_RE = re.compile(r"^[a-z0-9-]+--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _proc(guid, ts=_T0, **kw):
    return dict({"car_object": "process", "car_action": "create", "guid": guid,
                 "source_host": _H, "timestamp": ts, "source_artefact": "evtx_sysmon"}, **kw)


def _ev(obj, action, guid, ts=_T0, **kw):
    return dict({"car_object": obj, "car_action": action, "guid": guid,
                 "source_host": _H, "timestamp": ts, "source_artefact": "evtx_sysmon"}, **kw)


def _build(d, events):
    """The materialised tree the pipeline leaves behind: car_<object>.jsonl +
    car_relationships.jsonl/car_inferred.jsonl with both relationship classes."""
    d.mkdir(parents=True, exist_ok=True)
    events = enrich.enrich(events)
    st = store.CarStore()
    st.insert_events(events)
    st.export_jsonl(str(d))
    sup_store = superset.build_from_events(str(d), events)
    derive.derive(events, sup_store, str(d))
    return d


def _bundle(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _of(b, t):
    return [o for o in b["objects"] if o["type"] == t]


# --------------------------------------------------------------------------- #
# ids: content-keyed = spec-deterministic global; instances = case-scoped
# --------------------------------------------------------------------------- #
def test_content_keyed_file_gets_spec_global_id_across_runs_and_cases(tmp_path):
    events = [_proc("P1", image_path=r"C:\a.exe", sha256_hash=_SHA.upper(), md5_hash=_MD5,
                    sid="S-1-5-21-1-2-3-1001", user="alice"),
              _ev("file", "create", "F1", ts="2020-01-01T00:00:01Z", file_path=r"C:\a.exe",
                  sha256_hash=_SHA)]
    a, b = _build(tmp_path / "a", events), _build(tmp_path / "b", events)
    s1 = stix.export(str(a), case="case-one")
    s2 = stix.export(str(b), case="case-two")
    b1, b2 = _bundle(s1["bundle"]), _bundle(s2["bundle"])

    # ONE content file, all the hashes the co-referencing records carried, and
    # the §2.9 id from the preferred hash alone (MD5 before SHA-256) — PURE
    # (contract v6): hashes only, no name, no extensions entry, no x_car_*
    # (name and extensions both contribute to the §2.9 file id)
    expect = "file--" + str(uuid.uuid5(stix.STIX_NS, '{"hashes":{"MD5":"' + _MD5 + '"}}'))
    content = [o for o in _of(b1, "file") if o["id"] == expect]
    assert len(content) == 1
    f = content[0]
    assert f["hashes"] == {"MD5": _MD5, "SHA-256": _SHA} and "name" not in f
    assert "extensions" not in f and not any(k.startswith("x_car_") for k in f)
    # the same content in ANOTHER case (another run) is the same object
    assert [o["id"] for o in _of(b2, "file") if o["id"] == expect] == [expect]
    # the file-at-path instance binds to it and is itself case-scoped
    inst1 = [o for o in _of(b1, "file") if o.get("x_car_path") == r"C:\a.exe"]
    inst2 = [o for o in _of(b2, "file") if o.get("x_car_path") == r"C:\a.exe"]
    assert len(inst1) == len(inst2) == 1
    assert inst1[0]["x_car_content_ref"] == inst2[0]["x_car_content_ref"] == expect
    assert inst1[0]["id"] != inst2[0]["id"]
    # the instance at that path is ONE SCO filled from both rows (the process
    # image and the file event): additive, the MD5 only the process row carried included
    assert inst1[0]["hashes"] == {"MD5": _MD5, "SHA-256": _SHA} and "x_car_conflicts" not in inst1[0]
    # the account by real SID is global too (the SID alone contributes); the process is case-scoped
    expect_u = "user-account--" + str(uuid.uuid5(stix.STIX_NS, '{"user_id":"S-1-5-21-1-2-3-1001"}'))
    ids1, ids2 = {o["id"] for o in b1["objects"]}, {o["id"] for o in b2["objects"]}
    assert expect_u in ids1 and expect_u in ids2
    u = next(o for o in b1["objects"] if o["id"] == expect_u)
    assert u["display_name"] == "alice" and "account_login" not in u
    (p1,), (p2,) = _of(b1, "process"), _of(b2, "process")
    assert p1["id"] != p2["id"] and p1["creator_user_ref"] == expect_u
    assert p1["x_car_entity_id"] == p2["x_car_entity_id"] == "P1"
    # a re-export of the same case is byte-identical
    again = tmp_path / "again.json"
    stix.export(str(a), out_path=str(again), case="case-one")
    assert again.read_bytes() == pathlib.Path(s1["bundle"]).read_bytes()


def test_actor_edge_sro_ends_on_the_global_user_account(tmp_path):
    """A D3 actor edge (user_account sid:<SID> --created--> process) resolves
    its account end to the SAME global user-account SCO the content layer
    mints from that SID — never a second account object."""
    sid = "S-1-5-21-1-2-3-1001"
    b = _bundle(stix.export(str(_build(tmp_path, [
        _proc("P1", sid=sid, user="alice", pid=10)])), case="c")["bundle"])
    (acct,) = [o for o in _of(b, "user-account") if o.get("user_id") == sid]
    (proc,) = _of(b, "process")
    actor = [r for r in _of(b, "relationship")
             if r["x_car_method"] == "actor_sid"]
    assert len(actor) == 1
    r = actor[0]
    assert (r["relationship_type"], r["source_ref"], r["target_ref"]) == (
        "created", acct["id"], proc["id"])
    assert r["x_car_class"] == "derived" and r["x_car_identity_key"] == "sid" \
        and r["x_car_corroborated_by"] == ["P1"]


# --------------------------------------------------------------------------- #
# both relationship classes are SROs, labelled by class + method
# --------------------------------------------------------------------------- #
def test_declared_and_derived_relationships_are_sros_labelled_by_class(tmp_path):
    events = [_proc("P1", image_path=r"C:\a.exe", sha256_hash=_SHA, pid=10),
              _ev("file", "create", "F1", ts="2020-01-01T00:00:01Z", file_path=r"C:\a.exe",
                  sha256_hash=_SHA),
              _ev("module", "load", "M1", ts="2020-01-01T00:00:02Z", owning_guid_native="P1",
                  image_path=r"C:\a.exe", module_path=r"C:\x.dll", pid=10,
                  base_address="0x7ff65be20000")]
    b = _bundle(stix.export(str(_build(tmp_path, events)), case="c")["bundle"])
    rels = _of(b, "relationship")
    by = {(r["x_car_class"], r["relationship_type"], r["x_car_method"]): r for r in rels}
    assert set(by) == {("declared", "executed", "image_path"),     # the cascade: file_path == image_path
                       ("derived", "executed", "shared_hash"),     # derive: the same bytes, 1:1
                       ("declared", "loaded", "native_guid")}      # the cascade: owner by ProcessGuid
    (proc,) = _of(b, "process")
    exe = next(o for o in _of(b, "file") if o.get("x_car_path") == r"C:\a.exe")
    dll = next(o for o in _of(b, "file") if o.get("x_car_path") == r"C:\x.dll")
    declared, derived = by[("declared", "executed", "image_path")], by[("derived", "executed", "shared_hash")]
    for r in (declared, derived):
        assert (r["source_ref"], r["target_ref"]) == (proc["id"], exe["id"])
        assert r["created_by_ref"] == stix.PRODUCER["id"] and "x_car_inferred_end" not in r
    assert declared["id"] != derived["id"]
    assert declared["labels"] == ["car:declared", "car:image_path"] and declared["confidence"] == 50
    assert derived["labels"] == ["car:derived", "car:shared_hash"] and derived["confidence"] == 100
    assert derived["x_car_identity_key"] == "sha256_hash" and derived["x_car_corroborated_by"] == ["P1", "F1"]
    # the edge's association properties reach the SRO verbatim (contract v5):
    # the module-load edge carries where the image sits in the loader
    loaded = by[("declared", "loaded", "native_guid")]
    assert loaded["x_car_properties"] == {"base_address": "0x7ff65be20000"}
    assert (loaded["source_ref"], loaded["target_ref"]) == (proc["id"], dll["id"])
    # an edge with no association evidence carries no x_car_properties at all
    assert "x_car_properties" not in declared and "x_car_properties" not in derived
    loaded = by[("declared", "loaded", "native_guid")]
    assert (loaded["source_ref"], loaded["target_ref"]) == (proc["id"], dll["id"])
    assert loaded["start_time"] == "2020-01-01T00:00:02.000Z" and loaded["confidence"] == 100
    # the spoke's observation references the OWNING process (owning_guid -> process.entity_id)
    obs = next(o for o in _of(b, "observed-data") if o["x_car_object"] == "module")
    assert obs["x_car_process_entity_id"] == "P1" and proc["id"] in obs["object_refs"]
    assert obs["x_car_roles"][proc["id"]] == ["owning_guid"] and obs["x_car_event_id"] == "M1"
    # the cascade's trace rides in native, verbatim — it made no SRO of its own
    fobs = next(o for o in _of(b, "observed-data") if o["x_car_object"] == "file")
    assert fobs["x_car_native"]["executed_as_process_guid"] == "P1"
    assert len(rels) == 3
    # the exchange merges such a bundle through, and counts each relationship in the class it says
    assert exchange.summarise(b)["relationship_classes"] == {"declared": 2, "derived": 1}


# --------------------------------------------------------------------------- #
# an inferred end is a flagged, opinion-style object — never an assertion
# --------------------------------------------------------------------------- #
def test_inferred_end_is_flagged_never_asserted(tmp_path):
    gone = "{GONE-0001}"
    events = [_ev("module", "load", "M1", owning_pid=4242, owning_guid_native=gone,
                  image_path=r"C:\evil.exe", module_path=r"C:\x.dll", pid=4242),
              _proc("P2", ts="2020-01-01T00:00:05Z", ppid=4242, parent_image_path=r"C:\evil.exe",
                    _native={"ParentProcessGuid": gone})]
    b = _bundle(stix.export(str(_build(tmp_path, events)), case="c")["bundle"])
    (n,) = _of(b, "x-car-inferred-node")
    assert n["x_car_inferred"] is True and n["x_car_asserted"] is False
    assert n["x_car_would_be"] == "process" and n["x_car_node_id"] == gone
    assert n["confidence"] == 20 and n["labels"] == ["car:inferred", "car:reconstructed"]
    assert "reconstructed, not evidence" in n["x_car_reason"] and n["x_car_method"] == "native_guid"
    assert n["x_car_properties"]["pid"] == 4242 and n["x_car_properties"]["image_path"] == r"C:\evil.exe"
    assert set(n["x_car_corroborated_by"]) == {"M1", "P2"}
    obs = _of(b, "observed-data")
    assert set(n["x_car_corroborating_refs"]) == {o["id"] for o in obs}
    # never a process SCO, never inside an observation
    assert [p["x_car_entity_id"] for p in _of(b, "process")] == ["P2"]
    assert all(n["id"] not in o["object_refs"] for o in obs)
    # the derived SROs end on the flag and say so
    inf = [r for r in _of(b, "relationship") if r.get("x_car_inferred_end")]
    assert {(r["relationship_type"], r["x_car_inferred_end"], r["x_car_class"], r["x_car_confidence"])
            for r in inf} == {("loaded", "source", "derived", "inferred"),
                              ("created", "source", "derived", "inferred")}
    assert all(r["source_ref"] == n["id"] and r["confidence"] == 20 for r in inf)
    # the spoke's unresolved acting columns stay on its observation: nothing minted from the spoke
    m = next(o for o in obs if o["x_car_object"] == "module")
    assert "x_car_process_entity_id" not in m and m["x_car_fields"]["image_path"] == r"C:\evil.exe"
    # the child names its lost parent as data, not as a parent_ref
    (p2,) = _of(b, "process")
    assert "parent_ref" not in p2 and p2["x_car_parent"] == {"pid": 4242, "image_path": r"C:\evil.exe"}


def test_thread_src_pid_is_consumed_not_duplicated_in_x_car_fields(tmp_path):
    # A thread with no owning_guid: _acting never runs to claim src_pid, so
    # _b_thread must consume the column it homes onto the x-car-thread SCO —
    # otherwise it leaks (duplicates) into the observation's x_car_fields.
    events = [_ev("thread", "create", "T1", src_pid=1234, src_tid=7, tgt_pid=99)]
    b = _bundle(stix.export(str(_build(tmp_path, events)), case="c")["bundle"])
    (t,) = _of(b, "x-car-thread")
    assert t["src_pid"] == 1234
    (obs,) = _of(b, "observed-data")
    # with src_pid (and the other columns) consumed, leftovers is empty and the
    # export prunes x_car_fields entirely; pre-fix it would carry {"src_pid": ...}.
    assert "src_pid" not in obs.get("x_car_fields", {})


# --------------------------------------------------------------------------- #
# the export step: CLI + pipeline flag, on a tiny fixture; bundle integrity
# --------------------------------------------------------------------------- #
def _sysmon(eid, rid, data):
    payload = {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}}
    return {"EventId": eid, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "HOSTA",
            "Provider": "Microsoft-Windows-Sysmon", "EventRecordId": rid,
            "TimeCreated": f"2020-01-01T00:00:0{rid}Z", "Payload": json.dumps(payload)}


def test_export_step_cli_and_pipeline_flag(tmp_path, capsys):
    src = tmp_path / "in"
    src.mkdir()
    recs = [_sysmon(1, 1, {"UtcTime": "2020-01-01 00:00:01.000", "ProcessGuid": "{P-1}", "ProcessId": "100",
                           "Image": r"C:\evil.exe", "CommandLine": "evil.exe /x", "User": r"CORP\alice",
                           "Hashes": "SHA256=" + _SHA + ",MD5=" + _MD5, "ParentProcessGuid": "{LOST}",
                           "ParentProcessId": "4", "ParentImage": r"C:\Windows\explorer.exe"}),
            _sysmon(7, 2, {"UtcTime": "2020-01-01 00:00:02.000", "ProcessGuid": "{P-1}", "ProcessId": "100",
                           "Image": r"C:\evil.exe", "ImageLoaded": r"C:\x.dll", "Hashes": "SHA256=" + _SHA,
                           "Signed": "false"})]
    (src / "Sysmon_EvtxECmd_Output.json").write_text("\n".join(json.dumps(r) for r in recs) + "\n")
    out = tmp_path / "out"
    s = pipeline.process_file(str(src), str(out), derive_pass=True)
    assert s["events"] == 2 and s["inferred_nodes"] == 1

    r = subprocess.run([sys.executable, "-m", "SSOT.utils.stix_export.stix", "export", str(out), "--case", "smoke"],
                       capture_output=True, text=True, check=False, cwd=str(ROOT))
    assert r.returncode == 0, r.stderr
    summary = json.loads(r.stdout)
    assert summary["bundle"] == str(out / "stix_bundle.json") and summary["case"] == "smoke"
    assert summary["relationships_declared"] >= 1 and summary["relationships_derived"] >= 1
    assert summary["by_type"]["observed-data"] == 2 and summary["by_type"]["x-car-inferred-node"] == 1
    b = _bundle(summary["bundle"])
    assert b["type"] == "bundle" and b["objects"][0] == stix.PRODUCER
    ids = [o["id"] for o in b["objects"]]
    assert len(ids) == len(set(ids)) and all(_ID_RE.match(i) for i in ids)
    # every embedded reference resolves inside the bundle; observations never
    # reference an inferred node and always reference something
    known = set(ids)
    for o in b["objects"]:
        for k, v in o.items():
            refs = v if k.endswith("_refs") else [v] if k.endswith("_ref") else []
            assert all(x in known for x in refs), (o["type"], k, v)
        if o["type"] == "observed-data":
            assert o["object_refs"] and not any(x.startswith("x-car-inferred-node--") for x in o["object_refs"])
            assert o["first_observed"].endswith("Z") and o["number_observed"] == 1
    # the process is one SCO filled from both rows; its image binds to the global content file
    (p,) = _of(b, "process")
    assert p["pid"] == 100 and p["command_line"] == "evil.exe /x"
    image = next(o for o in b["objects"] if o["id"] == p["image_ref"])
    assert image["x_car_content_ref"] == "file--" + str(uuid.uuid5(stix.STIX_NS, '{"hashes":{"MD5":"' + _MD5 + '"}}'))
    # the same export as a pipeline step
    rc = pipeline.main(["--in", str(src), "--out", str(tmp_path / "out2"), "--derive", "--stix"])
    ps = json.loads(capsys.readouterr().out)
    assert rc == 0 and ps["stix"]["bundle"] == str(tmp_path / "out2" / "stix_bundle.json")
    assert os.path.isfile(ps["stix"]["bundle"]) and ps["stix"]["case"] == "out2"


# --------------------------------------------------------------------------- #
# A9: nothing is keyed off a row's position; a guid-less row has no observation
# --------------------------------------------------------------------------- #
def test_a9_a_guid_less_row_yields_its_scos_and_no_observation():
    """A row with no guid (a malformed record — spindle.problems leaves
    no mapped row guid-less) keeps its content- and path-keyed SCOs, mints no
    row-keyed SCO, no x-car-record and no observed-data, and is counted; the
    ids never depend on the rows' order in the export."""
    from collections import Counter
    events = [_ev("file", "create", None, file_path=r"C:\a.exe", sha256_hash=_SHA,
                  owner_uid="S-1-5-21-1-2-3-1001"),
              _ev("flow", "message", None, src_ip="10.0.0.1", dest_ip="10.0.0.2", src_port=1, dest_port=2),
              _ev("process", "create", None, pid=7, image_path=r"C:\b.exe"),
              _ev("registry", "key_edit", None, user="alice"),
              _proc("P1", image_path=r"C:\a.exe")]
    bundle, summary = stix.project(events, case="c")
    types = Counter(o["type"] for o in bundle["objects"])
    assert summary["rows"] == 5 and summary["observations_skipped_no_identity"] == 4
    assert types["observed-data"] == 1 and "x-car-record" not in types
    assert "network-traffic" not in types and "windows-registry-key" not in types   # row-keyed: not minted
    (proc,) = _of(bundle, "process")                                              # only P1's
    assert proc["x_car_entity_id"] == "P1"
    paths = {o.get("x_car_path") for o in _of(bundle, "file")}
    assert {r"C:\a.exe", r"C:\b.exe"} <= paths                                   # path-keyed SCOs stand
    assert any(o.get("hashes") and not any(k.startswith("x_car_") for k in o)
               for o in _of(bundle, "file"))                                     # the PURE content file stands
    assert {o["value"] for o in _of(bundle, "ipv4-addr")} == {"10.0.0.1", "10.0.0.2"}
    assert any(o.get("user_id") == "S-1-5-21-1-2-3-1001" for o in _of(bundle, "user-account"))
    # a per-host account instance is keyed by its name, not the row: it stands too
    assert any(o.get("account_login") == "alice" for o in _of(bundle, "user-account"))
    ids = [o["id"] for o in bundle["objects"]]
    assert len(ids) == len(set(ids)) and all(_ID_RE.match(i) for i in ids)
    # every reference resolves: nothing points at an object that was not minted
    known = set(ids)
    for o in bundle["objects"]:
        for k, v in o.items():
            refs = v if k.endswith("_refs") else [v] if k.endswith("_ref") else []
            assert all(x in known for x in refs), (o["type"], k, v)
    # the export is order-free: no id depends on a row's position
    shuffled = [events[4], events[2], events[0], events[3], events[1]]
    bundle2, _ = stix.project(shuffled, case="c")
    assert {o["id"] for o in bundle["objects"]} == {o["id"] for o in bundle2["objects"]}
    assert "row{" not in (ROOT / "SSOT" / "utils" / "stix_export" / "stix.py").read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# contract v6: the evidence extension and the airway-referenced catalogue
# --------------------------------------------------------------------------- #
def test_v6_evidence_extension_rides_the_bundle_and_every_carrier():
    events = [_proc("P1", image_path=r"C:\a.exe"),
              _ev("file", "create", "F1", ts="2020-01-01T00:00:01Z", file_path=r"C:\a.exe")]
    bundle, _ = stix.project(events, case="c")
    objs = bundle["objects"]
    defs = [o for o in objs if o["type"] == "extension-definition"]
    assert [d["id"] for d in defs] == [stix.EVIDENCE_EXTENSION_ID]
    d = defs[0]
    assert d["created_by_ref"] == stix.PRODUCER["id"]
    assert set(d["extension_types"]) == {"toplevel-property-extension", "new-sco", "new-sdo"}
    assert d["schema"].startswith("https://raw.githubusercontent.com/Get-Sybers/Byakugan/")   # v7: the raw host serves the schema
    assert d["description"] and d["external_references"]                    # BP §9 completeness
    declared = set(d["extension_properties"])
    for o in objs:
        xs = {k for k in o if k.startswith("x_car_")}
        assert xs <= declared                        # the closed, generated property list
        if o["type"].startswith("x-car-"):
            assert o["extensions"][stix.EVIDENCE_EXTENSION_ID]["extension_type"] in ("new-sco", "new-sdo")
        elif xs:
            assert o["extensions"][stix.EVIDENCE_EXTENSION_ID]["extension_type"] == "toplevel-property-extension"
    # the producer identity carries contact information (BP §3.4)
    prod = next(o for o in objs if o["id"] == stix.PRODUCER["id"])
    assert prod["contact_information"].startswith("https://github.com/Get-Sybers/")


def test_v6_behaviour_catalogue_references_mitre_attack_patterns():
    class _Cov:
        technique, subtechniques, tactics = "T1059", ["T1059.001"], ["TA0002"]

    class _An:
        id, title, runnable, pseudocode = "CAR-2013-01-002", "a title", True, "search Process:Create"
        car_object, car_action = "process", "create"
        coverage = [_Cov()]

    cat = stix.behaviour_catalogue([_An()])
    ind = cat["indicators"]["CAR-2013-01-002"]
    # catalogue-keyed (never the §2.9 SCO namespace), versioned from the corpus pin
    assert ind["id"] == stix.catalogue_id("indicator", "CAR-2013-01-002")
    from SSOT.utils.stix_export.exchange.attack_index import load_attack_index
    assert ind["modified"] == stix.catalogue_modified(load_attack_index())
    assert ind["created"] == stix.EPOCH
    assert ind["indicator_types"] == ["malicious-activity"]
    assert {p["phase_name"] for p in ind["kill_chain_phases"]} >= {"execution"}
    # techniques resolve through the pinned index to MITRE's authoritative ids
    resolved = dict(cat["covers"]["CAR-2013-01-002"])
    assert set(resolved) == {"T1059", "T1059.001"}
    assert all(v and v.startswith("attack-pattern--") for v in resolved.values())


# --------------------------------------------------------------------------- #
# what no property of STIX takes is on the observation, as the row has it
# --------------------------------------------------------------------------- #
def _fields_left(row: dict) -> dict:
    bundle, _ = stix.project([row], case="c")
    (obs,) = _of(bundle, "observed-data")
    return obs.get("x_car_fields", {})


def test_a_header_column_without_a_home_is_kept():
    """The volume, the network card and the USB device that tie rows to each other."""
    keys = {"volume_guid": "09931f21-0000-4000-8000-0123456789ab", "mac_address": "00:11:22:33:44:55", "device_serial": "AA0102"}
    assert _fields_left(_ev("file", "read", "F1", file_path=r"C:\a.txt", **keys)) == keys


def test_a_value_is_kept_when_its_object_cannot_be_made():
    # a process known by no path, name or hash has no image for the signer to be on
    assert _fields_left(_proc("P1", pid=7, signer="FooCorp", signature_valid=True)) == {"signer": "FooCorp", "signature_valid": True}
    assert _fields_left(_proc("P1", pid=7, signer="FooCorp", image_path=r"C:\a.exe")) == {}
    # and nothing says which process an access was to
    assert _fields_left(_proc("P1", car_action="access", target_pid=9, target_name="b.exe")) == {"target_pid": 9, "target_name": "b.exe"}


def test_a_word_that_is_not_the_standards_is_kept():
    unix = _ev("socket", "listen", "S1", family="AF_UNIX", local_address="10.0.0.1")
    bundle, _ = stix.project([unix], case="c")
    (traffic,), (obs,) = _of(bundle, "network-traffic"), _of(bundle, "observed-data")
    assert "socket-ext" not in traffic["extensions"] and obs["x_car_fields"] == {"family": "AF_UNIX"}
    bundle, _ = stix.project([dict(unix, family="af_inet")], case="c")
    (traffic,) = _of(bundle, "network-traffic")
    assert traffic["extensions"]["socket-ext"] == {"address_family": "AF_INET", "is_listening": True}


def test_the_bundles_are_the_recorded_ones(tmp_path):
    """Of the real sources, and of what they do not have: a process that opens another, a service, an e-mail, and an
    end of a relationship that nothing else names."""
    trees = {build.name: build.car_dir for build in port_sources.builds(tmp_path, derive_pass=True)}
    trees["written by hand"] = str(_build(tmp_path / "by-hand", [
        _proc("P1", image_path=r"C:\a.exe", pid=10, user="alice", sid="S-1-5-21-1-2-3-1001"),
        _ev("process", "access", "P1", target_guid="P2", target_pid=20, access_level="0x1410"),
        _ev("file", "create", "F1", owning_guid="P1", file_path=r"C:\b.txt", file_name="b.txt", sha256_hash=_SHA),
        _ev("service", "create", "S1", name="svc", image_path=r"C:\svc.exe", command_line="svc -k"),
        _ev("email", "deliver", "E1", to=["b@example.com"], subject="hello", **{"from": "A <a@example.com>"})]))
    with open(os.path.join(trees["written by hand"], "car_relationships.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"source_host": _H, "relationship": "created", "class": "derived", "confidence": "heuristic", "method": "by hand",
                             "source_object": "process", "source_guid": "P9", "target_object": "process", "target_guid": "P1",
                             "inferred_end": "source", "identity_key": "guid", "corroborated_by": ["P1"], "timestamp": _T0}) + "\n")
    kinds = set()
    for name, tree in trees.items():
        bundle = _bundle(stix.export(tree, case="golden")["bundle"])
        golden.check("stix", name, golden.bundle(bundle))
        kinds |= {o["type"] for o in bundle["objects"]}
    assert kinds >= {"observed-data", "relationship", "sighting", "indicator", "process", "file", "directory", "user-account", "network-traffic",
                     "ipv4-addr", "domain-name", "url", "email-message", "email-addr", "windows-registry-key",
                     "x-car-inferred-node", "x-car-record", "x-car-thread"}


def test_a_bundles_bytes_do_not_follow_the_order_of_the_columns(tmp_path):
    tree = _build(tmp_path, [_proc("P1", image_path=r"C:\a.exe", pid=10, command_line="a", user="alice")])
    first = pathlib.Path(stix.export(str(tree), case="c")["bundle"]).read_bytes()
    rows = tree / "car_process.jsonl"
    row = json.loads(rows.read_text())
    rows.write_text(json.dumps(dict(reversed(row.items()))) + "\n")
    assert list(json.loads(rows.read_text())) != list(row)
    assert pathlib.Path(stix.export(str(tree), case="c")["bundle"]).read_bytes() == first
