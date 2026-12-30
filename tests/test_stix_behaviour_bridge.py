"""Unit tests for the behaviour-sightings bridge (detections -> CAR entities ->
STIX Sightings of ATT&CK attack-patterns over spindle-identified observed-data).

No network, no docker: a synthetic materialised CAR source directory
(``car_<object>.jsonl``, the engine's per-object schema) and hand-written lane
output exercise the join and the emitted object graph. The shape under test:
the sighting sights the ATT&CK attack-pattern (MITRE's own id, referenced not
shipped), its observed-data is keyed on the matched CAR row's spindle ``guid``
(so two detectors on one entity share the observation), the observed host is a
where-sighted identity, and the bundle validates clean with ATT&CK ids as the
permitted non-local references.
"""
import json
import os
import uuid

import pytest

import golden
from SSOT.utils import tree
from SSOT.utils.stix_export import stix
from SSOT.utils.stix_export.exchange import attack_index, behaviour, export, objects

# Real techniques that resolve in the committed ATT&CK index.
T_SCAN = "T1046"        # Network Service Discovery — the masscan-style suricata alert
T_EXEC = "T1059"        # Command and Scripting Interpreter — the DOSfuscated cmd hayabusa alert

FLOW_GUID = "flow-guid-0001"
PROC_GUID = "{11111111-2222-3333-4444-555555555555}"
C2_IP = "100.101.0.42"
C2_FQDN = "scoring-c2.berylia.org"
HOST = "DESKTOP-M913391"
WHEN = "2024-01-19T05:34:22.833000Z"


def _write_jsonl(path, rows):
    with open(path, "w") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


def _write_car_dir(root):
    """One source's materialised CAR directory — the JSONL files ``add_store``
    reads (the engine's per-object schema), standing in for a real Byakugan
    build's output tree."""
    root.mkdir(parents=True, exist_ok=True)
    _write_jsonl(root / "car_flow.jsonl", [{
        "guid": FLOW_GUID, "timestamp": "2024-01-19 05:34:22.000 +00:00", "hostname": HOST,
        "fqdn": None, "src_ip": "10.0.0.5", "dest_ip": C2_IP, "src_port": 44100, "dest_port": 22,
        "transport_protocol": "tcp", "application_protocol": "ssh", "dest_fqdn": C2_FQDN,
        "src_fqdn": None,
    }])
    _write_jsonl(root / "car_process.jsonl", [{
        "guid": PROC_GUID, "timestamp": WHEN, "hostname": HOST, "fqdn": None, "pid": 4242,
        "command_line": "cmd  /c whoami", "exe": r"C:\Windows\System32\cmd.exe",
        "image_path": r"C:\Windows\System32\cmd.exe", "user": "JDH", "sid": "S-1-5-21-1",
        "md5_hash": None, "sha1_hash": None, "sha256_hash": "a" * 64,
    }])
    # file: Byakugan never populated it for this source -> no car_file.jsonl at
    # all (populated objects only — never an empty stub).
    (root / "car_relationships.jsonl").write_text("")  # always written, even empty


def _write_detections(root):
    (root / "suricata").mkdir()
    (root / "hayabusa").mkdir()
    (root / "yara").mkdir()
    # suricata: an alert to the C2 IP carrying the masscan technique in ET metadata
    with open(root / "suricata" / "cap.eve.jsonl", "w") as fh:
        fh.write(json.dumps({
            "event_type": "alert", "timestamp": "2024-01-19T05:34:22.500000+0000",
            "src_ip": "10.0.0.5", "dest_ip": C2_IP, "dest_port": 22, "proto": "TCP",
            "alert": {"signature": "ET SCAN NETWORK Outgoing Masscan detected", "signature_id": 2024364,
                      "category": "Detection of a Network Scan",
                      "metadata": {"mitre_technique_id": [T_SCAN]}}}) + "\n")
        fh.write(json.dumps({"event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": C2_IP}) + "\n")  # not an alert
    # hayabusa: the high T1059 record on the process (Sysmon ProcessGuid = PGUID)
    with open(root / "hayabusa" / "timeline.jsonl", "w") as fh:
        fh.write(json.dumps({
            "Timestamp": "2024-01-19 05:34:22.833 +00:00", "RuleTitle": "Cmd.EXE Missing Space Anomaly",
            "Level": "high", "Computer": HOST, "Channel": "Sysmon", "EventID": 1, "RecordID": 5261,
            "MitreTags": [f"{T_EXEC} ¦ T1204.002"],
            "Details": {"Cmdline": "cmd /c whoami", "Proc": r"C:\Windows\System32\cmd.exe",
                        "PGUID": PROC_GUID, "PID": 4242}}) + "\n")
        fh.write(json.dumps({  # an info record with no technique -> no attack-pattern
            "Timestamp": WHEN, "RuleTitle": "Proc Exec", "Level": "info", "Computer": HOST,
            "Channel": "Sysmon", "EventID": 1, "RecordID": 5209, "OtherTags": ["sysmon"],
            "Details": {"PGUID": PROC_GUID, "PID": 4242}}) + "\n")
    # yara: a memory match on the process pid (rule name carries no technique)
    with open(root / "yara" / "memory.jsonl", "w") as fh:
        fh.write(json.dumps({"tool": "yara", "source": "memory", "rule": "SUSP_cmd_obfuscation",
                             "pid": 4242, "process": "cmd.exe", "target": "memdump.mem"}) + "\n")


@pytest.fixture()
def car_and_detections(tmp_path):
    car_dir = tmp_path / "byakugan-source"
    _write_car_dir(car_dir)
    det_dir = tmp_path / "signatures"
    det_dir.mkdir()
    _write_detections(det_dir)
    return str(car_dir), str(det_dir)


# ------------------------------------------------------------------- the join
def test_car_index_joins_by_ip_guid_and_pid(car_and_detections):
    car_dir, _ = car_and_detections
    idx = behaviour.CarIndex()
    idx.add_store(car_dir)
    # suricata: dest IP -> the flow
    suri = behaviour.Detection(source="suricata", detection_id="sig-suricata-alert",
                               name="x", ips=[C2_IP])
    assert [r.object_type for r in idx.match(suri)] == ["flow"]
    assert idx.match(suri)[0].guid == FLOW_GUID
    # hayabusa: ProcessGuid -> the process
    haya = behaviour.Detection(source="hayabusa", detection_id="sig-hayabusa-high",
                               name="x", process_guid=PROC_GUID, host=HOST, pid=4242)
    assert idx.match(haya)[0].guid == PROC_GUID
    # yara: pid -> the process
    ya = behaviour.Detection(source="yara", detection_id="sig-yara-match", name="x", pid=4242, host=HOST)
    assert idx.match(ya)[0].guid == PROC_GUID


def test_detection_parsers_extract_techniques_and_keys(car_and_detections):
    _, det_dir = car_and_detections
    dets = behaviour.load_detections(det_dir)
    by_src = {d.source: d for d in dets if d.techniques}
    assert by_src["suricata"].techniques == [T_SCAN]
    assert C2_IP in by_src["suricata"].ips        # both endpoints indexed; the C2 IP joins the flow
    haya = next(d for d in dets if d.source == "hayabusa" and d.techniques)
    assert haya.techniques[0] == T_EXEC and haya.process_guid == PROC_GUID and haya.pid == 4242
    # the info hayabusa row parses but carries no technique
    assert any(d.source == "hayabusa" and not d.techniques for d in dets)


# --------------------------------------------------------------- the sightings
def test_sighting_of_attack_pattern_over_spindle_observed_data(car_and_detections):
    car_dir, det_dir = car_and_detections
    idx = behaviour.CarIndex()
    idx.add_store(car_dir)
    ai = attack_index.load_attack_index()
    dets = behaviour.load_detections(det_dir)
    objs, report = behaviour.behaviour_objects(dets, idx, case_id="case-1", attack=ai)

    sightings = [x for x in objs.values() if x["type"] == "sighting"]
    ap_scan = ai.resolve(T_SCAN).technique.id
    ap_exec = ai.resolve(T_EXEC).technique.id

    # every sighting sights an ATT&CK attack-pattern (never an indicator/SCO)
    assert sightings, "expected at least the masscan + cmd sightings"
    for s in sightings:
        assert s["sighting_of_ref"].startswith("attack-pattern--")
    sighted = {s["sighting_of_ref"] for s in sightings}
    assert ap_scan in sighted and ap_exec in sighted

    # the suricata sighting's observed-data is keyed on the FLOW's spindle guid
    od_flow_id = objects.case_scoped_id("observed-data", "case-1", FLOW_GUID, "network")
    scan_sight = next(s for s in sightings if s["sighting_of_ref"] == ap_scan)
    assert scan_sight["observed_data_refs"] == [od_flow_id]
    assert objects.extension_of(scan_sight)["car_guid"] == FLOW_GUID
    assert objects.extension_of(scan_sight)["car_object"] == "flow"

    # that observed-data resolves the C2 IP to its domain (the cross-source expand)
    od_flow = objs[od_flow_id]
    scos = [objs[r] for r in od_flow["object_refs"]]
    domains = [s for s in scos if s["type"] == "domain-name"]
    addrs = [s for s in scos if s["type"] == "ipv4-addr"]
    assert any(d["value"] == C2_FQDN for d in domains)
    assert any(a["value"] == C2_IP for a in addrs)
    dom = domains[0]
    assert dom.get("resolves_to_refs") and dom["resolves_to_refs"][0] in {a["id"] for a in addrs}

    # the cmd sighting is where-sighted on the host, over the PROCESS spindle guid
    od_proc_id = objects.case_scoped_id("observed-data", "case-1", PROC_GUID, "process")
    exec_sight = next(s for s in sightings if s["sighting_of_ref"] == ap_exec)
    assert exec_sight["observed_data_refs"] == [od_proc_id]
    host_id = objects.host_identity(HOST, "x")["id"]
    assert exec_sight["where_sighted_refs"] == [host_id]
    assert objs[host_id]["type"] == "identity"

    # the report counts what joined + the info row with no technique
    assert report["sightings"] == len(sightings)
    assert report["entities"] == 2                       # the flow and the process
    # the info hayabusa + the (technique-less) yara match joined an entity but
    # carry no ATT&CK technique -> counted as joined, never as no_car_entity
    assert report["skipped"].get("joined_no_technique", 0) >= 1
    assert report["skipped"].get("no_car_entity", 0) == 0


def test_shared_observed_data_across_detectors(car_and_detections):
    """hayabusa (T1059) and — if it resolved a technique — yara both touch the same
    process; whichever sights it references the ONE process observed-data (spindle
    guid = the shared key)."""
    car_dir, det_dir = car_and_detections
    idx = behaviour.CarIndex()
    idx.add_store(car_dir)
    dets = behaviour.load_detections(det_dir)
    objs, _ = behaviour.behaviour_objects(dets, idx, case_id="case-1")
    od_proc_id = objects.case_scoped_id("observed-data", "case-1", PROC_GUID, "process")
    proc_sightings = [x for x in objs.values() if x["type"] == "sighting"
                      and x.get("observed_data_refs") == [od_proc_id]]
    assert proc_sightings, "the cmd sighting anchors to the process observed-data"
    # exactly one observed-data object exists for the process guid (shared, not duplicated)
    assert sum(1 for x in objs.values()
               if x["type"] == "observed-data" and x["id"] == od_proc_id) == 1


def test_bundle_validates_clean_with_attack_ids_as_external(car_and_detections):
    car_dir, det_dir = car_and_detections
    idx = behaviour.CarIndex()
    idx.add_store(car_dir)
    ai = attack_index.load_attack_index()
    dets = behaviour.load_detections(det_dir)
    bundle, _ = behaviour.build_behaviour_bundle(dets, idx, case_id="case-1", attack=ai)
    errors, warnings = export.validate_bundle(bundle, external_ids=ai.ids)
    assert errors == []
    # the attack-pattern references are non-local by design (external_ids) -> no warning about them
    assert not [w for w in warnings if "attack-pattern--" in w]


def test_the_bundle_is_the_recorded_one(tmp_path, car_and_detections):
    """With every column of a row that a detection leads to: which hash or which name a row has, differs by source."""
    car_dir, det_dir = car_and_detections
    other = tmp_path / "another-source"
    other.mkdir()
    nothing = dict.fromkeys(column for kind in ("flow", "process", "file") for column in behaviour.columns(kind))
    row = {**nothing, "timestamp": WHEN, "fqdn": f"{HOST}.example.com"}
    _write_jsonl(other / "car_flow.jsonl", [{**row, "guid": "f2", "src_ip": "2001:db8::1", "dest_ip": "2001:db8::2", "src_port": 1, "dest_port": 2,
                                             "transport_protocol": "udp", "application_protocol": "dns"},
                                            {**row, "guid": "f3", "src_ip": "203.0.113.7"}])
    _write_jsonl(other / "car_process.jsonl", [{**row, "guid": "p2", "pid": 77, "exe": "/usr/bin/y", "image_path": "/usr/bin/x", "md5_hash": "b" * 32},
                                               {**row, "guid": "p3", "pid": 78, "image_path": "/usr/bin/z"}])
    _write_jsonl(other / "car_file.jsonl", [{**row, "guid": "x1", "file_path": "/tmp/one", "sha1_hash": "c" * 40},
                                            {**row, "guid": "x2", "file_name": "two", "md5_hash": "d" * 32}])
    idx = behaviour.CarIndex()
    for folder in (car_dir, str(other)):
        idx.add_store(folder)
    found = [behaviour.Detection(source=source, detection_id="d", name=str(key), techniques=[T_SCAN], timestamp=WHEN, **key) for source, key in (
        ("suricata", {"ips": ["2001:db8::1", "2001:db8::2"]}), ("suricata", {"ips": ["203.0.113.7"]}), ("yara", {"pid": 77}), ("yara", {"pid": 78}),
        ("yara", {"hashes": ["c" * 40]}), ("yara", {"hashes": ["d" * 32]}))]
    assert [len(idx.match(d)) for d in found] == [1] * 6
    bundle, report = behaviour.build_behaviour_bundle(behaviour.load_detections(det_dir) + found, idx, case_id="case-1")
    assert report["entities"] == 8
    golden.check("stix", "detections", golden.bundle(bundle))
    # and the name of a row that a person reads
    assert [idx.match(d)[0].label for d in found] == ["2001:db8::1 -> 2001:db8::2", "203.0.113.7 -> ?", "y", "z", "one", "two"]
    # and of a process and a file of which no name is known
    assert [behaviour.CarRow(kind, "g9", None, None, {**nothing, "pid": 79}).label for kind in ("process", "file")] == ["pid 79", "g9"]


def test_where_a_column_goes_is_the_schemas_to_say(tmp_path, monkeypatch, car_and_detections):
    """The export has no name of its own for a column of a connection, a process or a file. In a projection that
    gives each of them another name, rows under those names make the bundle that the rows make today."""
    car_dir, det_dir = car_and_detections

    def bundle_of(folder):
        idx = behaviour.CarIndex()
        idx.add_store(folder)
        return behaviour.build_behaviour_bundle(behaviour.load_detections(det_dir), idx, case_id="case-1")

    (today, report), header = bundle_of(car_dir), set(tree.header())
    assert report["sightings"] >= 2 and report["entities"] == 2

    def renamed(node):
        if isinstance(node, list):
            return [renamed(item) for item in node]
        if isinstance(node, dict):
            return {key: f"another_{value}" if key == "from" and value not in header else renamed(value) for key, value in node.items()}
        return node

    other = tmp_path / "under-other-names"
    other.mkdir()
    for kind in ("flow", "process"):
        own = set(tree.object_fields(kind)) - header - {"hostname", "fqdn"}
        with open(os.path.join(car_dir, f"car_{kind}.jsonl"), encoding="utf-8") as fh:
            _write_jsonl(other / f"car_{kind}.jsonl", [{f"another_{k}" if k in own else k: v for k, v in json.loads(line).items()} for line in fh])
    (other / "car_relationships.jsonl").write_text("")
    doc = tree.stix_projection()
    monkeypatch.setattr(tree, "stix_projection", lambda: {**doc, "objects": renamed(doc["objects"])})
    stix._projection.cache_clear()
    try:
        assert bundle_of(str(other)) == (today, report)
        # and the rows under the names of today say nothing any more: no connection has an address and no process
        # a pid. The process is still found by its guid, and has no program to be seen as
        unread, said = bundle_of(car_dir)
        assert not [x for x in unread["objects"] if x["type"] in ("observed-data", "sighting")]
        assert said["skipped"]["no_car_entity"] == 2 and said["skipped"]["entity_not_observable"] == 1
    finally:
        monkeypatch.undo()
        stix._projection.cache_clear()


def test_ids_are_deterministic(car_and_detections):
    car_dir, det_dir = car_and_detections
    ai = attack_index.load_attack_index()

    def run():
        idx = behaviour.CarIndex()
        idx.add_store(car_dir)
        b, _ = behaviour.build_behaviour_bundle(behaviour.load_detections(det_dir), idx,
                                                case_id="case-1", attack=ai)
        return sorted(o["id"] for o in b["objects"])
    assert run() == run()


def test_run_behaviour_writes_bundle(tmp_path, car_and_detections):
    car_dir, det_dir = car_and_detections
    out = tmp_path / "behaviour.json"
    summary, bundle = behaviour.run_behaviour(
        car_paths=[car_dir], detections_dir=det_dir, case_id="case-1", out=str(out))
    assert summary["ok"] and summary["validation"]["errors"] == []
    assert summary["bundle"] == str(out) and out.is_file()
    assert summary["summary"]["sightings"] >= 2
    on_disk = json.loads(out.read_text())
    assert on_disk["type"] == "bundle" and on_disk["id"] == bundle["id"]


def test_no_car_entity_is_skipped_not_invented(tmp_path):
    """A detection that joins to nothing produces no sighting (never a fabricated
    entity) and is counted."""
    car_dir = tmp_path / "byakugan-source"
    _write_car_dir(car_dir)
    idx = behaviour.CarIndex()
    idx.add_store(str(car_dir))
    orphan = behaviour.Detection(source="suricata", detection_id="sig-suricata-alert",
                                 name="ET nothing", techniques=[T_SCAN], ips=["203.0.113.9"],
                                 timestamp=WHEN)
    objs, report = behaviour.behaviour_objects([orphan], idx, case_id="c")
    assert not [x for x in objs.values() if x["type"] == "sighting"]
    assert report["skipped"].get("no_car_entity") == 1


def test_car_source_dirs_fails_fast_on_user_mistakes(tmp_path):
    """A mistyped --car never yields an empty index and a 'successful'
    zero-join run: a missing path, a stray file, and a directory with no
    materialised CAR are hard errors; the marker file itself resolves to
    its own source directory."""
    import pytest
    from SSOT.utils.stix_export.exchange import behaviour as b
    with pytest.raises(SystemExit, match="no such directory"):
        b._car_source_dirs([str(tmp_path / "nope")])
    stray = tmp_path / "stray.txt"
    stray.write_text("x")
    with pytest.raises(SystemExit, match="is a file"):
        b._car_source_dirs([str(stray)])
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(SystemExit, match="no materialised CAR"):
        b._car_source_dirs([str(empty)])
    src = tmp_path / "host-a"
    src.mkdir()
    marker = src / "car_relationships.jsonl"
    marker.write_text("")
    assert b._car_source_dirs([str(marker)]) == [str(src)]
    assert b._car_source_dirs([str(src)]) == [str(src)]


def test_behaviour_extension_stays_inside_the_published_schema(car_and_detections):
    # every extension property a behaviour bundle emits must be one the
    # published schema names (additionalProperties: false — a strict consumer
    # validates against it), nested matched/indicator keys included
    import pathlib
    car_dir, det_dir = car_and_detections
    idx = behaviour.CarIndex()
    idx.add_store(str(car_dir))
    bundle, _ = behaviour.build_behaviour_bundle(
        behaviour.load_detections(det_dir), idx, case_id="case-1",
        attack=attack_index.load_attack_index())
    schema = json.loads((pathlib.Path(__file__).resolve().parents[1]
                         / "SSOT/utils/stix_export/exchange/extension/dxdfir-extension.schema.json").read_text())
    seen = set()
    for x in bundle["objects"]:
        for k, v in objects.extension_of(x).items():
            assert k in schema["properties"], (x["type"], k)
            seen.add(k)
            if isinstance(v, dict):
                assert set(v) <= set(schema["properties"][k]["properties"]), (k, v)
    assert {"car_object", "technique", "signature", "matched", "car_guid"} <= seen
    assert schema["properties"]["matched"]["additionalProperties"] is False


def test_detections_are_read_from_per_item_and_collection_folders(tmp_path):
    """The signatures image writes one folder per item — a capture, a memory
    image, a disk image, an event-log host — and a collection-scoped run one
    level down (detections/<lane>/<collection>/<item>/<file>) — with the
    lane's own file names (eve.json, timeline.jsonl, yara.jsonl, scan.jsonl);
    every one is read, a staging directory never."""
    root = tmp_path / "detections"
    (root / "suricata" / "case-a" / "cap.pcap").mkdir(parents=True)
    with open(root / "suricata" / "case-a" / "cap.pcap" / "eve.json", "w") as fh:
        fh.write(json.dumps({"event_type": "alert", "timestamp": "2020-01-01T00:00:00.000000+0000",
                             "src_ip": "10.0.0.1", "dest_ip": C2_IP,
                             "alert": {"signature": "ET SCAN", "signature_id": 1,
                                       "metadata": {"mitre_technique_id": [T_SCAN]}}}) + "\n")
    (root / "hayabusa" / "HOST01").mkdir(parents=True)
    with open(root / "hayabusa" / "HOST01" / "timeline.jsonl", "w") as fh:
        fh.write(json.dumps({"Timestamp": "2020-01-01 00:00:00.000 +00:00", "Computer": HOST,
                             "RuleTitle": "Obfuscated cmd", "MitreTags": T_EXEC,
                             "Details": {"PGUID": PROC_GUID, "PID": 4242, "Proc": "cmd.exe"}}) + "\n")
    (root / "yara" / "case-a" / "dump.raw").mkdir(parents=True)
    with open(root / "yara" / "case-a" / "dump.raw" / "yara.jsonl", "w") as fh:
        fh.write(json.dumps({"tool": "yara", "source": "memory", "rule": "SUSP_x", "pid": 4242}) + "\n")
    (root / "yara" / "case-a" / "img.E01").mkdir(parents=True)
    with open(root / "yara" / "case-a" / "img.E01" / "scan.jsonl", "w") as fh:
        fh.write(json.dumps({"tool": "yara", "source": "disk", "rule": "SUSP_y", "target": "Windows/evil.exe"}) + "\n")
    (root / "yara" / "_staging" / "x").mkdir(parents=True)
    with open(root / "yara" / "_staging" / "x" / "yara.jsonl", "w") as fh:
        fh.write(json.dumps({"tool": "yara", "rule": "NEVER"}) + "\n")
    dets = behaviour.load_detections(str(root))
    assert sorted((d.source, d.name) for d in dets) == [
        ("hayabusa", "Obfuscated cmd"), ("suricata", "ET SCAN"), ("yara", "SUSP_x"), ("yara", "SUSP_y")]
