"""Every column of a stored row holds one kind of value: the range its field has
in the schema, whatever the source wrote (go/internal/kinds).

The engine's own tests convert values one at a time. Here sources that write the
same fact in different ways go through a whole build, and the rows are held to
the schema and to the generated Python models. A value that is not of its
column's kind however it is read is not lost: the row's native record keeps it.
"""
from __future__ import annotations

import json
import os

import port_sources
import test_anamnesis_interchange as interchange
from engine import pipeline
from port_sources import evtx, sysmon
from SSOT.utils import tree
from elastic.loader import projection
from test_schema import _errors, _model, _typed

UNCONVERTED = "unconverted"
# Windows writes this for a transfer whose size it does not know
UNKNOWN_SIZE = "18446744073709551615"
KERNEL_ADDRESS = "18446735277684027392"


def _rows(car_dir) -> dict[str, list[dict]]:
    """The rows of a built tree by object, each held to the schema."""
    out = {}
    for obj in tree.objects():
        rows = list(tree.read_jsonl(os.path.join(str(car_dir), f"car_{obj}.jsonl")))
        for row in rows:
            assert _errors(row) == [], row
            _typed(_model().objects[obj], row)
        if rows:
            out[obj] = rows
    return out


def _event_logs(root) -> str:
    """A host whose logs write a process id as text, as hex text and as neither."""
    src = root / "logs"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "Image": r"C:\evil.exe"}
    (src / "Sysmon_EvtxECmd_Output.json").write_text("".join(json.dumps(r) + "\n" for r in [
        sysmon(1, 1, {**proc, "ProcessId": "100", "UtcTime": "2020-01-01 00:00:01.000", "CommandLine": "evil.exe",
                      "ParentProcessGuid": "{P-0}", "ParentProcessId": "0x4"}),
        sysmon(3, 2, {**proc, "ProcessId": "100", "UtcTime": "2020-01-01 00:00:02.000", "Protocol": "tcp",
                      "SourceIp": "10.0.0.5", "SourcePort": "ephemeral", "DestinationIp": "203.0.113.9",
                      "DestinationPort": "443"}),
        sysmon(6, 3, {"UtcTime": "2020-01-01 00:00:03.000", "ImageLoaded": r"C:\Windows\a.sys",
                      "SignatureStatus": "Valid"}),
    ]), encoding="utf-8")
    (src / "Bits_EvtxECmd_Output.json").write_text("".join(json.dumps(r) + "\n" for r in [
        evtx(60, rid, "Microsoft-Windows-Bits-Client/Operational",
             {"transferId": "{T-1}", "name": "job", "url": "http://203.0.113.9/a", "bytesTransferred": size}, when)
        for rid, size, when in ((31, "4096", "2020-01-01T00:00:04Z"), (32, UNKNOWN_SIZE, "2020-01-01T00:00:05Z"))
    ]), encoding="utf-8")
    return str(src)


def test_a_number_is_a_number_whichever_way_a_log_writes_it(tmp_path):
    out = tmp_path / "car"
    pipeline.process_file(_event_logs(tmp_path), str(out))
    rows = _rows(out)
    [process] = rows["process"]
    assert (process["pid"], process["ppid"]) == (100, 4)
    [flow] = rows["flow"]
    assert (flow["pid"], flow["dest_port"], flow["src_port"]) == (100, 443, None)
    assert flow["native"][UNCONVERTED] == {"src_port": "ephemeral"}
    [driver] = rows["driver"]
    assert driver["signature_valid"] is True
    # no column holds more than 64 bits: Elasticsearch would refuse the whole document
    known, unknown = sorted(rows["http"], key=lambda row: row["timestamp"])
    assert known["response_body_bytes"] == 4096 and UNCONVERTED not in known["native"]
    assert unknown["response_body_bytes"] is None
    assert unknown["native"][UNCONVERTED] == {"response_body_bytes": UNKNOWN_SIZE}


def test_what_no_column_can_hold_reaches_elasticsearch_in_the_native_record(tmp_path):
    out = tmp_path / "car"
    pipeline.process_file(_event_logs(tmp_path), str(out))
    [flow] = _rows(out)["flow"]
    _, _, doc = projection.project_event({**{k: v for k, v in flow.items() if k != "native"},
                                          "native": flow["native"], "_native": flow["native"]}, "case")
    assert doc["destination"]["port"] == 443 and "port" not in doc["source"]
    assert doc["car"]["native"][UNCONVERTED] == {"src_port": "ephemeral"}


def test_an_edge_says_what_its_row_does(tmp_path):
    """A relationship takes its facts from the columns of a row, so they are of the same kinds."""
    out = tmp_path / "car"
    pipeline.process_file(port_sources.host_source(tmp_path), str(out))
    threads = {row["timestamp"]: row for row in _rows(out)["thread"]}
    [edge] = [e for e in tree.read_jsonl(str(out / "car_relationships.jsonl")) if "new_thread_id" in (e["properties"] or {})]
    assert edge["properties"]["new_thread_id"] == threads[edge["timestamp"]]["tgt_tid"] == 4242


def test_the_recipients_of_a_message_are_a_list(tmp_path):
    src = tmp_path / "cap"
    src.mkdir()
    message = {"ts": "2024-04-21T06:36:00.000000Z", "uid": "Csmtp1", "trans_depth": 1, "id.orig_h": "10.0.0.5",
               "id.orig_p": 49210, "id.resp_h": "192.0.2.25", "id.resp_p": 25, "mailfrom": "alice@example.com",
               "rcptto": ["bob@example.com", "carol@example.com"], "from": "Alice <alice@example.com>",
               "to": ["Bob <bob@example.com>"], "subject": "Quarterly report", "last_reply": "250 ok",
               "path": ["192.0.2.25", "10.0.0.5"]}
    (src / "smtp.json").write_text(json.dumps(message) + "\n" + json.dumps(
        {**message, "uid": "Csmtp2", "rcptto": "bob@example.com", "to": "bob@example.com", "path": "10.0.0.5"}) + "\n", encoding="utf-8")
    out = tmp_path / "car"
    pipeline.process_file(str(src), str(out), default_host="cap")
    many, one = _rows(out)["email"]
    assert many["dest_address"] == ["bob@example.com", "carol@example.com"] and many["to"] == ["Bob <bob@example.com>"]
    assert many["server_relay"] == ["192.0.2.25", "10.0.0.5"]
    assert one["dest_address"] == one["to"] == ["bob@example.com"] and one["server_relay"] == ["10.0.0.5"]


def test_a_memory_image_has_one_kind_too(tmp_path):
    """SQLite has no truth value and no number above 63 bits, so a car.db holds 1 for true, and an
    address as a number or, when it is large, as text. A stored row has one kind for each."""
    image = tmp_path / "memory" / "IMG-3"
    image.mkdir(parents=True)
    tables = interchange._fixture_tables()
    [module] = tables["module"]
    module.update(base_address=140695483154432, signature_valid=0)
    tables["driver"][0].update(base_address=KERNEL_ADDRESS, signature_valid=1, pid="0x4")
    tables["process"][0].update(signature_valid="maybe")
    tables["socket"] = [{"timestamp": "2024-06-01T00:00:07Z", "car_action": "listen", "guid": "socket-udp-53",
                         "link_confidence": None, "source_plugin": "windows.anamnesis.network", "source_image": "IMG-3",
                         "native": "{}", "local_address": "0.0.0.0", "local_port": 53, "remote_address": "*",
                         "remote_port": 0, "protocol": "UDP", "pid": 200, "success": 1}]
    car_db = str(image / "car.db")
    interchange._make_anamnesis_car_db(car_db, tables)
    out = tmp_path / "car"
    pipeline.process_file(car_db, str(out))
    rows = _rows(out)
    [module], [driver], [socket] = rows["module"], rows["driver"], rows["socket"]
    # `*` is what stands for no address there: the column holds addresses, and what the image said is kept
    assert (socket["success"], socket["local_port"], socket["remote_address"]) == (True, 53, None)
    assert socket["protocol"] == "udp" and socket["native"][UNCONVERTED] == {"remote_address": "*"}
    assert (module["base_address"], module["signature_valid"], module["pid"]) == ("140695483154432", False, 200)
    assert (driver["base_address"], driver["signature_valid"], driver["pid"]) == (KERNEL_ADDRESS, True, 4)
    odd = next(row for row in rows["process"] if row["native"].get(UNCONVERTED))
    assert odd["signature_valid"] is None and odd["native"][UNCONVERTED] == {"signature_valid": "maybe"}
