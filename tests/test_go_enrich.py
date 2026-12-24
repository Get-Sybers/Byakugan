"""The Go enrichment (go/internal/enrich) against the Python enrichment it ports.

- the committed vectors are what enrich in byakugan/enrich.py returns today;
- the Go binary's enrich command reproduces every vector and refuses what the
  Python enrichment refuses;
- on real builds, the Go enrichment of the pipeline's own events gives the
  events the Python enrichment gave. Two of the sources are written to make
  every kind of link: an event-log host (parent and owner links, an injected
  thread, a logon and its logoff, a BITS transfer) and a Zeek capture (DNS,
  server name, certificate, and the http and file rows of a connection);
- the Go stages chained (enrich, then the store) write the object files the
  Python pipeline writes, and for a memory image so do the Go reader, the Go
  enrichment and the Go store with no Python between them.

`go test ./internal/enrich` replays the same vectors without Python.
"""
from __future__ import annotations

import json
import subprocess

import pytest

import gen_go_enrich_vectors as gen
from byakugan import enrich, pipeline
from go_engine import _binary
from test_go_anamnesis import _go_lines as _go_reader_lines
from test_go_store import _anamnesis_source, _go, _go_export, _object_files, _real_sources, _sysmon

_FP = "bac9e9e2d4e38c7716fc17dcd701dd45e226cd9b623f21e9a145921fb5b6dc4d"


def _lines(events: list[dict]) -> str:
    return "".join(json.dumps(ev, default=str) + "\n" for ev in events)


def _go_enrich(events: list[dict]) -> subprocess.CompletedProcess:
    return subprocess.run([_binary(), "enrich", "--in", "-"], input=_lines(events),
                          capture_output=True, text=True, encoding="utf-8")


def test_committed_vectors_are_what_the_python_enrichment_returns():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_enrich_vectors.py"


@pytest.mark.parametrize("case", gen.build()["cases"], ids=lambda c: c["name"])
def test_binary_reproduces_vectors(case):
    proc = _go_enrich(case["events"])
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.splitlines() == case["enriched"]


def test_binary_refuses_what_the_python_enrichment_refuses():
    for case in gen.build()["error_cases"]:
        proc = _go_enrich(case["events"])
        assert proc.returncode == 1, case["name"]
        assert "enrich:" in proc.stderr, case["name"]


# --------------------------------------------------------------------------- #
# real builds
# --------------------------------------------------------------------------- #
def _evtx(eid: int, rid: int, channel: str, data: dict, when: str, user_data: bool = False) -> dict:
    body = ({"UserData": {"EventXML": data}} if user_data
            else {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}})
    return {"EventId": eid, "Channel": channel, "Computer": "HOSTA", "EventRecordId": rid,
            "TimeCreated": when, "Payload": json.dumps(body)}


def _host_source(root) -> str:
    """One host's event logs, written so that every host-side link is made."""
    src = root / "links-host"
    src.mkdir()
    explorer = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\Windows\explorer.exe"}
    evil = {"ProcessGuid": "{P-2}", "ProcessId": "200", "Image": r"C:\evil.exe"}
    sysmon = [
        _sysmon(1, 1, {**explorer, "UtcTime": "2020-01-01 00:00:01.000", "User": r"CORP\alice",
                       "CommandLine": "explorer.exe", "LogonId": "0x18846"}),
        _sysmon(1, 2, {**evil, "UtcTime": "2020-01-01 00:00:02.000", "CommandLine": "evil.exe /x",
                       "ParentProcessGuid": "{P-1}", "ParentProcessId": "100"}),
        _sysmon(1, 3, {"ProcessGuid": "{P-3}", "ProcessId": "300", "Image": r"C:\orphan.exe",
                       "UtcTime": "2020-01-01 00:00:03.000", "ParentProcessGuid": "{LOST}",
                       "ParentProcessId": "100"}),
        _sysmon(7, 4, {**evil, "UtcTime": "2020-01-01 00:00:04.000", "ImageLoaded": r"C:\x.dll"}),
        _sysmon(3, 5, {**evil, "UtcTime": "2020-01-01 00:00:05.000", "Protocol": "tcp",
                       "SourceIp": "10.0.0.5", "SourcePort": "49152",
                       "DestinationIp": "203.0.113.9", "DestinationPort": "443"}),
        _sysmon(11, 6, {**explorer, "UtcTime": "2020-01-01 00:00:06.000", "TargetFilename": r"C:\EVIL.exe"}),
        _sysmon(8, 7, {"UtcTime": "2020-01-01 00:00:07.000", "SourceProcessGuid": "{P-2}",
                       "SourceProcessId": "200", "SourceImage": r"C:\evil.exe",
                       "TargetProcessGuid": "{P-1}", "TargetProcessId": "100",
                       "TargetImage": r"C:\Windows\explorer.exe", "NewThreadId": "4242",
                       "StartAddress": "0x00007FF6A0000000"}),
        _sysmon(5, 8, {**evil, "UtcTime": "2020-01-01 00:00:08.000"}),
        _sysmon(13, 9, {**evil, "UtcTime": "2020-01-01 00:00:09.000", "EventType": "SetValue",
                        "TargetObject": r"HKLM\Software\Run\evil", "Details": r"C:\evil.exe"}),
    ]
    logon = {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "HOSTA$", "SubjectLogonId": "0x3E7",
             "TargetUserSid": "S-1-5-21-1-2-3-1000", "TargetUserName": "alice", "TargetDomainName": "CORP",
             "TargetLogonId": "0x18846", "LogonType": "2", "IpAddress": "-", "IpPort": "-"}
    bits = {"transferId": "{C4110F1E-7B1A-4F0A-9D0B-2F3E4A5B6C7D}", "name": "Font Download",
            "url": "https://fs.example.com/config.json", "bytesTotal": "55", "bytesTransferred": "55"}
    session = {"User": r"CORP\alice", "SessionID": "1", "Address": "10.0.0.9"}
    ts_channel = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
    bits_channel = "Microsoft-Windows-Bits-Client/Operational"
    other = [
        _evtx(4624, 20, "Security", {**logon, "SubjectLogonId": "0x3e7", "TargetLogonId": "0x3E7",
                                     "TargetUserSid": "S-1-5-18", "TargetUserName": "SYSTEM",
                                     "LogonType": "5"}, "2020-01-01T00:00:00Z"),
        _evtx(4624, 21, "Security", logon, "2020-01-01T00:00:10Z"),
        _evtx(4625, 22, "Security", {**logon, "TargetLogonId": "0x0"}, "2020-01-01T00:00:11Z"),
        _evtx(4634, 23, "Security", {"TargetUserSid": "S-1-5-21-1-2-3-1000", "TargetUserName": "alice",
                                     "TargetLogonId": "0x18846", "LogonType": "2"}, "2020-01-01T00:00:40Z"),
        _evtx(4688, 24, "Security", {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "HOSTA$",
                                     "SubjectLogonId": "0x3e7", "NewProcessId": "0x190", "ProcessId": "0x64",
                                     "NewProcessName": r"C:\Windows\System32\cmd.exe",
                                     "TargetUserSid": "S-1-0-0", "TargetUserName": "-",
                                     "MandatoryLabel": "S-1-16-16384"}, "2020-01-01T00:00:12Z"),
        _evtx(59, 30, bits_channel, {**bits, "bytesTransferred": "0"}, "2020-01-01T00:00:20Z"),
        _evtx(60, 31, bits_channel, bits, "2020-01-01T00:00:25Z"),
        _evtx(21, 40, ts_channel, session, "2020-01-01T00:00:30Z", user_data=True),
        _evtx(24, 41, ts_channel, session, "2020-01-01T00:00:50Z", user_data=True),
    ]
    (src / "All_EvtxECmd_Output.json").write_text(
        "\n".join(json.dumps(r) for r in sysmon + other) + "\n", encoding="utf-8")
    return str(src)


def _zeek_source(root) -> str:
    """One Zeek capture: connections, the names they resolve to, the
    certificate of one, and the http and file rows of another."""
    src = root / "links-zeek"
    src.mkdir()

    def conn(uid, ip, port, when, service):
        return {"ts": when, "uid": uid, "id.orig_h": "10.0.0.5", "id.orig_p": 49200, "id.resp_h": ip,
                "id.resp_p": port, "proto": "tcp", "service": service, "duration": 1.5, "orig_bytes": 350,
                "resp_bytes": 4200, "conn_state": "SF", "history": "ShADadFf"}

    def ssl(uid, ip, name, fps):
        return {"ts": "2024-04-21T06:34:48.868246Z", "uid": uid, "id.orig_h": "10.0.0.5", "id.orig_p": 49200,
                "id.resp_h": ip, "id.resp_p": 443, "version": "TLSv12", "server_name": name,
                "established": True, "cert_chain_fps": fps, "sni_matches_cert": True}

    logs = {
        "conn.json": [conn("Cdns1", "100.101.0.42", 443, "2024-04-21T06:34:48.000000Z", "ssl"),
                      conn("Csni2", "198.51.100.7", 443, "2024-04-21T06:34:50.000000Z", "ssl"),
                      conn("Chttp3", "172.16.1.20", 80, "2024-04-21T06:35:00.000000Z", "http")],
        "dns.json": [{"ts": "2024-04-21T06:34:47.141718Z", "uid": "Cq", "id.orig_h": "10.0.0.5",
                      "id.orig_p": 49389, "id.resp_h": "10.0.0.1", "id.resp_p": 53, "proto": "udp",
                      "trans_id": 23150, "query": "scoring-c2.example", "qtype_name": "A",
                      "rcode_name": "NOERROR", "answers": ["100.101.0.42", "alias.example"]}],
        "ssl.json": [ssl("Cdns1", "100.101.0.42", "sni-for-a-resolved-address.example", [_FP]),
                     ssl("Csni2", "198.51.100.7", "only-the-sni-names-it.example", ["0" * 64])],
        "x509.json": [{"ts": "2024-04-21T06:34:48.870004Z", "fingerprint": _FP,
                       "certificate.subject": "CN=scoring-c2.example",
                       "certificate.issuer": "CN=Example CA", "san.dns": ["scoring-c2.example"]}],
        "http.json": [{"ts": "2024-04-21T06:35:00.593202Z", "uid": "Chttp3", "trans_depth": 1,
                       "id.orig_h": "10.0.0.5", "id.resp_h": "172.16.1.20", "id.orig_p": 49200,
                       "id.resp_p": 80, "method": "GET", "host": "www.example.com", "uri": "/x?q=1",
                       "version": "1.1", "user_agent": "UA", "request_body_len": 0,
                       "response_body_len": 100, "status_code": 200}],
        "files.json": [{"ts": "2024-04-21T06:35:01.000000Z", "fuid": "FdEQ", "uid": "Chttp3",
                        "source": "HTTP", "mime_type": "application/x-dosexec", "seen_bytes": 94208,
                        "filename": "evil.exe"}],
    }
    for name, records in logs.items():
        (src / name).write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return str(src)


# what the two written sources must make the enrichment write, so that a link
# the test never exercised cannot pass for one that matches
_COLUMNS = ("owning_guid", "parent_guid", "link_confidence", "dest_fqdn")
_NATIVE = ("target_session_guid", "subject_session_guid", "session_login_guid", "session_logout_guid",
           "transfer_start_guid", "transfer_stop_guid", "executed_as_process_guid", "target_process_guid",
           "flow_guid", "server_cert_subject")


def _written(given: list[dict], out: list[dict]) -> set[str]:
    """The columns and native keys the enrichment wrote."""
    before = {(e["car_object"], json.dumps(e.get("guid")), e.get("car_action")): e for e in given}
    seen: set[str] = set()
    for ev in out:
        was = before.get((ev["car_object"], json.dumps(ev.get("guid")), ev.get("car_action")), {})
        seen.update(k for k in _COLUMNS if ev.get(k) not in (None, "") and ev.get(k) != was.get(k))
        native = ev.get("_native") if isinstance(ev.get("_native"), dict) else {}
        seen.update(k for k in _NATIVE if k in native)
    return seen


def _recorded_enrichments(monkeypatch) -> list[tuple[list[dict], list[dict]]]:
    """Every call the pipeline makes to enrich: the events given, as the Go
    binary will read them, and the events returned."""
    calls: list[tuple[list[dict], list[dict]]] = []
    real_enrich = enrich.enrich

    def recording_enrich(events):
        given = json.loads(json.dumps(events, default=str))
        out = real_enrich(events)
        calls.append((given, json.loads(json.dumps(out, default=str))))
        return out

    monkeypatch.setattr(enrich, "enrich", recording_enrich)
    return calls


def test_real_builds_enrich_the_same(tmp_path, monkeypatch):
    calls = _recorded_enrichments(monkeypatch)
    sources = _real_sources(tmp_path) + [("links-host", _host_source(tmp_path), None),
                                         ("links-zeek", _zeek_source(tmp_path), "cap")]
    written: set[str] = set()
    for n, (name, path, host) in enumerate(sources):
        calls.clear()
        py_dir = str(tmp_path / f"py-{n}")
        pipeline.process_file(path, py_dir, default_host=host)
        assert len(calls) == 1, name
        given, python_events = calls[0]

        proc = _go_enrich(given)
        assert proc.returncode == 0, (name, proc.stderr)
        assert proc.stdout.splitlines() == [json.dumps(ev) for ev in python_events], name
        written |= _written(given, python_events)

        # the Go stages chained: enrich, then the store, write the same tree
        go_dir = str(tmp_path / f"go-{n}")
        _go_export([json.loads(line) for line in proc.stdout.splitlines()], go_dir)
        assert _object_files(go_dir) == _object_files(py_dir), name
    missing = set(_COLUMNS + _NATIVE) - written
    assert not missing, f"no real build made the enrichment write {sorted(missing)}"


def test_a_memory_image_becomes_the_same_rows_with_no_python_between(tmp_path):
    car_db = _anamnesis_source(tmp_path)
    py_dir, go_dir = str(tmp_path / "py"), str(tmp_path / "go")
    result = pipeline.process_file(car_db, py_dir)

    read = "".join(line + "\n" for line in _go_reader_lines(car_db))
    enriched = _go("enrich", "--in", "-", stdin=read).stdout
    summary = json.loads(_go("store-export", "--in", "-", "--out-dir", go_dir, stdin=enriched).stdout)

    assert summary["exported"] == result["exported"]
    assert _object_files(go_dir) == _object_files(py_dir)
    assert len(_object_files(go_dir)) >= 3
