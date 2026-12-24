"""Sources written to make the engine's later stages do everything they can do,
and the Python builds of them the Go port is compared against.

The shared fixtures make few links, so a whole build that agrees on them proves
little about a link they never make. These three go through the real maps and
between them make every link, edge and node a real source can:

- a host's event logs: parent and owner links (by guid and by pid), a process
  that opens another, an injected thread, a file that is a process's image, a
  file of a process's bytes, a logon and its logoff, a BITS transfer, real
  account SIDs, and rows that refer to processes no record shows;
- a Zeek capture: DNS, server name and certificate labels, and the http and
  file rows of a connection;
- a memory image, with a module whose owning process is not in it.
"""
from __future__ import annotations

import json

from byakugan import enrich, pipeline
from test_go_store import _real_sources, _sysmon

FP = "bac9e9e2d4e38c7716fc17dcd701dd45e226cd9b623f21e9a145921fb5b6dc4d"
_HASHES = "SHA256=" + "a" * 64 + ",MD5=" + "b" * 32
_ADMIN, _ALICE, _BOB = "S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1000", "S-1-5-21-1-2-3-1001"


def evtx(eid: int, rid: int, channel: str, data: dict, when: str, user_data: bool = False) -> dict:
    """One event-log record in the EvtxECmd shape."""
    body = ({"UserData": {"EventXML": data}} if user_data
            else {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}})
    return {"EventId": eid, "Channel": channel, "Computer": "HOSTA", "EventRecordId": rid,
            "TimeCreated": when, "Payload": json.dumps(body)}


def _sysmon_records() -> list[dict]:
    explorer = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\Windows\explorer.exe"}
    evil = {"ProcessGuid": "{P-2}", "ProcessId": "200", "Image": r"C:\evil.exe"}
    return [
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
        # a process of known bytes whose parent no record shows, and the file of those bytes
        _sysmon(1, 50, {"ProcessGuid": "{P-5}", "ProcessId": "500", "Image": r"C:\dropped.exe",
                        "Hashes": _HASHES, "UtcTime": "2020-01-01 00:00:14.000",
                        "ParentProcessGuid": "{P-GONE}", "ParentProcessId": "998", "ParentImage": r"C:\gone.exe"}),
        _sysmon(23, 51, {**explorer, "UtcTime": "2020-01-01 00:00:15.000", "TargetFilename": r"C:\dropped.exe",
                         "Hashes": _HASHES}),
        _sysmon(10, 52, {"UtcTime": "2020-01-01 00:00:16.000", "SourceProcessGUID": "{P-1}",
                         "SourceProcessId": "100", "SourceImage": r"C:\Windows\explorer.exe",
                         "TargetProcessGUID": "{P-5}", "TargetProcessId": "500",
                         "TargetImage": r"C:\dropped.exe", "GrantedAccess": "0x1010", "CallTrace": "ntdll.dll+a"}),
        # rows that name processes no record shows: an owner, and an injection target
        _sysmon(11, 53, {"ProcessGuid": "{P-LOST}", "ProcessId": "999", "Image": r"C:\lost.exe",
                         "UtcTime": "2020-01-01 00:00:17.000", "TargetFilename": r"C:\written-by-lost.txt"}),
        _sysmon(8, 54, {"UtcTime": "2020-01-01 00:00:18.000", "SourceProcessGuid": "{P-1}",
                        "SourceProcessId": "100", "SourceImage": r"C:\Windows\explorer.exe",
                        "TargetProcessGuid": "{P-VICTIM}", "TargetProcessId": "777",
                        "TargetImage": r"C:\victim.exe", "NewThreadId": "5", "StartAddress": "0x1"}),
    ]


def host_source(root) -> str:
    """One host's event logs."""
    src = root / "links-host"
    src.mkdir()
    logon = {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "HOSTA$", "SubjectLogonId": "0x3E7",
             "TargetUserSid": _ALICE, "TargetUserName": "alice", "TargetDomainName": "CORP",
             "TargetLogonId": "0x18846", "LogonType": "2", "IpAddress": "-", "IpPort": "-"}
    bits = {"transferId": "{C4110F1E-7B1A-4F0A-9D0B-2F3E4A5B6C7D}", "name": "Font Download",
            "url": "https://fs.example.com/config.json", "bytesTotal": "55", "bytesTransferred": "55"}
    session = {"User": r"CORP\alice", "SessionID": "1", "Address": "10.0.0.9"}
    ts_channel = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
    bits_channel = "Microsoft-Windows-Bits-Client/Operational"
    other = [
        evtx(4624, 20, "Security", {**logon, "SubjectLogonId": "0x3e7", "TargetLogonId": "0x3E7",
                                    "TargetUserSid": "S-1-5-18", "TargetUserName": "SYSTEM",
                                    "LogonType": "5"}, "2020-01-01T00:00:00Z"),
        evtx(4624, 21, "Security", logon, "2020-01-01T00:00:10Z"),
        evtx(4625, 22, "Security", {**logon, "TargetLogonId": "0x0"}, "2020-01-01T00:00:11Z"),
        evtx(4634, 23, "Security", {"TargetUserSid": _ALICE, "TargetUserName": "alice",
                                    "TargetLogonId": "0x18846", "LogonType": "2"}, "2020-01-01T00:00:40Z"),
        evtx(4688, 24, "Security", {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "HOSTA$",
                                    "SubjectLogonId": "0x3e7", "NewProcessId": "0x190", "ProcessId": "0x64",
                                    "NewProcessName": r"C:\Windows\System32\cmd.exe",
                                    "TargetUserSid": "S-1-0-0", "TargetUserName": "-",
                                    "MandatoryLabel": "S-1-16-16384"}, "2020-01-01T00:00:12Z"),
        evtx(59, 30, bits_channel, {**bits, "bytesTransferred": "0"}, "2020-01-01T00:00:20Z"),
        evtx(60, 31, bits_channel, bits, "2020-01-01T00:00:25Z"),
        evtx(21, 40, ts_channel, session, "2020-01-01T00:00:30Z", user_data=True),
        evtx(24, 41, ts_channel, session, "2020-01-01T00:00:50Z", user_data=True),
        # real accounts: who created a process, and who logged on as whom
        evtx(4688, 55, "Security", {"SubjectUserSid": _ADMIN, "SubjectUserName": "admin",
                                    "SubjectLogonId": "0x18846", "NewProcessId": "0x1a0", "ProcessId": "0x64",
                                    "NewProcessName": r"C:\Windows\System32\whoami.exe",
                                    "TargetUserSid": "S-1-0-0", "TargetUserName": "-"}, "2020-01-01T00:00:19Z"),
        evtx(4624, 56, "Security", {"SubjectUserSid": _ADMIN, "SubjectUserName": "admin",
                                    "SubjectLogonId": "0x18846", "TargetUserSid": _BOB, "TargetUserName": "bob",
                                    "TargetLogonId": "0x2bbbb", "LogonType": "9"}, "2020-01-01T00:00:21Z"),
    ]
    (src / "All_EvtxECmd_Output.json").write_text(
        "\n".join(json.dumps(r) for r in _sysmon_records() + other) + "\n", encoding="utf-8")
    return str(src)


def zeek_source(root) -> str:
    """One Zeek capture: connections, the names they resolve to, the certificate
    of one, and the http and file rows of another."""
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
        "ssl.json": [ssl("Cdns1", "100.101.0.42", "sni-for-a-resolved-address.example", [FP]),
                     ssl("Csni2", "198.51.100.7", "only-the-sni-names-it.example", ["0" * 64])],
        "x509.json": [{"ts": "2024-04-21T06:34:48.870004Z", "fingerprint": FP,
                       "certificate.subject": "CN=scoring-c2.example",
                       "certificate.issuer": "CN=Example CA", "san.dns": ["scoring-c2.example"]}],
        "http.json": [{"ts": "2024-04-21T06:35:00.593202Z", "uid": "Chttp3", "trans_depth": 1,
                       "id.orig_h": "10.0.0.5", "id.resp_h": "172.16.1.20", "id.orig_p": 49200,
                       "id.resp_p": 80, "method": "GET", "host": "www.example.com", "uri": "/x?q=1",
                       "version": "1.1", "user_agent": "UA", "request_body_len": 0,
                       "response_body_len": 100, "status_code": 200, "resp_fuids": ["FdEQ"]}],
        "files.json": [{"ts": "2024-04-21T06:35:01.000000Z", "fuid": "FdEQ", "uid": "Chttp3",
                        "source": "HTTP", "mime_type": "application/x-dosexec", "seen_bytes": 94208,
                        "filename": "evil.exe", "sha256": "a" * 64, "md5": "b" * 32}],
    }
    for name, records in logs.items():
        (src / name).write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return str(src)


def memory_source(root) -> str:
    """A memory image's car.db with a module whose owning process is not in it:
    only its place in memory says there was one."""
    import test_anamnesis_interchange as mem
    image_dir = root / "links-memory" / "IMG-9"
    image_dir.mkdir(parents=True)
    tables = mem._fixture_tables()
    tables["module"].append(
        {"timestamp": "2024-06-01T00:00:09Z", "car_action": "load", "guid": "module-orphan",
         "owning_pid": 999, "owning_offset": 4026531840, "owning_guid": None,
         "link_confidence": None, "source_plugin": "ldrmodules", "source_image": "IMG-9", "native": "{}",
         "pid": 999, "module_name": "hidden.dll", "image_path": r"C:\Users\bob\hidden.dll",
         "base_address": "0x7ffd0000", "hostname": "WORKSTATION1"})
    car_db = str(image_dir / "car.db")
    mem._make_anamnesis_car_db(car_db, mem._load_fixture_model(), tables)
    return car_db


def sources(root) -> list[tuple[str, str, str | None]]:
    """The shared real sources, then the three written here."""
    return _real_sources(root) + [("links-host", host_source(root), None),
                                  ("links-zeek", zeek_source(root), "cap"),
                                  ("links-memory", memory_source(root), None)]


class Build:
    """One source built by the Python pipeline, with what was handed between
    its stages: the events enrichment was given and the events it returned."""

    def __init__(self, name: str, car_dir: str, result: dict, given: list[dict], enriched: list[dict]):
        self.name, self.car_dir, self.result = name, car_dir, result
        self.given, self.enriched = given, enriched


def python_builds(tmp_path, monkeypatch, derive_pass: bool = False) -> list[Build]:
    """Build every source with the Python pipeline. The events are kept as the
    Go binary will read them: through json.dumps, a value JSON cannot carry
    written as str()."""
    calls: list[tuple[list[dict], list[dict]]] = []
    real_enrich = enrich.enrich

    def recording_enrich(events):
        given = json.loads(json.dumps(events, default=str))
        out = real_enrich(events)
        calls.append((given, json.loads(json.dumps(out, default=str))))
        return out

    monkeypatch.setattr(enrich, "enrich", recording_enrich)
    builds = []
    for n, (name, path, host) in enumerate(sources(tmp_path)):
        calls.clear()
        car_dir = str(tmp_path / f"py-{n}")
        result = pipeline.process_file(path, car_dir, default_host=host, derive_pass=derive_pass)
        assert len(calls) == 1, name
        builds.append(Build(name, car_dir, result, *calls[0]))
    return builds


def lines(events: list[dict]) -> str:
    """Events as a stage hands them on: one json.dumps line each."""
    return "".join(json.dumps(ev, default=str) + "\n" for ev in events)
