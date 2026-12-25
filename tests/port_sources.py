"""Sources written to make the engine's later stages do everything they can do,
and the engine's builds of them.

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
import subprocess

import golden
from engine import pipeline, sibling_binary
from go_engine import _binary
from processed_fixtures import write_framework_tree

FP = "bac9e9e2d4e38c7716fc17dcd701dd45e226cd9b623f21e9a145921fb5b6dc4d"
_HASHES = "SHA256=" + "a" * 64 + ",MD5=" + "b" * 32
_ADMIN, _ALICE, _BOB = "S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1000", "S-1-5-21-1-2-3-1001"


def evtx(eid: int, rid: int, channel: str, data: dict, when: str, user_data: bool = False) -> dict:
    """One event-log record in the EvtxECmd shape."""
    body = ({"UserData": {"EventXML": data}} if user_data
            else {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}})
    return {"EventId": eid, "Channel": channel, "Computer": "HOSTA", "EventRecordId": rid,
            "TimeCreated": when, "Payload": json.dumps(body)}


def sysmon(eid: int, rid: int, data: dict) -> dict:
    """One Sysmon record as EvtxECmd writes it."""
    payload = {"EventData": {"Data": [{"@Name": k, "#text": v} for k, v in data.items()]}}
    return {"EventId": eid, "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "HOSTA",
            "Provider": "Microsoft-Windows-Sysmon", "EventRecordId": rid,
            "TimeCreated": f"2020-01-01T00:00:0{rid}Z", "Payload": json.dumps(payload)}


def sysmon_source(root) -> str:
    src = root / "sysmon"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [
        sysmon(1, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000", "CommandLine": "evil.exe /x",
                       "User": r"CORP\alice", "Hashes": "SHA256=" + "a" * 64 + ",MD5=" + "b" * 32,
                       "ParentProcessGuid": "{LOST}", "ParentProcessId": "4",
                       "ParentImage": r"C:\Windows\explorer.exe"}),
        sysmon(7, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "ImageLoaded": r"C:\x.dll",
                       "Hashes": "SHA256=" + "a" * 64, "Signed": "false"}),
        sysmon(3, 3, {**proc, "UtcTime": "2020-01-01 00:00:03.000", "User": r"CORP\alice",
                       "Protocol": "tcp", "SourceIp": "10.0.0.5", "SourcePort": "49152",
                       "DestinationIp": "203.0.113.9", "DestinationPort": "443"}),
        sysmon(11, 4, {**proc, "UtcTime": "2020-01-01 00:00:04.000",
                        "TargetFilename": r"C:\Users\alice\caf\u00e9.txt"}),
        sysmon(13, 5, {**proc, "UtcTime": "2020-01-01 00:00:05.000", "EventType": "SetValue",
                        "TargetObject": r"HKLM\Software\Run\evil", "Details": r"C:\evil.exe"}),
    ]
    (src / "Sysmon_EvtxECmd_Output.json").write_text(
        "\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return str(src)


def anamnesis_source(root) -> str:
    import test_anamnesis_interchange as mem
    image_dir = root / "memory" / "IMG-7"
    image_dir.mkdir(parents=True)
    car_db = str(image_dir / "car.db")
    mem._make_anamnesis_car_db(car_db, mem._load_fixture_model(), mem._fixture_tables())
    return car_db


def real_sources(root) -> list[tuple[str, str, str | None]]:
    tree = root / "processed"
    tree.mkdir()
    write_framework_tree(tree)
    sources = pipeline.discover_sources(str(tree))
    assert len(sources) >= 5, sources
    return sources + [("sysmon", sysmon_source(root), None),
                      ("anamnesis", anamnesis_source(root), None)]


def _sysmon_records() -> list[dict]:
    explorer = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\Windows\explorer.exe"}
    evil = {"ProcessGuid": "{P-2}", "ProcessId": "200", "Image": r"C:\evil.exe"}
    return [
        sysmon(1, 1, {**explorer, "UtcTime": "2020-01-01 00:00:01.000", "User": r"CORP\alice",
                       "CommandLine": "explorer.exe", "LogonId": "0x18846"}),
        sysmon(1, 2, {**evil, "UtcTime": "2020-01-01 00:00:02.000", "CommandLine": "evil.exe /x",
                       "ParentProcessGuid": "{P-1}", "ParentProcessId": "100"}),
        sysmon(1, 3, {"ProcessGuid": "{P-3}", "ProcessId": "300", "Image": r"C:\orphan.exe",
                       "UtcTime": "2020-01-01 00:00:03.000", "ParentProcessGuid": "{LOST}",
                       "ParentProcessId": "100"}),
        sysmon(7, 4, {**evil, "UtcTime": "2020-01-01 00:00:04.000", "ImageLoaded": r"C:\x.dll"}),
        sysmon(3, 5, {**evil, "UtcTime": "2020-01-01 00:00:05.000", "Protocol": "tcp",
                       "SourceIp": "10.0.0.5", "SourcePort": "49152",
                       "DestinationIp": "203.0.113.9", "DestinationPort": "443"}),
        sysmon(11, 6, {**explorer, "UtcTime": "2020-01-01 00:00:06.000", "TargetFilename": r"C:\EVIL.exe"}),
        sysmon(8, 7, {"UtcTime": "2020-01-01 00:00:07.000", "SourceProcessGuid": "{P-2}",
                       "SourceProcessId": "200", "SourceImage": r"C:\evil.exe",
                       "TargetProcessGuid": "{P-1}", "TargetProcessId": "100",
                       "TargetImage": r"C:\Windows\explorer.exe", "NewThreadId": "4242",
                       "StartAddress": "0x00007FF6A0000000"}),
        sysmon(5, 8, {**evil, "UtcTime": "2020-01-01 00:00:08.000"}),
        sysmon(13, 9, {**evil, "UtcTime": "2020-01-01 00:00:09.000", "EventType": "SetValue",
                        "TargetObject": r"HKLM\Software\Run\evil", "Details": r"C:\evil.exe"}),
        # a process of known bytes whose parent no record shows, and the file of those bytes
        sysmon(1, 50, {"ProcessGuid": "{P-5}", "ProcessId": "500", "Image": r"C:\dropped.exe",
                        "Hashes": _HASHES, "UtcTime": "2020-01-01 00:00:14.000",
                        "ParentProcessGuid": "{P-GONE}", "ParentProcessId": "998", "ParentImage": r"C:\gone.exe"}),
        sysmon(23, 51, {**explorer, "UtcTime": "2020-01-01 00:00:15.000", "TargetFilename": r"C:\dropped.exe",
                         "Hashes": _HASHES}),
        sysmon(10, 52, {"UtcTime": "2020-01-01 00:00:16.000", "SourceProcessGUID": "{P-1}",
                         "SourceProcessId": "100", "SourceImage": r"C:\Windows\explorer.exe",
                         "TargetProcessGUID": "{P-5}", "TargetProcessId": "500",
                         "TargetImage": r"C:\dropped.exe", "GrantedAccess": "0x1010", "CallTrace": "ntdll.dll+a"}),
        # rows that name processes no record shows: an owner, and an injection target
        sysmon(11, 53, {"ProcessGuid": "{P-LOST}", "ProcessId": "999", "Image": r"C:\lost.exe",
                         "UtcTime": "2020-01-01 00:00:17.000", "TargetFilename": r"C:\written-by-lost.txt"}),
        sysmon(8, 54, {"UtcTime": "2020-01-01 00:00:18.000", "SourceProcessGuid": "{P-1}",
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


def bulk_source(root, seed: int, records: int = 3000) -> str:
    """One host's event log, written at random from a seed: a few dozen
    processes whose pids are reused, each with a parent that may or may not be
    in the log, and files, modules, connections, registry values, opened
    processes, injected threads, logons and logoffs spread over a few seconds,
    so that many rows share a time, a pid, a hash or an account. What the
    small sources cannot show is whether two engines break ties alike."""
    import random
    rng = random.Random(seed)
    src = root / f"bulk-{seed}"
    src.mkdir()
    procs: list[dict] = []
    hashes = ["SHA256=" + f"{i:064x}" + ",MD5=" + f"{i:032x}" for i in range(1, 9)]
    sids = ["S-1-5-18", "S-1-5-19"] + [f"S-1-5-21-1-2-3-{1000 + i}" for i in range(6)]

    def when() -> tuple[str, str]:
        second, milli = rng.randrange(0, 40), rng.choice([0, 0, 0, 250, 500])
        return (f"2020-01-01 00:00:{second:02d}.{milli:03d}", f"2020-01-01T00:00:{second:02d}Z")

    def proc(gone: bool = False) -> dict:
        """A process of the log; now and then one whose creation is not in it
        (it may still end in it); and, where `gone` allows, one that is never
        a row itself, with a pid no process has."""
        roll = rng.random()
        if procs and roll < 0.88:
            return rng.choice(procs)
        if gone and roll > 0.96:
            n = rng.randrange(4)
            return {"ProcessGuid": "{GONE-%d}" % n, "ProcessId": str(900 + n), "Image": r"C:\gone%d.exe" % n}
        n = rng.randrange(5)
        return {"ProcessGuid": "{LOST-%d}" % n, "ProcessId": str(rng.randrange(100, 140)), "Image": r"C:\lost%d.exe" % n}

    out = []
    for rid in range(1, records + 1):
        utc, iso = when()
        kind = rng.choices(["create", "file", "module", "flow", "registry", "access", "thread", "end",
                            "delete", "logon", "logoff", "new"], [8, 14, 10, 8, 8, 4, 4, 3, 4, 5, 4, 3])[0]
        if kind == "create" or not procs:
            p = {"ProcessGuid": "{P-%d}" % len(procs), "ProcessId": str(rng.randrange(100, 140)),
                 "Image": r"C:\bin\tool%d.exe" % rng.randrange(12)}
            parent = proc(gone=True)
            data = {**p, "UtcTime": utc, "CommandLine": f"tool /{rid}", "User": rf"CORP\user{rng.randrange(4)}",
                    "ParentProcessGuid": parent["ProcessGuid"], "ParentProcessId": parent["ProcessId"],
                    "ParentImage": parent["Image"]}
            if rng.random() < 0.6:
                data["Hashes"] = rng.choice(hashes)
            procs.append(p)
            out.append(sysmon(1, rid, data))
        elif kind == "file":
            out.append(sysmon(11, rid, {**proc(gone=True), "UtcTime": utc, "TargetFilename": rng.choice(
                [r"C:\bin\TOOL%d.exe" % rng.randrange(12), r"C:\Users\u\f%d.txt" % rng.randrange(30)])}))
        elif kind == "delete":
            out.append(sysmon(23, rid, {**proc(), "UtcTime": utc, "Hashes": rng.choice(hashes),
                                         "TargetFilename": r"C:\bin\tool%d.exe" % rng.randrange(12)}))
        elif kind == "module":
            out.append(sysmon(7, rid, {**proc(gone=True), "UtcTime": utc, "ImageLoaded": r"C:\lib%d.dll" % rng.randrange(9),
                                        "Hashes": rng.choice(hashes)}))
        elif kind == "flow":
            out.append(sysmon(3, rid, {**proc(), "UtcTime": utc, "Protocol": "tcp", "SourceIp": "10.0.0.5",
                                        "SourcePort": str(rng.randrange(49152, 49160)),
                                        "DestinationIp": f"203.0.113.{rng.randrange(1, 9)}", "DestinationPort": "443"}))
        elif kind == "registry":
            out.append(sysmon(13, rid, {**proc(), "UtcTime": utc, "EventType": "SetValue",
                                         "TargetObject": r"HKLM\Software\Run\v%d" % rng.randrange(9),
                                         "Details": f"value {rid}"}))
        elif kind == "end":
            out.append(sysmon(5, rid, {**proc(), "UtcTime": utc}))
        elif kind in ("access", "thread"):
            a, b = proc(), proc(gone=True)
            if kind == "access":
                out.append(sysmon(10, rid, {
                    "UtcTime": utc, "SourceProcessGUID": a["ProcessGuid"], "SourceProcessId": a["ProcessId"],
                    "SourceImage": a["Image"], "TargetProcessGUID": b["ProcessGuid"],
                    "TargetProcessId": b["ProcessId"], "TargetImage": b["Image"], "GrantedAccess": "0x1010"}))
            else:
                out.append(sysmon(8, rid, {
                    "UtcTime": utc, "SourceProcessGuid": a["ProcessGuid"], "SourceProcessId": a["ProcessId"],
                    "SourceImage": a["Image"], "TargetProcessGuid": b["ProcessGuid"],
                    "TargetProcessId": b["ProcessId"], "TargetImage": b["Image"],
                    "NewThreadId": str(rid), "StartAddress": "0x%X" % rng.randrange(1 << 20)}))
        elif kind == "new":
            out.append(evtx(4688, rid, "Security", {
                "SubjectUserSid": rng.choice(sids), "SubjectUserName": "u", "SubjectLogonId": "0x%x" % rng.randrange(1, 12),
                "NewProcessId": hex(rng.randrange(100, 140)), "ProcessId": hex(rng.randrange(100, 140)),
                "NewProcessName": r"C:\bin\tool%d.exe" % rng.randrange(12), "TargetUserSid": "S-1-0-0",
                "TargetUserName": "-"}, iso))
        else:
            luid = rng.choice(["0x3e7", "0x0"] + ["0x%x" % n for n in range(1, 12)])
            data = {"SubjectUserSid": rng.choice(sids), "SubjectUserName": "u", "SubjectLogonId": rng.choice(["0x3E7", "0x5"]),
                    "TargetUserSid": rng.choice(sids), "TargetUserName": "t", "TargetLogonId": luid, "LogonType": "2"}
            out.append(evtx(4624 if kind == "logon" else 4634, rid, "Security", data, iso))
    (src / "Bulk_EvtxECmd_Output.json").write_text("\n".join(json.dumps(r) for r in out) + "\n", encoding="utf-8")
    return str(src)


def sources(root) -> list[tuple[str, str, str | None]]:
    """The shared real sources, then the three written here."""
    return real_sources(root) + [("links-host", host_source(root), None),
                                  ("links-zeek", zeek_source(root), "cap"),
                                  ("links-memory", memory_source(root), None)]


class Build:
    """One source built by the engine: its tree, the summary the build
    printed, and the events its files parse to, before enrichment."""

    def __init__(self, name: str, path: str, host: str | None, car_dir: str, result: dict, parsed: str):
        self.name, self.path, self.host, self.car_dir, self.result = name, path, host, car_dir, result
        self.parsed = parsed

    def record(self, root) -> dict:
        """The build as the record holds it: what was printed, with the
        directories it names stood in for, and every file of the tree."""
        printed = json.dumps(self.result).replace(self.car_dir, "OUT").replace(str(root), "ROOT")
        return {"printed": printed, "tree": golden.tree(self.car_dir)}


def build(name: str, path: str, host: str | None, car_dir: str, derive_pass: bool = False) -> Build:
    """One source, built by the engine."""
    args = ["--in", path] + (["--host", host] if host is not None else [])
    sibling_binary("byakugan-anamnesis", "anamnesis")         # a memory image's rows are read by it
    parsed = subprocess.run([_binary(), "build", *args, "--out", car_dir + "-parsed", "--parsed"],
                            capture_output=True, text=True, encoding="utf-8")
    assert parsed.returncode == 0, (name, parsed.stderr)
    result = pipeline.process_file(path, car_dir, default_host=host, derive_pass=derive_pass)
    return Build(name, path, host, car_dir, result, parsed.stdout)


def builds(root, derive_pass: bool = False) -> list[Build]:
    """Every source, built by the engine."""
    return [build(name, path, host, str(root / f"car-{n}"), derive_pass)
            for n, (name, path, host) in enumerate(sources(root))]


def lines(events: list[dict]) -> str:
    """Events as a stage hands them on: one json.dumps line each."""
    return "".join(json.dumps(ev, default=str) + "\n" for ev in events)
