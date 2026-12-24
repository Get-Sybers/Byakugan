"""Record the Go enrichment's parity vectors from the Python enrichment.

    python tests/gen_go_enrich_vectors.py          # write the vectors
    python tests/gen_go_enrich_vectors.py --check  # exit 1 if they have drifted

go/internal/enrich is the Go port of byakugan/enrich.py. The vectors this
writes (go/internal/enrich/testdata/enrich_vectors.json) hold, for each list
of events, the events enrich() returns, one json.dumps line each. `go test`
replays them, and tests/test_go_enrich.py holds them in step with the Python
module for as long as it exists.

Each case is one source's events, written to exercise one kind of link.
"""
from __future__ import annotations

import copy
import json
import os
import sys

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import enrich  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "enrich", "testdata", "enrich_vectors.json")


def _t(minute: int, second: int = 0) -> str:
    return f"2024-05-01T10:{minute:02d}:{second:02d}Z"


def ev(obj: str, guid, action: str = "create", host="H", **fields) -> dict:
    out = {"car_object": obj, "car_action": action, "source_host": host, "guid": guid, "_native": {}}
    out.update(fields)
    return out


def proc(guid, pid, minute: int | None = 0, **fields) -> dict:
    if minute is not None:
        fields.setdefault("timestamp", _t(minute))
    return ev("process", guid, pid=pid, **fields)


def _owner_cases() -> list[dict]:
    p1 = proc("P1", 100, exe="evil.exe", image_path="C:\\evil.exe", command_line="evil.exe /x",
              user="CORP\\alice", sid="S-1-5-21-1", hostname="WS01", fqdn="ws01.corp", ppid=4)
    return [
        {"name": "owner by the guid the artefact carries, and inheritance fills only blanks",
         "events": [p1,
                    ev("module", "M1", "load", owning_guid_native="P1", timestamp=_t(1), module_name="x.dll"),
                    ev("module", "M2", "load", owning_guid_native="P1", image_path="C:\\x.dll", hostname=""),
                    ev("file", "F1", owning_guid_native="P1", timestamp=_t(1), file_path="C:\\a.txt", user=None),
                    ev("file", "F2", owning_guid_native="P1", user="CORP\\bob", image_path="kept.exe", ppid=9),
                    ev("registry", "R1", "add", owning_guid_native="P1", key="HKLM\\Run", link_confidence="stale"),
                    ev("flow", "C1", owning_guid_native="P1", dest_ip="203.0.113.9", exe=""),
                    ev("thread", "T1", owning_guid_native="P1", src_pid=100),
                    ev("file", "F3", owning_guid_native="UNKNOWN", owning_pid=100, timestamp=_t(2)),
                    ev("file", "F4", owning_guid_native="UNKNOWN"),
                    ev("file", "F5", owning_guid_native="", owning_pid=None),
                    ev("process", "P1", "access", owning_guid_native="P1", pid=100, timestamp=_t(3)),
                    ev("process", "P9", "terminate", owning_pid=100, pid=555, timestamp=_t(4))]},
        {"name": "owner by pid and creation window, with a reused pid and exits",
         "events": [proc("PA", 200, 0, exe="a.exe"), proc("PB", 200, 10, exe="b.exe"),
                    ev("process", "PA", "terminate", pid=200, timestamp=_t(5)),
                    ev("process", "PA", "exit", pid=200, timestamp=_t(8)),
                    ev("file", "before any create", owning_pid=200, timestamp="2024-05-01T09:59:00Z"),
                    ev("file", "inside the first window", owning_pid=200, timestamp=_t(3)),
                    ev("file", "at the exit", owning_pid=200, timestamp=_t(5)),
                    ev("file", "after the exit", owning_pid=200, timestamp=_t(7)),
                    ev("file", "the second process", owning_pid=200, timestamp=_t(12)),
                    ev("file", "no time, two candidates", owning_pid=200),
                    ev("file", "hex pid", owning_pid="0xC8", timestamp=_t(3)),
                    ev("file", "padded text pid", owning_pid=" 200 ", timestamp=_t(3)),
                    ev("file", "float pid", owning_pid=200.9, timestamp=_t(3)),
                    ev("file", "not a pid", owning_pid="pid200", timestamp=_t(3)),
                    ev("file", "hex without prefix", owning_pid="c8", timestamp=_t(3)),
                    ev("file", "another host", "create", "OTHER", owning_pid=200, timestamp=_t(3))]},
        {"name": "one candidate and no timestamp, and pids that are not numbers",
         "events": [proc("PX", "300", None, exe="x.exe"), proc("PY", True, None, exe="one.exe"),
                    proc("PZ", "zzz", 0), proc("PN", None, 0),
                    ev("file", "single candidate", owning_pid=300),
                    ev("file", "text matches int", owning_pid="300", timestamp=_t(1)),
                    ev("file", "pid one", owning_pid=1),
                    ev("file", "empty time", owning_pid=300, timestamp="")]},
        {"name": "an exit with no time, and the earliest of several",
         "events": [proc("PA", 400, 0), ev("process", "PA", "terminate", pid=400),
                    ev("file", "exit time unknown", owning_pid=400, timestamp=_t(9)),
                    proc("PB", 401, 0), ev("process", "PB", "exit", pid=401, timestamp=_t(6)),
                    ev("process", "PB", "terminate", pid=401, timestamp=_t(2)),
                    ev("process", "PB", "terminate", pid=401, timestamp=_t(4)),
                    ev("file", "after the earliest exit", owning_pid=401, timestamp=_t(3)),
                    ev("file", "before the earliest exit", owning_pid=401, timestamp=_t(1))]},
        {"name": "joins never cross hosts",
         "events": [proc("P1", 100, 0, host="A", exe="a.exe"), proc("P1", 100, 0, host="B", exe="b.exe"),
                    ev("file", "FA", host="A", owning_guid_native="P1"),
                    ev("file", "FB", host="B", owning_pid=100, timestamp=_t(1)),
                    ev("file", "FC", host="C", owning_guid_native="P1", owning_pid=100, timestamp=_t(1)),
                    ev("file", "FN", host=None, owning_guid_native="P1"),
                    proc("P2", 7, 0, host=None, exe="nohost.exe"),
                    ev("file", "FM", host=None, owning_pid=7, timestamp=_t(1)),
                    proc("P3", 8, 0, host=1, exe="number host.exe"),
                    ev("file", "equal numbers are one host", host=1.0, owning_pid=8, timestamp=_t(1))]},
    ]


def _parent_cases() -> list[dict]:
    p0 = proc("P0", 4, 0, exe="System", image_path="C:\\Windows\\System", command_line="System /boot")
    return [
        {"name": "a parent by the guid the artefact carries, else by parent pid",
         "events": [p0,
                    proc("C1", 10, 1, _native={"ParentProcessGuid": "P0"}),
                    proc("C2", 11, 1, _native={"ParentProcessGuid": "P0"}, parent_exe="kept.exe",
                         parent_image_path="", parent_command_line=None),
                    proc("C3", 12, 1, _native={"ParentProcessGuid": "GONE"}, parent_pid=4),
                    proc("C4", 13, 1, parent_pid="0x4"),
                    proc("C5", 14, 1, parent_pid="four"),
                    proc("C6", 15, 1, _native={"ParentProcessGuid": "GONE"}),
                    proc("C7", 16, None, parent_pid=4),
                    proc("C8", 17, 1, parent_pid=4, owning_pid=4, owning_guid_native="P0"),
                    proc("C9", 18, 1, _native={"ParentProcessGuid": ""}, parent_pid=999)]},
        {"name": "a process is never its own parent",
         "events": [proc("S1", 300, 0, parent_pid=300, exe="self.exe"),
                    proc("S2", 301, 0, _native={"ParentProcessGuid": "S2"}),
                    proc("S3", 302, 5, parent_pid=302), proc("S4", 302, 1, exe="earlier holder.exe")]},
        {"name": "a parent that had exited is not the parent",
         "events": [proc("PA", 500, 0, exe="a.exe"), ev("process", "PA", "terminate", pid=500, timestamp=_t(2)),
                    proc("K1", 501, 1, parent_pid=500), proc("K2", 502, 3, parent_pid=500)]},
    ]


def _session_cases() -> list[dict]:
    def auth(guid, action, **native):
        return ev("authentication", guid, action, user="alice", _native=native)
    return [
        {"name": "an authentication names the sessions it opened and was asked from",
         "events": [ev("user_session", "S1", "login", login_id="0x1A2B"),
                    ev("user_session", "S2", "login", login_id="0x3E7"),
                    ev("user_session", "S3", "login", login_id="0x0"),
                    ev("user_session", "S4", "login", "OTHER", login_id="0x9999"),
                    auth("A1", "success", TargetLogonId="0x1a2b", SubjectLogonId="0x3e7"),
                    auth("A2", "failure", TargetLogonId="0x1A2B", SubjectLogonId="0x1A2B"),
                    auth("A3", "success", TargetLogonId="0x0", SubjectLogonId="0x0"),
                    auth("A4", "success", TargetLogonId="0x9999", SubjectLogonId="0xdead"),
                    auth("A5", "success", TargetLogonId=None, SubjectLogonId=""),
                    auth("A6", "success", TargetLogonId=6699, SubjectLogonId="0x3e4"),
                    ev("user_session", "S5", "logout", login_id=6699),
                    ev("user_session", "S6", "login", login_id="0x1a2b"),
                    ev("authentication", "A7", "success", _native=None),
                    ev("authentication", "A8", "success")]},
        {"name": "a logout names the login it closes, by LUID or by session id",
         "events": [ev("user_session", "L1", "login", login_id="0xAA", timestamp=_t(0)),
                    ev("user_session", "L2", "login", login_id="0xaa", timestamp=_t(1)),
                    ev("user_session", "L3", "reconnect", timestamp=_t(2), _native={"SessionID": "3"}),
                    ev("user_session", "L4", "unlock", login_id="0xBB", _native={"SessionID": 4}),
                    ev("user_session", "O1", "logout", login_id="0xaa", timestamp=_t(5)),
                    ev("user_session", "O2", "disconnect", timestamp=_t(6), _native={"SessionID": 3}),
                    ev("user_session", "O3", "logout", login_id="0xcc", _native={"SessionID": "4"}),
                    ev("user_session", "O4", "logout", login_id="0xdd", _native={"SessionID": ""}),
                    ev("user_session", "O5", "logout"),
                    ev("user_session", "O6", "lock", login_id="0xaa"),
                    ev("user_session", "O7", "logout", "OTHER", login_id="0xaa")]},
        {"name": "a logout row with no native record gets one",
         "events": [ev("user_session", "L1", "login", login_id="0x1"),
                    {"car_object": "user_session", "car_action": "logout", "source_host": "H",
                     "guid": "O1", "login_id": "0x1", "timestamp": _t(1)}]},
    ]


def _zeek_cases() -> list[dict]:
    def flow(guid, artefact="zeek_conn", **fields):
        return ev("flow", guid, "flow", source_artefact=artefact, **fields)
    return [
        {"name": "http and file rows link to their connection and inherit its context",
         "events": [flow("C1", src_ip="10.0.0.5", src_hostname="ws01", dest_ip="203.0.113.9"),
                    flow(None, src_ip="10.0.0.6", src_hostname="ws02", _native={"uid": "C2"}),
                    flow("C1", src_ip="10.9.9.9", src_hostname="second flow of the uid"),
                    ev("http", "H1", "get", _native={"uid": "C1"}, url_full="http://x/"),
                    ev("http", "H2", "get", _native={"uid": "C1"}, requester_ip_address="kept", hostname=""),
                    ev("file", "F1", _native={"uid": "C2"}, file_name="a.bin"),
                    ev("http", "H3", "get", _native={"uid": "NOPE"}),
                    ev("http", "H4", "get", _native={"uid": ""}),
                    ev("http", "H5", "get", "OTHER", _native={"uid": "C1"}),
                    ev("http", "H6", "get", _native={"uid": 12}),
                    flow(12, src_ip="10.0.0.12")]},
        {"name": "dns, the server name and the certificate label a flow",
         "events": [flow("D1", "zeek_dns", fqdn="c2.example", _native={"answers": ["203.0.113.9", "not an ip", "2001:db8::1"]}),
                    flow("D2", "zeek_dns", fqdn="later.example", _native={"answers": ["203.0.113.9", "198.51.100.7"]}),
                    flow("D3", "zeek_dns", fqdn="", _native={"answers": ["192.0.2.1"]}),
                    flow("D4", "zeek_conn", fqdn="conn is not dns", _native={"answers": ["192.0.2.2"]}),
                    flow("D5", "zeek_dns", fqdn="text.example", _native={"answers": "192.0.2.3"}),
                    flow("D6", "zeek_dns", fqdn="keys.example", _native={"answers": {"192.0.2.4": 1}}),
                    flow("C1", dest_ip="203.0.113.9", src_ip="198.51.100.7"),
                    flow("C2", dest_ip="203.0.113.9", dest_fqdn="kept.example", src_fqdn=""),
                    flow("C3", dest_ip="2001:db8::1"), flow("C4", dest_ip="192.0.2.1"),
                    flow("C5", dest_ip="192.0.2.2"), flow("C6", dest_ip="192.0.2.4"),
                    flow("C7", "zeek_ssl", dest_fqdn="sni.example", application_protocol="tls",
                         _native={"cert_chain_fps": ["FP0", "FP2", "FP1"]}),
                    flow("C7", dest_ip="192.0.2.50"),
                    flow(None, dest_ip="192.0.2.51", _native={"uid": "C8"}),
                    flow(None, "zeek_ssl", dest_fqdn="uid.example", _native={"uid": "C8"}),
                    flow("C9", application_protocol="tls", _native={"cert_chain_fps": ["FP3"]}),
                    flow("C10", application_protocol="tls", _native={"cert_chain_fps": "FP1"}),
                    flow("C11", application_protocol="http", _native={"cert_chain_fps": ["FP1"]}),
                    ev("file", "FP1", source_artefact="zeek_x509", _native={"certificate.subject": "CN=first"}),
                    ev("file", "FP2", source_artefact="zeek_x509", _native={"certificate.subject": "CN=second"}),
                    ev("file", None, source_artefact="zeek_x509", sha256_hash="FP3",
                       _native={"certificate.subject": "CN=by hash"}),
                    ev("file", "FP1", "content", source_artefact="zeek_x509",
                       _native={"certificate.subject": "CN=a later row of the same certificate"}),
                    ev("file", "FP4", source_artefact="zeek_x509", _native={"certificate.subject": ""})]},
        {"name": "addresses that are and are not IPs",
         "events": [flow("D1", "zeek_dns", fqdn="ips.example", _native={"answers": [
                        "192.0.2.10", "192.0.2.010", "192.0.2", "192.0.2.300", " 192.0.2.11", "::1", "fe80::1%eth0",
                        "fe80::1%", "::ffff:192.0.2.12", "2001:DB8::A", "1:2:3:4:5:6:7:8:9", 3232235777, None, ""]}),
                    flow("C1", dest_ip="192.0.2.10"), flow("C2", dest_ip="192.0.2.010"), flow("C3", dest_ip="::1"),
                    flow("C4", dest_ip="fe80::1%eth0"), flow("C5", dest_ip="::ffff:192.0.2.12"),
                    flow("C6", dest_ip="2001:DB8::A"), flow("C7", dest_ip="2001:db8::a"),
                    flow("C8", dest_ip=3232235777), flow("C9", dest_ip=" 192.0.2.11")]},
    ]


def _other_cases() -> list[dict]:
    def bits(guid, eid, transfer, minute=None, **native):
        fields = {} if minute is None else {"timestamp": _t(minute)}
        return ev("flow", guid, "flow", source_artefact="evtx_bits",
                  _native={"EventId": eid, "transferId": transfer, **native}, **fields)
    return [
        {"name": "a file names the process that executed its path",
         "events": [proc("P1", 100, 0, image_path="C:\\Evil.EXE"), proc("P2", 101, 1, image_path="c:\\evil.exe"),
                    proc("P3", 102, 2, exe="only.exe"), proc("P4", 103, 2, image_path="", exe="C:\\Fallback.exe"),
                    ev("process", "P5", "terminate", image_path="C:\\not a create.exe"),
                    ev("file", "F1", file_path="c:\\EVIL.exe"), ev("file", "F2", file_path="ONLY.EXE"),
                    ev("file", "F3", file_path="C:\\fallback.exe"), ev("file", "F4", file_path="C:\\not a create.exe"),
                    ev("file", "F5", file_path=""), ev("file", "F6", "create", "OTHER", file_path="c:\\evil.exe"),
                    {"car_object": "file", "car_action": "create", "source_host": "H", "guid": "F7",
                     "file_path": "only.exe"}]},
        {"name": "a BITS stop names the start of its transfer",
         "events": [bits("B1", 59, "{T1}", 1), bits("B2", 59, "{t1}", 3), bits("B3", "60", "{T1}", 4, bytes=10),
                    bits("B4", 60, "{T1}", 0), bits("B5", 60, "{T2}", 4), bits("B6", "0x3c", "{T1}", 2),
                    bits("B7", 59, "{T3}"), bits("B8", 59, "{T3}"), bits("B9", 60, "{T3}"),
                    bits("B10", 59, "{T4}"), bits("B11", 60, "{T4}"),
                    bits("B12", 60, ""), bits("B13", 61, "{T1}", 5), bits("B14", "sixty", "{T1}", 5),
                    ev("flow", "B15", "flow", source_artefact="evtx_other", timestamp=_t(5),
                       _native={"EventId": 60, "transferId": "{T1}"}),
                    bits("B16", 60, "{T1}", 5, host="OTHER") if False else
                    ev("flow", "B16", "flow", "OTHER", source_artefact="evtx_bits", timestamp=_t(5),
                       _native={"EventId": 60, "transferId": "{T1}"})]},
        {"name": "well-known accounts get one name",
         "events": [ev("process", "P1", sid="S-1-5-18", user=""), ev("process", "P2", sid="S-1-5-18", user="Local System"),
                    ev("process", "P3", sid="S-1-5-18", user="  NT AUTHORITY  "), ev("process", "P4", sid="S-1-5-18", user="CORP\\bob"),
                    ev("process", "P5", sid="S-1-5-19", user=None), ev("process", "P6", sid="S-1-5-20", user="networkservice"),
                    ev("process", "P7", sid="s-1-5-18", user=""), ev("process", "P8", sid="S-1-5-21-7", user=""),
                    ev("file", "F1", uid="S-1-5-18", user="SystemProfile"), ev("file", "F2", sid="", uid="S-1-5-19"),
                    ev("module", "M1", "load", sid="S-1-5-18"), ev("process", "P9", sid=None, uid=None, user=""),
                    ev("process", "P10", sid="S-1-5-18", user=18), ev("file", "F3", sid="S-1-5-18", uid="S-1-5-19", user="")]},
        {"name": "the identifiers in native are lifted into their columns",
         "events": [ev("file", "F1", _native={"p": "\\\\?\\Volume{09931F21-0000-4000-8000-0123456789ab}\\x",
                                              "gw": "00-11-22-33-44-55",
                                              "k": "USBSTOR\\Disk&Ven_S&Prod_E\\AA0102&0"}),
                    ev("file", "F2", volume_guid="kept", mac_address="kept", device_serial="kept",
                       _native={"p": "Volume{09931f21-0000-4000-8000-0123456789ab}", "gw": "00:11:22:33:44:55",
                                "k": "USBSTOR#Disk&Ven_S#BB0304&0"}),
                    ev("file", "F3", volume_guid="", mac_address=None,
                       _native={"a": "Volume{aaaaaaaa-0000-4000-8000-000000000001}",
                                "b": "Volume{bbbbbbbb-0000-4000-8000-000000000002}",
                                "m": ["0a:0b:0c:0d:0e:0f", "02:00:00:00:00:01"]}),
                    ev("file", "F4", _native=None),
                    ev("registry", "R5", "add", _native="Volume{cccccccc-0000-4000-8000-000000000003}"),
                    {"car_object": "file", "car_action": "create", "source_host": "H", "guid": "F6"}]},
        {"name": "a remote thread names the process it was injected into",
         "events": [proc("P1", 100, 0), proc("P2", 101, 0),
                    ev("thread", "T1", "remote_create", owning_guid_native="P1", _native={"TargetProcessGuid": "P2"}),
                    ev("thread", "T2", "remote_create", owning_guid_native="P1", _native={"TargetProcessGuid": "P1"}),
                    ev("thread", "T3", "remote_create", _native={"TargetProcessGuid": "P2"}),
                    ev("thread", "T4", "remote_create", owning_guid_native="P1", _native={"TargetProcessGuid": "GONE"}),
                    ev("thread", "T5", "create", owning_guid_native="P1", _native={"TargetProcessGuid": ""}),
                    ev("module", "M1", "load", owning_guid_native="P1", _native={"TargetProcessGuid": "P2"})]},
        {"name": "rows of one event are folded before anything is linked",
         "events": [dict(proc("P1", 100, 0, exe="evil.exe"), source_artefact="a"),
                    dict(proc("P1", 100, 0, user="CORP\\alice"), source_artefact="b"),
                    ev("file", "F1", owning_guid_native="P1"), ev("file", "F1", owning_pid=100, timestamp=_t(1))]},
        {"name": "rows with nothing to link",
         "events": [ev("driver", "D1", "load"), ev("email", "E1", "delete"), ev("service", "S1", "start"),
                    ev("socket", "K1"), ev("registry", "R1", "add"), ev("module", "M1", "load")]},
        {"name": "no events", "events": []},
    ]


def _edge_cases() -> list[dict]:
    big = 2 ** 53
    nan = float("nan")
    bare = {"source_host": "H"}
    return [
        {"name": "times that are numbers order by value, exactly",
         "events": [proc("PA", 600, None, timestamp=5), proc("PB", 600, None, timestamp=7.5),
                    ev("process", "PA", "terminate", pid=600, timestamp=6.5),
                    ev("file", "between", owning_pid=600, timestamp=6),
                    ev("file", "after a numeric exit", owning_pid=600, timestamp=7),
                    ev("file", "at the float", owning_pid=600, timestamp=7.5),
                    ev("file", "true is one", owning_pid=600, timestamp=True),
                    proc("PC", 601, None, timestamp=big + 1),
                    ev("file", "one below a large create", owning_pid=601, timestamp=big),
                    ev("file", "the float beside a large create", owning_pid=601, timestamp=float(big)),
                    ev("file", "at a large create", owning_pid=601, timestamp=big + 1),
                    ev("file", "an infinite time", owning_pid=601, timestamp=float("inf"))]},
        {"name": "times that are blank in other ways are no time",
         "events": [proc("PA", 610, None, timestamp=0), proc("PB", 611, None, timestamp=False),
                    proc("PC", 611, None, timestamp=[]), proc("PD", 612, 0),
                    ev("file", "one candidate, time zero", owning_pid=610, timestamp=0),
                    ev("file", "two candidates, no time", owning_pid=611, timestamp=""),
                    ev("file", "blank creates sort first", owning_pid=611, timestamp=_t(1)),
                    ev("file", "a time of zero is no time", owning_pid=612, timestamp=0.0)]},
        {"name": "values that are present are not blanks, and only blanks are filled",
         "events": [proc("P1", 700, 0, ppid=0, user=False, hostname=0, exe="o.exe"),
                    ev("file", "F1", owning_guid_native="P1", ppid=None, user="", hostname=None),
                    ev("file", "F2", owning_guid_native="P1", ppid=0, user=0, hostname=False),
                    proc("P2", 701, 1, parent_pid=700, parent_exe=0)]},
        {"name": "guids that are not text are compared as text",
         "events": [proc(12, 800, 0, exe="int guid.exe"), proc(1.5, 801, 0, exe="float guid.exe"),
                    proc(True, 802, 0, exe="bool guid.exe"), proc(None, 803, 0, exe="no guid.exe"),
                    ev("file", "F1", owning_guid_native="12"), ev("file", "F2", owning_guid_native=12),
                    ev("file", "F3", owning_guid_native=1.5), ev("file", "F4", owning_guid_native="True"),
                    ev("file", "F5", owning_guid_native="true"), ev("file", "F6", owning_guid_native=12.0),
                    ev("process", 12, "terminate", pid=800, timestamp=_t(3)),
                    ev("file", "F7", owning_pid=800, timestamp=_t(5)),
                    ev("process", "None", "exit", pid=803, timestamp=_t(3)),
                    ev("file", "F8", owning_pid=803, timestamp=_t(5)),
                    ev("thread", "T1", "remote_create", owning_guid_native=1.5, _native={"TargetProcessGuid": 12})]},
        {"name": "an owner found by guid wins over the pid, and what is not found changes nothing",
         "events": [proc("P1", 900, 0, exe="by guid.exe"), proc("P2", 901, 0, exe="by pid.exe"),
                    ev("file", "F1", owning_guid_native="P1", owning_pid=901, timestamp=_t(1)),
                    ev("file", "F2", owning_guid_native="GONE", owning_pid=999, timestamp=_t(1),
                       link_confidence="stale", owning_guid="stale"),
                    ev("file", "F3", link_confidence="stale"),
                    proc("P3", 902, 1, parent_pid=999, parent_guid="stale", link_confidence="stale")]},
        {"name": "rows of any object feed the dns, server name and certificate lookups",
         "events": [ev("socket", "K1", source_artefact="zeek_dns", fqdn="socket.example",
                       _native={"answers": ["192.0.2.77"]}),
                    ev("http", None, "get", source_artefact="zeek_ssl", dest_fqdn="http-sni.example",
                       _native={"uid": "CU1"}),
                    ev("process", "FPX", "access", source_artefact="zeek_x509",
                       _native={"certificate.subject": "CN=process row"}),
                    ev("flow", "CU1", "flow", dest_ip="192.0.2.78"),
                    ev("flow", "CU2", "flow", dest_ip="192.0.2.77", application_protocol="tls",
                       _native={"cert_chain_fps": {"FPX": 1}}),
                    ev("flow", None, "flow", dest_ip="192.0.2.77", _native={"uid": "CU1"}),
                    ev("flow", None, "flow", dest_ip="192.0.2.79", _native={"uid": "CU1"}),
                    ev("flow", "CU5", "flow", src_ip="192.0.2.77", dest_ip="192.0.2.77", dest_fqdn="kept.example")]},
        {"name": "rows that lack a native record",
         "events": [dict(bare, car_object="thread", car_action="remote_create", guid="T1"),
                    dict(bare, car_object="user_session", car_action="logout", guid="O1"),
                    dict(bare, car_object="user_session", car_action="disconnect", guid="O2", login_id="0x77"),
                    dict(bare, car_object="user_session", car_action="login", guid="L1", login_id="0x78"),
                    dict(bare, car_object="user_session", car_action="logout", guid="O3", login_id="0x78"),
                    dict(bare, car_object="authentication", car_action="success", guid="A1"),
                    dict(bare, car_object="flow", car_action="flow", guid=None),
                    dict(bare, car_object="process", car_action="create", guid="P1", pid=5),
                    dict(bare, car_object="http", car_action="get", guid="H1"),
                    {"car_object": "file", "car_action": "create", "guid": "F1"},
                    {"car_object": "process", "car_action": "create", "guid": "P2", "pid": 6},
                    {"car_object": "file", "car_action": "create", "guid": "F2", "owning_pid": 6}]},
        {"name": "pids that are not plain numbers",
         "events": [proc("P1", 5, 0), ev("file", "F1", owning_pid=nan, timestamp=_t(1)),
                    proc("P2", float("nan"), 0), ev("file", "F2", owning_pid=5.99, timestamp=_t(1)),
                    proc("P3", -0.0, 0, exe="zero.exe"), ev("file", "F3", owning_pid="-0", timestamp=_t(1)),
                    proc("P4", 10 ** 30, 0, exe="huge.exe"), ev("file", "F4", owning_pid=str(10 ** 30), timestamp=_t(1)),
                    proc("P5", 10, 0, exe="ten.exe"), ev("file", "F5", owning_pid="1_0", timestamp=_t(1)),
                    ev("file", "F6", owning_pid="+10", timestamp=_t(1)), ev("file", "F7", owning_pid="0x_a", timestamp=_t(1)),
                    ev("file", "F8", owning_pid=[5], timestamp=_t(1)), ev("file", "F9", owning_pid={"a": 1}, timestamp=_t(1)),
                    ev("file", "F10", owning_pid="", timestamp=_t(1)), ev("file", "F11", owning_pid=False, timestamp=_t(1)),
                    ev("file", "F12", owning_pid="0X0A", timestamp=_t(1)), ev("file", "F13", owning_pid="1__0", timestamp=_t(1)),
                    ev("file", "F14", owning_pid="a", timestamp=_t(1)), ev("file", "F15", owning_pid="1e1", timestamp=_t(1))]},
        {"name": "a host that is NaN joins nothing",
         "events": [proc("P1", 50, 0, host=float("nan"), exe="nan host.exe"),
                    ev("file", "F1", host=float("nan"), owning_pid=50, owning_guid_native="P1", timestamp=_t(1)),
                    ev("process", "P1", "terminate", host=float("nan"), pid=50, timestamp=_t(2)),
                    ev("user_session", "S1", "login", host=float("nan"), login_id="0x1"),
                    ev("user_session", "S2", "logout", host=float("nan"), login_id="0x1")]},
    ]


def _error_cases() -> list[dict]:
    return [
        {"name": "an owning pid that is infinite", "events": [ev("file", "F1", owning_pid=float("inf"))]},
        {"name": "a pid that is infinite", "events": [proc("P1", float("-inf"), 0)]},
        {"name": "a native record that is null, on a file whose path a process ran",
         "events": [proc("P1", 100, 0, image_path="C:\\x.exe"),
                    ev("file", "F1", file_path="c:\\X.EXE", _native=None)]},
        {"name": "a login whose native record is null, closed by a logout",
         "events": [ev("user_session", "L1", "login", login_id="0x1", _native=None),
                    ev("user_session", "O1", "logout", login_id="0x1")]},
        {"name": "dns answers that are true", "events": [ev("flow", "D1", "flow", source_artefact="zeek_dns",
                                                           fqdn="x.example", _native={"answers": True})]},
        {"name": "an object the model does not have", "events": [ev("nope", "X1")]},
        {"name": "creation times of different kinds cannot be ordered",
         "events": [proc("P1", 100, None, timestamp="2024"), proc("P2", 100, None, timestamp=2024)]},
        {"name": "a native record that is a list, on an authentication",
         "events": [ev("authentication", "A1", "success", _native=[1])]},
        {"name": "a host that is a list", "events": [proc("P1", 100, 0, host=["H"])]},
        {"name": "a native record that is text, on a file", "events": [ev("file", "F1", _native="text")]},
        {"name": "dns answers that cannot be iterated",
         "events": [ev("flow", "D1", "flow", source_artefact="zeek_dns", fqdn="x.example", _native={"answers": 5})]},
        {"name": "a certificate chain that cannot be iterated",
         "events": [ev("file", "FP1", source_artefact="zeek_x509", _native={"certificate.subject": "CN=x"}),
                    ev("flow", "C1", "flow", application_protocol="tls", _native={"cert_chain_fps": 7})]},
        {"name": "a logout whose native record is null",
         "events": [ev("user_session", "O1", "logout", _native=None)]},
        {"name": "an exit time that cannot be compared with the event's",
         "events": [proc("P1", 100, 0), ev("process", "P1", "terminate", pid=100, timestamp=5),
                    ev("file", "F1", owning_pid=100, timestamp=_t(1))]},
    ]


def _cases() -> list[dict]:
    return (_owner_cases() + _parent_cases() + _session_cases() + _zeek_cases() + _other_cases()
            + _edge_cases())


def build() -> dict:
    """Every case with the events the Python enrichment returns for it."""
    doc: dict = {"generated_by": "python tests/gen_go_enrich_vectors.py", "cases": [], "error_cases": []}
    for case in _cases():
        out = enrich.enrich(copy.deepcopy(case["events"]))
        doc["cases"].append({"name": case["name"], "events": case["events"],
                             "enriched": [json.dumps(e) for e in out]})
    for case in _error_cases():
        try:
            enrich.enrich(copy.deepcopy(case["events"]))
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError) as exc:
            doc["error_cases"].append({"name": case["name"], "events": case["events"],
                                       "raises": type(exc).__name__})
        else:
            raise AssertionError(f"{case['name']}: the Python enrichment accepted it")
    return doc


def render() -> str:
    return json.dumps(build(), indent=1) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    text = render()
    if "--check" in argv:
        try:
            with open(VECTORS, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != text:
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/enrich.py: "
                  "run python tests/gen_go_enrich_vectors.py")
            return 1
        print("go enrich vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
