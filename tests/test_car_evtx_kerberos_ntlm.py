"""Tests for the evtx_kerberos_ntlm map: Security 4768 / 4769 / 4771 (Kerberos)
and 4776 (NTLM credential validation) -> authentication.

The 4776 rows, and the logon-id rows further down, are REAL goevtx output: the
`Security.evtx` the go-evtx library ships as test data (739 events, host
`TestComputer`), parsed by `gowindowlicker goevtx`. They carry the one fact the
synthetic EvtxECmd rows cannot: goevtx renders a hex-typed field in decimal.

No Kerberos event (4768/4769/4771) occurs in any evidence on hand. Those rows
are SYNTHETIC, built from the documented event schema in the EvtxECmd shape.
"""
import json

from byakugan import enrich
from go_engine import go_events, go_normalize

MAP = "evtx_kerberos_ntlm"


def _payload(data):
    return json.dumps({"EventData": {"Data": [
        {"@Name": k, "#text": v} for k, v in data.items()]}})


def _evtx(event_id, data, computer="DC01.contoso.local"):
    """A synthetic record in the EvtxECmd JSON shape."""
    return {"EventId": event_id, "Channel": "Security", "Computer": computer,
            "EventRecordId": "9001", "TimeCreated": "2026-03-04T09:15:02.1234567+00:00",
            "Payload": _payload(data)}


def _goevtx(event_id, record_id, when, data):
    """A real goevtx row of the go-evtx Security.evtx, Payload re-rendered."""
    return {"EventId": event_id, "Level": 0, "Provider": "Microsoft-Windows-Security-Auditing",
            "Channel": "Security", "Computer": "TestComputer", "EventRecordId": record_id,
            "TimeCreated": when, "UserId": "", "MapDescription": None,
            "SourceFile": "Security.evtx", "Payload": _payload(data)}


# --- NTLM 4776: real goevtx rows --------------------------------------------

_4776 = {"PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
         "TargetUserName": "user", "Workstation": "TESTCOMPUTER"}


def test_real_4776_failure_is_authentication_failure():
    rec = _goevtx(4776, 31901, "2019-02-06T14:25:21.247198343Z",
                  dict(_4776, Status="3221225578"))          # 0xC000006A, in decimal
    ev = go_normalize(MAP, rec)
    assert ev["car_object"] == "authentication" and ev["car_action"] == "failure"
    assert ev["target_user"] == "user"
    assert ev["hostname"] == "TESTCOMPUTER"                  # the client's own name for itself
    assert ev["auth_service"] == "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"
    assert ev["method"] == "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"
    assert ev["decision_reason"] == "0xc000006a"             # wrong password, one rendering
    assert ev["guid"] == "authentication-TestComputer-Security-31901"
    assert ev["source_host"] == "TestComputer"
    # 4776 names no calling process and no target machine: honest nulls
    for null in ("user", "uid", "ad_domain", "auth_target", "target_uid", "app_name"):
        assert ev.get(null) is None, null


def test_real_4776_success_is_authentication_success():
    rec = _goevtx(4776, 32203, "2019-02-07T11:26:57.468735933Z", dict(_4776, Status="0"))
    ev = go_normalize(MAP, rec)
    assert ev["car_action"] == "success"
    assert "decision_reason" not in ev or ev["decision_reason"] is None
    assert ev["_native"]["Status"] == "0x0"


def test_4776_status_reads_the_same_in_every_rendering():
    # EvtxECmd upper-case hex, Plaso lower-case hex and goevtx decimal
    for status in ("0xC000006A", "0xc000006a", "3221225578"):
        ev = go_normalize(MAP, _evtx(4776, dict(_4776, Status=status)))
        assert ev["car_action"] == "failure" and ev["decision_reason"] == "0xc000006a", status
    for status in ("0x0", "0", "0x00000000"):
        assert go_normalize(MAP, _evtx(4776, dict(_4776, Status=status)))["car_action"] == "success"


def test_no_outcome_is_asserted_without_a_readable_status():
    for data in (_4776, dict(_4776, Status=""), dict(_4776, Status="-"), dict(_4776, Status="n/a")):
        assert go_normalize(MAP, _evtx(4776, data)) is None


# --- Kerberos 4768 / 4769 / 4771: SYNTHETIC, from the documented schema ------

_4768 = {"TargetUserName": "dadmin", "TargetDomainName": "CONTOSO.LOCAL",
         "TargetSid": "S-1-5-21-3457937927-2839227994-823803824-1104",
         "ServiceName": "krbtgt", "ServiceSid": "S-1-5-21-3457937927-2839227994-823803824-502",
         "TicketOptions": "0x40810010", "Status": "0x0", "TicketEncryptionType": "0x12",
         "PreAuthType": "15", "IpAddress": "::ffff:10.0.0.12", "IpPort": "49273",
         "CertIssuerName": "", "CertSerialNumber": "", "CertThumbprint": ""}


def test_4768_tgt_granted():
    ev = go_normalize(MAP, _evtx(4768, _4768))
    assert ev["car_object"] == "authentication" and ev["car_action"] == "success"
    assert ev["method"] == "Kerberos"                        # MITRE's own example value
    assert ev["target_user"] == "dadmin"
    assert ev["target_ad_domain"] == "CONTOSO.LOCAL"
    assert ev["target_uid"] == "S-1-5-21-3457937927-2839227994-823803824-1104"
    assert ev["source_host"] == "DC01"
    assert ev.get("decision_reason") is None
    # the client address is evidence, never a hostname
    assert ev.get("hostname") is None
    assert ev["_native"]["IpAddress"] == "::ffff:10.0.0.12" and ev["_native"]["IpPort"] == "49273"
    assert ev["_native"]["TicketEncryptionType"] == "0x12"
    # a TGT is requested of the KDC, not of a named machine
    assert ev.get("auth_target") is None


def test_4768_tgt_refused_carries_the_kerberos_code():
    ev = go_normalize(MAP, _evtx(4768, dict(_4768, Status="0x6", TargetSid="S-1-0-0")))
    assert ev["car_action"] == "failure" and ev["decision_reason"] == "0x6"   # unknown principal


_4769 = {"TargetUserName": "dadmin@CONTOSO.LOCAL", "TargetDomainName": "CONTOSO.LOCAL",
         "ServiceName": "WIN2008R2$",
         "ServiceSid": "S-1-5-21-3457937927-2839227994-823803824-2102",
         "TicketOptions": "0x40810010", "TicketEncryptionType": "0x12",
         "IpAddress": "::ffff:10.0.0.12", "IpPort": "49272", "Status": "0x0",
         "LogonGuid": "{F85C455E-C66E-205C-6B39-F6C60A7FE453}", "TransmittedServices": "-"}


def test_4769_service_ticket_names_the_service():
    ev = go_normalize(MAP, _evtx(4769, _4769))
    assert ev["car_action"] == "success" and ev["method"] == "Kerberos"
    assert ev["target_user"] == "dadmin@CONTOSO.LOCAL"
    assert ev["auth_target"] == "WIN2008R2$"                 # the account the ticket is for
    assert ev.get("target_uid") is None                      # 4769 carries only the service's SID
    assert ev["_native"]["ServiceSid"].endswith("-2102")
    assert ev["_native"]["LogonGuid"] == "{F85C455E-C66E-205C-6B39-F6C60A7FE453}"
    ev = go_normalize(MAP, _evtx(4769, dict(_4769, Status="0x20")))
    assert ev["car_action"] == "failure" and ev["decision_reason"] == "0x20"  # ticket expired


def test_4771_preauth_failed_is_always_a_failure():
    data = {"TargetUserName": "dadmin",
            "TargetSid": "S-1-5-21-3457937927-2839227994-823803824-1104",
            "ServiceName": "krbtgt/CONTOSO.LOCAL", "TicketOptions": "0x40810010",
            "Status": "0x18", "PreAuthType": "2", "IpAddress": "::ffff:10.0.0.12",
            "IpPort": "49254"}
    ev = go_normalize(MAP, _evtx(4771, data))
    assert ev["car_action"] == "failure" and ev["decision_reason"] == "0x18"  # bad password
    assert ev["target_user"] == "dadmin" and ev["method"] == "Kerberos"
    assert ev["target_ad_domain"] is None                    # 4771 has no domain field


def test_the_map_claims_nothing_else():
    assert go_normalize(MAP, _evtx(4624, {"Status": "0x0"})) is None
    assert go_normalize(MAP, dict(_evtx(4776, dict(_4776, Status="0x0")), Channel="System")) is None


# --- the Plaso winevtx route: positional strings through the adapter ---------

def _wrapped(eid, strings):
    xml = "<Event><System><Channel>Security</Channel>" \
          "<Computer>DC01.contoso.local</Computer></System></Event>"
    return {"SourceImage": "DC01.E01", "Timestamp": "2026-03-04T09:15:02.0Z", "Parser": "winevtx",
            "Record": {"data_type": "windows:evtx:record", "event_identifier": eid,
                       "strings": strings, "xml_string": xml,
                       "source_name": "Microsoft-Windows-Security-Auditing",
                       "record_number": 9001, "computer_name": "DC01.contoso.local"}}


def test_plaso_rows_reach_the_same_map():
    (ev,) = go_events("l2t_winevt", _wrapped(4776, list(_4776.values()) + ["0xc0000064"]),
                      adapter="winevt")
    assert ev["car_object"] == "authentication" and ev["car_action"] == "failure"
    assert ev["source_artefact"] == MAP and ev["decision_reason"] == "0xc0000064"
    (ev,) = go_events("l2t_winevt", _wrapped(4768, list(_4768.values())), adapter="winevt")
    assert ev["car_action"] == "success" and ev["target_ad_domain"] == "CONTOSO.LOCAL"
    (ev,) = go_events("l2t_winevt", _wrapped(4769, list(_4769.values())), adapter="winevt")
    assert ev["auth_target"] == "WIN2008R2$"


# --- logon ids: one rendering, so the session rules hold on every lane -------

# the real goevtx 4624 that opens SYSTEM's own session, TargetLogonId 999
_SYSTEM_4624 = {
    "SubjectUserSid": "S-1-5-18", "SubjectUserName": "TESTCOMPUTER$",
    "SubjectDomainName": "WORKGROUP", "SubjectLogonId": "999",
    "TargetUserSid": "S-1-5-18", "TargetUserName": "SYSTEM",
    "TargetDomainName": "NT AUTHORITY", "TargetLogonId": "999", "LogonType": "5",
    "LogonProcessName": "Advapi  ", "AuthenticationPackageName": "Negotiate",
    "WorkstationName": "-", "ProcessId": "624",
    "ProcessName": "C:\\Windows\\System32\\services.exe", "IpAddress": "-", "IpPort": "-"}


def test_logon_id_reads_the_same_on_every_lane():
    renderings = {"EvtxECmd": "0x3E7", "Plaso winevtx": "0x00000000000003e7", "goevtx": "999"}
    for lane, luid in renderings.items():
        data = dict(_SYSTEM_4624, TargetLogonId=luid, SubjectLogonId=luid)
        sess = go_normalize("evtx_security_sessions", _evtx(4624, data))
        auth = go_normalize("evtx_security", _evtx(4624, data))
        assert sess["login_id"] == "0x3e7", lane
        assert auth["_native"]["TargetLogonId"] == "0x3e7", lane
        assert auth["_native"]["SubjectLogonId"] == "0x3e7", lane


def test_real_goevtx_system_logon_is_a_heuristic_session_link():
    rec = _goevtx(4624, 31884, "2019-02-06T14:20:25.585279942Z", _SYSTEM_4624)
    events = go_events(["evtx_security", "evtx_security_sessions"], rec)
    by = {e["car_object"]: e for e in enrich.enrich(events)}
    # 0x3e7 recurs every boot: joined, but never a definitive link
    assert by["authentication"]["_native"]["target_session_guid"] == by["user_session"]["guid"]
    assert by["authentication"]["_native"]["target_session_link"] == "heuristic"


def test_real_goevtx_null_logon_id_is_no_session_key():
    # the real 4688 for the Registry process: TargetLogonId 0
    data = {"SubjectUserSid": "S-1-5-18", "SubjectLogonId": "999", "NewProcessId": "88",
            "NewProcessName": "Registry", "ProcessId": "4", "TargetUserSid": "S-1-0-0",
            "TargetLogonId": "0", "MandatoryLabel": "S-1-16-16384"}
    ev = go_normalize("evtx_process", _goevtx(4688, 32226, "2019-02-08T05:36:55.453595161Z", data))
    assert ev["pid"] == 88 and ev["ppid"] == 4
    assert ev["_native"]["SubjectLogonId"] == "0x3e7"


def test_real_goevtx_4625_reason_is_the_ntstatus():
    data = {"SubjectUserSid": "S-1-5-21-546003962-2713609280-610790815-1001",
            "SubjectUserName": "test", "SubjectDomainName": "TESTCOMPUTER",
            "SubjectLogonId": "170334", "TargetUserSid": "S-1-0-0", "TargetUserName": "user",
            "TargetDomainName": "TESTCOMPUTER", "Status": "3221225581",
            "FailureReason": "%%2313", "SubStatus": "3221225578", "LogonType": "2",
            "LogonProcessName": "seclogo", "AuthenticationPackageName": "Negotiate",
            "WorkstationName": "TESTCOMPUTER", "ProcessId": "4764",
            "ProcessName": "C:\\Windows\\System32\\svchost.exe", "IpAddress": "::1", "IpPort": "0"}
    ev = go_normalize("evtx_security", _goevtx(4625, 31902, "2019-02-06T14:25:21.247351885Z", data))
    assert ev["car_action"] == "failure"
    assert ev["decision_reason"] == "0xc000006a"             # SubStatus, was "3221225578"
    assert ev["_native"]["SubjectLogonId"] == "0x2995e"      # 170334
