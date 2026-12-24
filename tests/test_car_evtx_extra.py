"""BITS -> http and TerminalServices -> user_session grabs (epic #86)."""
import json

from byakugan import enrich
from go_engine import go_normalize


def _bits(**o):
    data = [{"@Name": k, "#text": v} for k, v in {
        "transferId": "c411", "name": "Font Download",
        "url": "https://fs.microsoft.com/fs/windows/config.json",
        "bytesTotal": "55", "bytesTransferred": "55"}.items()]
    rec = {"EventId": 59, "Channel": "Microsoft-Windows-Bits-Client/Operational",
           "Computer": "WIN-1M3263ACE5D", "EventRecordId": 3,
           "TimeCreated": "2018-03-27T12:11:42+00:00",
           "Payload": json.dumps({"EventData": {"Data": data}})}
    rec.update(o); return rec


def _ts(eid=21, address="LOCAL"):
    return {"EventId": eid,
            "Channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "Computer": "WIN-1M3263ACE5D", "EventRecordId": 7,
            "TimeCreated": "2018-03-27T12:11:42+00:00",
            "Payload": json.dumps({"UserData": {"EventXML": {
                "User": r"DESKTOP-PM6C56D\defaultuser0", "SessionID": "1",
                "Address": address}}})}


def test_bits_is_http_get_with_url():
    ev = go_normalize("evtx_bits", _bits())
    assert ev["car_object"] == "http" and ev["car_action"] == "get"
    assert ev["url_full"] == "https://fs.microsoft.com/fs/windows/config.json"
    assert ev["url_domain"] == "fs.microsoft.com" and ev["url_scheme"] == "https"
    assert ev["url_remainder"] == "/fs/windows/config.json"
    assert ev["hostname"] == "WIN-1M3263ACE5D"        # the endpoint = http vantage
    assert ev["_native"]["name"] == "Font Download"


def test_ts_session_userdata_and_local_is_null_ip():
    ev = go_normalize("evtx_rdp", _ts(21, "LOCAL"))
    assert ev["car_object"] == "user_session" and ev["car_action"] == "login"
    assert ev["user"] == r"DESKTOP-PM6C56D\defaultuser0"
    assert ev["src_ip"] is None                        # LOCAL console != an IP
    assert ev["_native"]["SessionID"] == "1"
    assert go_normalize("evtx_rdp", _ts(24))["car_action"] == "logout"
    rdp = go_normalize("evtx_rdp", _ts(21, "10.0.0.9"))
    assert rdp["src_ip"] == "10.0.0.9"                 # a real remote source


# --- R4: a BITS stop event closes the transfer its start event opened ---------
def _transfer(eid, record_id, when, transfer_id="{C4110F1E-7B1A-4F0A-9D0B-2F3E4A5B6C7D}", **o):
    rec = _bits(EventId=eid, EventRecordId=record_id, TimeCreated=when)
    data = json.loads(rec["Payload"])["EventData"]["Data"]
    for d in data:
        if d["@Name"] == "transferId":
            d["#text"] = transfer_id
        if d["@Name"] in o:
            d["#text"] = o[d["@Name"]]
    rec["Payload"] = json.dumps({"EventData": {"Data": data}})
    return go_normalize("evtx_bits", rec)


def test_r4_bits_stop_is_paired_with_its_start_by_transfer_id():
    start = _transfer(59, 3, "2018-03-27T12:11:42+00:00", bytesTransferred="0")
    stop = _transfer(60, 4, "2018-03-27T12:11:44+00:00")
    other = _transfer(60, 9, "2018-03-27T12:20:00+00:00",
                      transfer_id="{00000000-1111-2222-3333-444444444444}")
    by = {e["guid"]: e for e in enrich.enrich([start, stop, other])}
    s, e = by[start["guid"]]["_native"], by[stop["guid"]]["_native"]
    assert e["transfer_start_guid"] == start["guid"] and e["transfer_link"] == "definitive"
    assert s["transfer_stop_guid"] == stop["guid"]
    assert s["transfer_end"] == "2018-03-27T12:11:44+00:00"
    # a stop whose transfer never started in this log is linked to nothing
    assert "transfer_start_guid" not in by[other["guid"]]["_native"]


def test_r4_pairs_each_retry_with_its_own_start_and_never_across_hosts():
    first = _transfer(59, 1, "2018-03-27T12:00:00+00:00")
    stop1 = _transfer(60, 2, "2018-03-27T12:00:05+00:00")
    retry = _transfer(59, 3, "2018-03-27T12:10:00+00:00")
    stop2 = _transfer(60, 4, "2018-03-27T12:10:07+00:00")
    by = {e["guid"]: e for e in enrich.enrich([first, stop1, retry, stop2])}
    assert by[stop1["guid"]]["_native"]["transfer_start_guid"] == first["guid"]
    assert by[stop2["guid"]]["_native"]["transfer_start_guid"] == retry["guid"]
    # the same transfer id on another host is another host's transfer
    elsewhere = _transfer(60, 7, "2018-03-27T12:00:09+00:00")
    elsewhere["source_host"] = "OTHER-HOST"
    lone = _transfer(59, 1, "2018-03-27T12:00:00+00:00")
    by = {e["guid"]: e for e in enrich.enrich([lone, elsewhere])}
    assert "transfer_start_guid" not in by[elsewhere["guid"]]["_native"]

# --- Security 4907: the auditing settings on a file were changed --------------
# SYNTHETIC, in the EvtxECmd shape. The map was written against 1,686 real
# LoneWolf rows (docs/CAR-Relations.md, coverage pass); none is in this repo.
def _4907(**o):
    data = {"SubjectUserSid": "S-1-5-18", "SubjectUserName": "DESKTOP-PM6C56D$",
            "SubjectDomainName": "WORKGROUP", "SubjectLogonId": "0x3E7",
            "ObjectServer": "Security", "ObjectType": "File",
            "ObjectName": r"C:\Windows\System32\drivers\wfplwfs.sys", "HandleId": "0x1f4",
            "OldSd": "S:AI", "NewSd": "S:ARAI(AU;SAFA;DCLCRPCRSDWDWO;;;WD)",
            "ProcessId": "0x2f4", "ProcessName": r"C:\Windows\System32\poqexec.exe"}
    data.update(o)
    return {"EventId": 4907, "Channel": "Security", "Computer": "DESKTOP-PM6C56D",
            "EventRecordId": 812, "TimeCreated": "2018-03-27T12:11:42+00:00",
            "Payload": json.dumps({"EventData": {"Data": [
                {"@Name": k, "#text": v} for k, v in data.items()]}})}


def test_4907_names_the_acting_account_by_sid():
    ev = go_normalize("evtx_more", _4907())
    assert ev["car_object"] == "file" and ev["car_action"] == "acl_modify"
    assert ev["file_name"] == "wfplwfs.sys" and ev["pid"] == 0x2f4
    assert ev["uid"] == "S-1-5-18"                           # file.uid: the acting entity's SID
    assert ev["_native"]["SubjectLogonId"] == "0x3e7"
    assert go_normalize("evtx_more", _4907(ObjectType="Key")) is None
