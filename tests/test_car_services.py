"""Tests for the two service maps that read configuration, not installs:

* plaso_services — a SYSTEM hive Services subkey -> service/metadata, and
  plaso_service_drivers — the subkeys of Type 1 or 2 -> driver/metadata. The
  rows are SYNTHETIC, in the shape docs/car-provenance/lonewolf-fs-recheck/
  service.md and driver.md measured on the 1,796 real LoneWolf rows (their
  top-level fields and values).
* evtx_more 7040 — a start-type change -> service/modify. SYNTHETIC: no 7040
  occurs in any evidence on hand; the record follows the SCM parameter layout
  the real 7034 rows have.
"""
import json

from SSOT.utils.generator import spindle
from engine import carmodel
from go_engine import go_events, go_normalize


def _service_row(**record):
    rec = {"data_type": "windows:registry:service", "parser": "winreg/windows_services",
           "timestamp_desc": "Content Modification Time",
           "display_name": "NTFS:\\Windows\\System32\\config\\SYSTEM",
           "image_hostname": "DESKTOP-PM6C56D", "username": "-",
           "key_path": "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\BITS",
           "name": "BITS", "image_path": "%SystemRoot%\\System32\\svchost.exe -k netsvcs -p",
           "object_name": "LocalSystem", "service_dll": "%SystemRoot%\\System32\\qmgr.dll",
           "service_type": 32, "start_type": 3, "error_control": 1}
    rec.update(record)
    return {"SourceImage": "LoneWolf.E01", "RecordId": 4711,
            "Timestamp": "2018-03-27T12:11:42.000000Z", "Parser": "winreg", "Record": rec}


def test_services_subkey_is_a_timeless_state_row():
    ev = go_normalize("plaso_services", _service_row())
    assert ev["car_object"] == "service" and ev["car_action"] == "metadata"
    assert "metadata" in carmodel.actions("service")
    # a state assertion: the hive records no moment at which the service was made
    assert ev["timestamp"] is None
    assert ev["_native"]["last_write"] == "2018-03-27T12:11:42.000000Z"   # a bound, kept as one
    assert ev["name"] == "BITS"
    assert ev["command_line"] == "%SystemRoot%\\System32\\svchost.exe -k netsvcs -p"
    assert ev["image_path"] == "%SystemRoot%\\System32\\svchost.exe"       # variables stay literal
    assert ev["exe"] == "svchost.exe"
    assert ev["user"] == "SYSTEM"                            # ObjectName LocalSystem, canonical
    assert ev["hostname"] == "DESKTOP-PM6C56D" and ev["source_host"] == "DESKTOP-PM6C56D"
    assert ev["fqdn"] is None                                # a NetBIOS name has no dot
    nat = ev["_native"]
    assert nat["service_dll"].endswith("qmgr.dll") and nat["service_type"] == 32
    assert nat["start_type"] == 3 and nat["object_name"] == "LocalSystem"


def test_services_run_as_names_are_canonical():
    for recorded, canonical in (("NT AUTHORITY\\LocalService", "LOCAL SERVICE"),
                                ("NT Authority\\NetworkService", "NETWORK SERVICE"),
                                ("localSystem", "SYSTEM"), (".\\svc_backup", ".\\svc_backup")):
        assert go_normalize("plaso_services", _service_row(object_name=recorded))["user"] == canonical


def test_kernel_driver_subkey_has_honest_nulls():
    row = _service_row(name="Beep", service_type=1, start_type=1,
                       key_path="HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\Beep")
    for absent in ("image_path", "object_name", "service_dll"):
        del row["Record"][absent]
    ev = go_normalize("plaso_services", row)
    assert ev["name"] == "Beep"
    for null in ("image_path", "exe", "command_line", "user"):
        assert ev[null] is None, null


def test_services_identity_is_the_subkey_and_has_no_time():
    live = go_normalize("plaso_services", _service_row())
    shadow = _service_row(display_name="VSS1:NTFS:\\Windows\\System32\\config\\SYSTEM")
    shadow["Timestamp"], shadow["RecordId"] = "2018-03-20T08:00:00.000000Z", 99
    other_set = _service_row(key_path="HKEY_LOCAL_MACHINE\\System\\ControlSet002\\Services\\BITS")
    assert live["_native"]["spindle_scope"] == "intrinsic"
    assert live["_native"]["spindle_key"] == {
        "_obj": "service", "_v": 1,
        "key_path": "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\BITS"}
    assert spindle.validate_record(live) == []
    # the shadow copy of one key is the same entity; another control set is another key
    assert go_normalize("plaso_services", shadow)["guid"] == live["guid"]
    assert go_normalize("plaso_services", other_set)["guid"] != live["guid"]


def test_the_winreg_table_yields_the_registry_row_and_the_service_row():
    events = go_events(["plaso_exec_winreg", "plaso_registry", "plaso_shellitem", "plaso_services"],
                       _service_row())
    assert sorted((e["car_object"], e["car_action"]) for e in events) == \
        [("registry", "key_edit"), ("service", "metadata")]


# --- Services subkeys of Type 1 / 2: the driver they register -----------------

def _driver_row(**record):
    base = {"name": "iagpio", "service_type": 1, "start_type": 3,
            "image_path": "\\SystemRoot\\System32\\drivers\\iagpio.sys",
            "key_path": "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\iagpio"}
    base.update(record)
    row = _service_row(**base)
    for absent in ("object_name", "service_dll"):            # a kernel driver has neither
        del row["Record"][absent]
    return row


def test_driver_subkey_is_a_timeless_driver_state_row():
    ev = go_normalize("plaso_service_drivers", _driver_row())
    assert ev["car_object"] == "driver" and ev["car_action"] == "metadata"
    assert "metadata" in carmodel.actions("driver")
    assert ev["timestamp"] is None                           # registered to load; no load is recorded
    assert ev["image_path"] == "\\SystemRoot\\System32\\drivers\\iagpio.sys"
    assert ev["module_name"] == "iagpio"
    assert ev["hostname"] == "DESKTOP-PM6C56D"
    assert ev["_native"]["service_type"] == 1 and ev["_native"]["start_type"] == 3
    assert ev["_native"]["spindle_key"]["_obj"] == "driver"
    assert spindle.validate_record(ev) == []
    for runtime_only in ("base_address", "pid", "sha256_hash", "signer"):
        assert ev.get(runtime_only) is None


def test_only_kernel_and_file_system_driver_types_are_drivers():
    for service_type in (1, 2):
        assert go_normalize("plaso_service_drivers", _driver_row(service_type=service_type))
    for service_type in (8, 16, 32, 272, None):
        assert go_normalize("plaso_service_drivers", _driver_row(service_type=service_type)) is None


def test_a_driver_subkey_is_read_as_registry_service_and_driver():
    events = go_events(["plaso_exec_winreg", "plaso_registry", "plaso_shellitem",
                        "plaso_services", "plaso_service_drivers"], _driver_row())
    assert sorted(e["car_object"] for e in events) == ["driver", "registry", "service"]
    # one key, three objects: the object is part of the identity, so the guids differ
    assert len({e["guid"] for e in events}) == 3


def test_other_registry_rows_are_not_services():
    row = _service_row(data_type="windows:registry:key_value")
    assert go_normalize("plaso_services", row) is None


# --- System 7040: the start type of a service was changed ---------------------

def _7040(**data):
    params = {"param1": "Background Intelligent Transfer Service", "param2": "demand start",
              "param3": "auto start", "param4": "BITS"}
    params.update(data)
    return {"EventId": 7040, "Channel": "System", "Provider": "Service Control Manager",
            "Computer": "DESKTOP-PM6C56D", "EventRecordId": 3121,
            "TimeCreated": "2018-04-06T02:14:10.5132190+00:00", "UserId": "S-1-5-18",
            "Payload": json.dumps({"EventData": {"Data": [
                {"@Name": k, "#text": v} for k, v in params.items() if v is not None]}})}


def test_7040_is_a_service_modification():
    ev = go_normalize("evtx_more", _7040())
    assert ev["car_object"] == "service" and ev["car_action"] == "modify"
    assert "modify" in carmodel.actions("service")
    assert ev["name"] == "BITS"                              # the key name, as 7045 reports it
    assert ev["timestamp"] == "2018-04-06T02:14:10.5132190+00:00"
    assert ev["guid"] == "service-DESKTOP-PM6C56D-System-3121"
    nat = ev["_native"]
    assert nat["param2"] == "demand start" and nat["param3"] == "auto start"
    assert nat["param1"] == "Background Intelligent Transfer Service"
    assert nat["UserId"] == "S-1-5-18"                       # who changed it, not the run-as account
    assert ev.get("user") is None


def test_7040_before_vista_names_the_service_by_display_name():
    ev = go_normalize("evtx_more", _7040(param4=None))
    assert ev["name"] == "Background Intelligent Transfer Service"


def test_7040_is_read_from_the_system_channel_only():
    assert go_normalize("evtx_more", dict(_7040(), Channel="Security")) is None
