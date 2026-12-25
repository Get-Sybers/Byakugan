"""The Go native-identifier lifts against the record of the Python ones.

The vectors recorded from the Python module before it was retired are replayed
by the Go unit tests, and through the binary by tests/test_native_ids.py. Here:
real sources carry the identifiers the record holds, and between them carry
every kind.
"""
from __future__ import annotations

import json
import subprocess

import golden
import port_sources
from go_engine import _binary

_KINDS = ("volume_guids", "mac_addresses", "device_serials")


def _go(command: str, events: str) -> str:
    proc = subprocess.run([_binary(), command, "--in", "-"], input=events,
                          capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def _identifier_source(root) -> str:
    """Sysmon records whose fields carry all three identifiers."""
    src = root / "identifiers"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [
        port_sources.sysmon(11, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000",
                                    "TargetFilename": r"\\?\Volume{09931F21-0000-4000-8000-0123456789ab}\Users\a.txt"}),
        port_sources.sysmon(13, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "EventType": "SetValue",
                                    "TargetObject": r"HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR"
                                                    r"\Disk&Ven_SanDisk&Prod_Extreme&Rev_0001\AA010215170355310594&0",
                                    "Details": "00-11-22-33-44-55"}),
        port_sources.sysmon(1, 3, {**proc, "UtcTime": "2020-01-01 00:00:03.000", "CommandLine": "evil.exe"}),
    ]
    (src / "Sysmon_EvtxECmd_Output.json").write_text(
        "\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return str(src)


def test_real_builds_carry_the_identifiers_recorded(tmp_path):
    sources = port_sources.real_sources(tmp_path) + [("identifiers", _identifier_source(tmp_path), None)]
    kinds = dict.fromkeys(_KINDS, 0)
    rows = 0
    for n, (name, path, host) in enumerate(sources):
        build = port_sources.build(name, path, host, str(tmp_path / f"car-{n}"))
        folded = _go("fold", build.parsed)
        found = _go("native-ids", folded)
        assert len(found.splitlines()) == len(folded.splitlines()), name
        golden.check("nativeids", name, golden.digest(found))
        for got in map(json.loads, found.splitlines()):
            assert sorted(got) == sorted(_KINDS), got
            for kind in _KINDS:
                kinds[kind] += bool(got[kind])
        rows += len(folded.splitlines())
        if name == "identifiers":
            golden.check("nativeids", "identifiers/build", build.record(tmp_path))
    assert rows >= 12
    assert all(kinds.values()), f"a kind of identifier was never found, so it went untested: {kinds}"
