"""The Go native-identifier extractor (go/internal/nativeids) against the Python one.

- the committed vectors are what byakugan/native_ids.py returns today;
- on real builds, and on a source whose records carry a volume GUID, a MAC
  address and a USB serial, the Go binary finds in every row what the Python
  module finds.

`go test ./internal/nativeids` replays the vectors without Python.
"""
from __future__ import annotations

import json
import subprocess

import gen_go_nativeids_vectors as gen
from byakugan import enrich, native_ids, pipeline
from go_engine import _binary
from test_go_store import _real_sources, _sysmon


def test_committed_vectors_are_what_the_python_module_returns():
    with open(gen.VECTORS, encoding="utf-8") as fh:
        assert fh.read() == gen.render(), "run python tests/gen_go_nativeids_vectors.py"


def _go_native_ids(events: list[dict]) -> list[dict]:
    lines = "".join(json.dumps(ev, default=str) + "\n" for ev in events)
    proc = subprocess.run([_binary(), "native-ids", "--in", "-"], input=lines,
                          capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 0, proc.stderr
    return [json.loads(line) for line in proc.stdout.splitlines()]


def _identifier_source(root) -> str:
    """Sysmon records whose fields carry all three identifiers."""
    src = root / "identifiers"
    src.mkdir()
    proc = {"ProcessGuid": "{P-1}", "ProcessId": "100", "Image": r"C:\evil.exe"}
    recs = [
        _sysmon(11, 1, {**proc, "UtcTime": "2020-01-01 00:00:01.000",
                        "TargetFilename": r"\\?\Volume{09931F21-0000-4000-8000-0123456789ab}\Users\a.txt"}),
        _sysmon(13, 2, {**proc, "UtcTime": "2020-01-01 00:00:02.000", "EventType": "SetValue",
                        "TargetObject": r"HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR"
                                        r"\Disk&Ven_SanDisk&Prod_Extreme&Rev_0001\AA010215170355310594&0",
                        "Details": "00-11-22-33-44-55"}),
        _sysmon(1, 3, {**proc, "UtcTime": "2020-01-01 00:00:03.000", "CommandLine": "evil.exe"}),
    ]
    (src / "Sysmon_EvtxECmd_Output.json").write_text(
        "\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    return str(src)


def test_real_builds_carry_the_same_identifiers(tmp_path, monkeypatch):
    folded: list[dict] = []
    real_fold = enrich.fold

    def recording_fold(events, mode=None):
        out = real_fold(events, mode)
        folded.extend(json.loads(json.dumps(out, default=str)))
        return out

    monkeypatch.setattr(enrich, "fold", recording_fold)
    sources = _real_sources(tmp_path) + [("identifiers", _identifier_source(tmp_path), None)]
    for n, (_name, path, host) in enumerate(sources):
        pipeline.process_file(path, str(tmp_path / f"out-{n}"), default_host=host)
    assert len(folded) >= 12

    found = _go_native_ids(folded)
    assert len(found) == len(folded)
    kinds = {"volume_guids": 0, "mac_addresses": 0, "device_serials": 0}
    for ev, got in zip(folded, found):
        want = {kind: getattr(native_ids, kind)(ev.get("_native")) for kind in kinds}
        assert got == want, ev
        for kind in kinds:
            kinds[kind] += bool(want[kind])
    assert all(kinds.values()), f"a kind of identifier was never found, so it went untested: {kinds}"
