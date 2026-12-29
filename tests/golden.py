"""The record the Go engine is held to, now that its Python reference is gone.

Until the Python engine was retired, the tests in tests/test_go_*.py built real
sources with both engines and compared them. What both made on that day is
recorded under tests/golden/, and the same tests compare the Go engine with the
record: an exit code and what was printed as written, every file by its line
count and digest.

A change to what the engine writes fails these tests. If the change is meant,
`make golden` records it again, and the diff of tests/golden/ in review says
which files of which builds changed.
"""
from __future__ import annotations

import hashlib
import json
import os

from SSOT.utils import tree as checkout

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden")
RECORDING = os.environ.get("BYAKUGAN_RECORD_GOLDEN") == "1"
# a source's manifest says which version made it; the record was made when that was 0.1.0, and a release
# moves nothing else
_MADE_BY, _RECORDED = (f"\nsensor_version: {v}\n".encode() for v in (checkout.version(), "0.1.0"))


def digest(data: bytes | str) -> str:
    """A file or a long output, as the record holds it."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = data.replace(_MADE_BY, _RECORDED)
    return f"{data.count(10)} lines, sha256 {hashlib.sha256(data).hexdigest()}"


def tree(root) -> dict[str, str]:
    """Every file under a directory, by its path below it."""
    out = {}
    for cur, _dirs, files in os.walk(str(root)):
        for name in files:
            path = os.path.join(cur, name)
            with open(path, "rb") as fh:
                out[os.path.relpath(path, str(root))] = digest(fh.read())
    return dict(sorted(out.items()))


def _load(group: str) -> dict:
    path = os.path.join(_DIR, group + ".json")
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def bundle(doc: dict) -> dict:
    """A STIX bundle, as the record holds it: by kind of object, the ids, and what the objects say. An id that is
    another one is another object to whoever has the last bundle."""
    kinds: dict[str, list] = {}
    for o in sorted(doc["objects"], key=lambda o: o["id"]):
        kinds.setdefault(o["type"], []).append(o)
    return {kind: {"ids": digest("".join(o["id"] + "\n" for o in objects)),
                   "says": digest("".join(json.dumps(o, sort_keys=True) + "\n" for o in objects))}
            for kind, objects in sorted(kinds.items())}


def record(group: str, name: str):
    """What the record holds under `name`."""
    return _load(group)[name]


def check(group: str, name: str, got) -> None:
    """Hold `got` to what the record has under `name`, or record it."""
    got = json.loads(json.dumps(got))               # as the record carries it
    doc = _load(group)
    if RECORDING:
        doc[name] = got
        os.makedirs(_DIR, exist_ok=True)
        with open(os.path.join(_DIR, group + ".json"), "w", encoding="utf-8") as fh:
            json.dump(dict(sorted(doc.items())), fh, indent=1, ensure_ascii=False)
            fh.write("\n")
        return
    assert name in doc, f"tests/golden/{group}.json has no record of {name!r}: `make golden` records a new one"
    want = doc[name]
    if got != want:
        raise AssertionError(f"{group}/{name} is not what the record holds: {_difference(want, got)}\n"
                             "if the change is meant, `make golden` records it")


def _difference(want, got, at: str = "") -> str:
    """Where two values first differ, for a message a person can act on."""
    if isinstance(want, dict) and isinstance(got, dict):
        for key in sorted(set(want) | set(got)):
            if key not in got:
                return f"{at}{key}: no longer there"
            if key not in want:
                return f"{at}{key}: new"
            if want[key] != got[key]:
                return _difference(want[key], got[key], f"{at}{key}: ")
    if isinstance(want, list) and isinstance(got, list) and len(want) == len(got):
        for n, (w, g) in enumerate(zip(want, got)):
            if w != g:
                return _difference(w, g, f"{at}[{n}]: ")
    return f"{at}recorded {json.dumps(want)[:300]}, now {json.dumps(got)[:300]}"
