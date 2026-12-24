"""Record the Go verify package's parity vectors from the Python run-through.

    python tests/gen_go_verify_vectors.py          # write the vectors
    python tests/gen_go_verify_vectors.py --check  # exit 1 if they have drifted

go/internal/verify is the Go port of byakugan/verify.py. The vectors this
writes (go/internal/verify/testdata/verify_vectors.json) hold what the Python
module answers for:

- its value tests (unset, numeric, a whole term, an IP literal, a port out of
  range), on values of every kind a row can carry;
- whole trees, written from a list of their files, directories and links: the
  report, the tally, the failed checks and whether a tree is present;
- trees it raises on.

`go test` replays them, and tests/test_go_verify.py holds them in step with
the Python module for as long as it exists.
"""
from __future__ import annotations

import json
import os
import random
import sys
import tempfile

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
for _p in (_REPO, os.path.dirname(os.path.abspath(__file__))):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from byakugan import carmodel, verify  # noqa: E402
from port_trees import ROOT, jsonl, text, write_tree  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "verify", "testdata", "verify_vectors.json")

_MODEL = carmodel.load()
_VERBS, _PROPS = verify._relationship_vocab()            # noqa: SLF001
VERB = sorted(_VERBS)[0]
PROP = sorted(_PROPS)[0]


def action(obj: str) -> str:
    return sorted(_MODEL[obj]["actions"])[0]


def row(obj: str, **fields) -> dict:
    """A row of obj that passes every check, with `fields` over it."""
    base = {"car_object": obj, "car_action": action(obj), "source_artefact": "evtx_sysmon",
            "source_host": "HOST", "timestamp": "2020-01-01T00:00:00Z", "guid": f"{obj}-1"}
    base.update({"process": {"car_action": "create", "command_line": "a.exe /x", "pid": "4", "sid": "S-1-5-18"},
                 "flow": {"src_ip": "10.0.0.1", "dest_ip": "fe80::1", "dest_port": "443"},
                 "registry": {"key": r"HKLM\Software\X"},
                 "user_session": {"user": "alice"},
                 "file": {"file_path": r"C:\a.txt"}}.get(obj, {}))
    base.update(fields)
    return base


def edge(**fields) -> dict:
    base = {"source_guid": "process-1", "target_guid": "file-1", "relationship": VERB, "class": "declared",
            "confidence": "definitive", "method": "native_guid", "timestamp": "2020-01-01T00:00:00Z"}
    base.update(fields)
    return base


def _values() -> list:
    """Values of every kind a JSON row can carry."""
    return [None, "", " ", "\t\n", "0", "x", 0, 1, -1, 1.5, True, False, [], [1], {}, {"a": 1},
            "\u00a0", "\u2003", "\u200b", "\ufeff"]


def _int_probes() -> list:
    return ["4", " 4 ", "+4", "-4", "0x1F", "0X1f", "0x", "0x_1f", "1_000", "1__0", "_1", "1_", "0b1", "0o7", "1e3", "1.0",
            "", " ", "abc", "0xg", "-0x5", "0x-5", "\u0661\u0662\u0663", "\u0967", "\uff11\uff10", "\u00b2", "65535",
            "65536", "99999999999999999999999999", "-99999999999999999999999999", "0x" + "f" * 40,
            "9" * 4300, "9" * 4301, "0x" + "f" * 5000, "0" * 4301,
            4, -4, 65536, 1.0, 80.5, True, False, None, [], [4], {}, {"a": 4}, 10 ** 30,
            "\x1c4", "4\x1f", "\u20034\u2003", "4\u00a0", "٤٤٣", "0x٤", "4 4", "4\n", "0x10 ", " 0x10", "0X_10", "0x1_0"]


def _port_probes() -> list:
    return ["0", "65535", "65536", "-1", "0x10000", "0xffff", "443", " 80 ", "80.0", "http", "", None, 80, -1, 65536,
            70000.0, True, [], {}, "9" * 30, "9" * 4301, "\u0666\u0665\u0665\u0663\u0666"]


def _term_probes() -> list[list]:
    texts = ["anamnesis_memory_pslist", "memory", "Memory", "MEMORY", "memoryless", "inmemory", "in memory", "memory1",
             "1memory", "memory_1", "_memory_", "x.memory.y", "mem ory", "", None, 5, "anamnesis", "ANAMNESIS",
             "anamnesis2", "anamnes\u0130s", "anamne\u017fi\u017f", "anamnes\u0131s", "\u212amemory", "memory\u212a",
             "\u0131memory", "memory\u0131", "\u0130memory", "memory\u017f", "\u017fmemory", "m\u0435mory", "memory\u00e9",
             "\u00e9memory", "memory memory", "memorymemory memory", "amemory memory", "anamnesis-memory",
             "MeMoRy.", "(memory)", "mémoire", "MEMORY\u0301", "k", "9k", "k9", "\u212a9", "ſ", "s", "S", "i", "İ", "ı"]
    return [[t, term] for t in texts for term in ("memory", "anamnesis", "k9", "s", "i")]


def _ip_probes() -> list[str]:
    hand = ["10.0.0.1", "255.255.255.255", "256.0.0.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.2.3.04", "0.0.0.0", "1.2.3.4 ",
            " 1.2.3.4", "1.2.3.4\n", "1.2.3.4/24", "1.2.3.-4", "1.2.3.+4", "1..3.4", ".1.2.3", "1.2.3.", "1.2.3.4.",
            "999.999.999.999", "12345", "", " ", "0", "::", "::1", "1::", ":::", "::1::", "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::", "::2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::",
            "1:2:3:4:5:6:7::8", "1::8", ":1::8", "1::8:", "::ffff:1.2.3.4", "::1.2.3.4", "1:2:3:4:5:6:1.2.3.4",
            "1:2:3:4:5:6:7:1.2.3.4", "::1:2:3:4:5:6:1.2.3.4", "::1:2:3:4:5:1.2.3.4", "1.2.3.4::", "::ffff:1.2.3",
            "::ffff:01.2.3.4", "::ffff:256.2.3.4", "fe80::1%eth0", "fe80::1%", "fe80::1%eth0%1", "fe80::1%eth/0",
            "fe80::1/64", "%eth0", "1.2.3.4%eth0", "::ffff:1.2.3.4%eth0", "FE80::ABCD", "fe80::abcd:", "12345::1",
            "0000::1", "00000::1", "g::1", "::g", "1:2:3:4:5:6:7:", ":1:2:3:4:5:6:7", "1:2:3:4:5:6::7:8", "::0.0.0.0",
            "1::2::3", "[::1]", "::1 ", "\t::1", "::%1", "::%\u00e9", "\uff11.2.3.4", "1.2.3.\u0664", "::\uff11",
            "1.2.3.4:80", "1.2::3", "::1.2.3.4.5", "a.b.c.d", "0x7f.0.0.1", "127.1", "2130706433", "::ffff:0:1.2.3.4",
            "64:ff9b::1.2.3.4", "1:2:3:4:5:6:7:8%z", "::%z z", "::% ", ":: %z", "1.2.3.4\x00", "::\x00"]
    rng = random.Random(155)
    parts = ["", "0", "1", "a", "F", "ff", "ffff", "10000", "g", "::", ":", ":", ":", ".", ".", "1.2.3.4", "255", "256",
             "01", "%e", "%", "/", " ", "fe80", "0000", "-", "1.2.3", "::ffff", "0.0.0.0"]
    seen = set(hand)
    for _ in range(1500):
        s = "".join(rng.choice(parts) for _ in range(rng.randrange(1, 12)))
        if s not in seen:
            seen.add(s)
            hand.append(s)
    # addresses that are well formed, then the same with a character or two
    # dropped, doubled or changed: what a parser is most likely to misjudge
    alphabet = "0123456789abcdefABCDEF:.%/ g"
    for _ in range(2500):
        groups = ["%x" % rng.randrange(0x10000) if rng.random() < 0.8 else rng.choice(["0", "00", "0000", "ffff"])
                  for _ in range(8)]
        tail = rng.random() < 0.3
        if tail:
            groups[6:] = [".".join(str(rng.randrange(256)) for _ in range(4))]
        if rng.random() < 0.6:
            i = rng.randrange(len(groups))
            j = rng.randrange(i, len(groups) + 1)
            groups[i:j] = [""] if 0 < i and j < len(groups) else ([":"] if i == 0 and j == len(groups) else
                                                                 ["", ""] if i == 0 or j == len(groups) else [""])
        s = ":".join(groups).replace(":::", "::") if groups != [":"] else "::"
        if rng.random() < 0.15:
            s = ".".join(str(rng.randrange(256)) for _ in range(4))
        if rng.random() < 0.15:
            s += "%" + rng.choice(["eth0", "1", "a b", "", "x%y", "e/0"])
        for _ in range(rng.choice([0, 0, 1, 1, 2])):
            k = rng.randrange(len(s) + 1)
            s = rng.choice([s[:k] + s[k + 1:], s[:k] + rng.choice(alphabet) + s[k:],
                            s[:k] + rng.choice(alphabet) + s[k + 1:], s[:k] + s[k:k + 1] + s[k:]])
        if s not in seen:
            seen.add(s)
            hand.append(s)
    return hand


def _calls() -> list[dict]:
    calls = []
    for v in _values() + _int_probes():
        calls.append({"fn": "empty", "arg": v, "want": verify.empty(v)})
    for v in _int_probes() + _values():
        n = verify._int(v)                                             # noqa: SLF001
        calls.append({"fn": "int", "arg": v, "want": None if n is None else hex(n)})
    for v in _port_probes() + _int_probes():
        calls.append({"fn": "port_out_of_range", "arg": v, "want": verify._port_out_of_range(v)})   # noqa: SLF001
    for value, term in _term_probes():
        calls.append({"fn": "has_term", "arg": [value, term], "want": verify.has_term(value, term)})
    return calls


def _ip_calls() -> dict:
    probes = _ip_probes() + [None, 5, 1.5, True, [], {}, ["::1"], 2130706433]
    return {"valid": [p for p in probes if verify._is_ip_literal(p)],          # noqa: SLF001
            "invalid": [p for p in probes if not verify._is_ip_literal(p)]}    # noqa: SLF001


def _every_object() -> list[dict]:
    artefacts = ["evtx_sysmon", "anamnesis_memory_pslist", "l2t_utmp", "l2t_utmpx", "zeek_conn"]
    entries = [text(f"car_{obj}.jsonl", row(obj, source_artefact=artefacts[i % len(artefacts)]))
               for i, obj in enumerate(verify._OBJECTS)]                       # noqa: SLF001
    entries.append(text("car_relationships.jsonl", edge(), edge(properties={PROP: "x"}),
                        edge(**{"class": "derived", "confidence": "inferred"}), edge(properties=None),
                        edge(properties={}), edge(properties="")))
    return entries


def _every_check_failing() -> list[dict]:
    return [
        text("car_process.jsonl",
             row("process", car_action="terminate", command_line="x"),         # no create with a command line
             row("process", car_action="create", command_line=" "),
             row("process", source_artefact=None, car_action="create", command_line=""),
             row("process", source_artefact="  ", car_action=None),
             row("process", car_action="exploded"), row("process", car_action=5),
             row("process", sid="s-1-5-18"), row("process", sid=1), row("process", sid=" S-1-5-18"),
             row("process", pid="four"), row("process", pid="0xzz"), row("process", pid=4.5), row("process", pid=[4])),
        text("car_flow.jsonl", row("flow", src_ip="999.1.1.1", dest_ip="nope", dest_port="65536"),
             row("flow", src_ip="10.0.0.1/8", dest_ip="fe80::1%a%b", dest_port="-1"),
             row("flow", src_ip=10, dest_ip=["::1"], dest_port=70000), row("flow", dest_port="0x10000")),
        text("car_registry.jsonl", row("registry", key=""), row("registry", key=None), row("registry", key="  ")),
        text("car_user_session.jsonl", row("user_session", user=None)),
        text("car_file.jsonl", row("file", file_path="\t")),
        text("car_relationships.jsonl",
             edge(source_guid=None), edge(target_guid=""), edge(source_guid=" ", target_guid=" "),
             edge(relationship=None), edge(relationship=" "), edge(relationship="invented"), edge(relationship=7),
             edge(**{"class": "guessed"}), edge(**{"class": 3}), edge(**{"class": ["declared"]}),
             edge(confidence="maybe"), edge(confidence=1), edge(confidence=["definitive"]),
             edge(**{"class": "derived", "confidence": None}), edge(**{"class": "derived", "confidence": " "}),
             edge(properties=[1]), edge(properties="x"), edge(properties=0), edge(properties=False),
             edge(properties={"not_in_the_registry": 1}), edge(properties={PROP: 1, "nor_this": 2})),
    ]


def _odd_values() -> list[dict]:
    """Values that are sane in a shape the checks have to read with care."""
    return [
        text("car_process.jsonl", row("process", pid=4), row("process", pid=" 0x1F "), row("process", pid="\u0664"),
             row("process", pid="1_0"), row("process", pid=True), row("process", sid="S-1-"),
             row("process", command_line=0), row("process", pid=None, sid=None), row("process", pid="", sid=" ")),
        text("car_flow.jsonl", row("flow", src_ip=" 10.0.0.1 ", dest_ip="::ffff:10.0.0.1", dest_port=443),
             row("flow", src_ip="FE80::1%eth0", dest_ip="1:2:3:4:5:6:7:8", dest_port="0xffff"),
             row("flow", src_ip=None, dest_ip="", dest_port="80.0"), row("flow", dest_port="http"),
             row("flow", dest_port=" 65535 "), row("flow", dest_port=None)),
        text("car_relationships.jsonl",
             edge(**{"class": None}), edge(**{"class": ""}), edge(**{"class": 0}), edge(**{"class": []}),
             edge(**{"class": None, "confidence": None}), edge(confidence=""), edge(confidence="heuristic"),
             edge(confidence=0), edge(**{"class": "derived", "confidence": "anything"}),
             edge(**{"class": "derived", "confidence": 0})),
    ]


def _families() -> list[dict]:
    arts = ["Memory", "memoryless", "in_memory_now", "ANAMNESIS", "anamnes\u0130s", "l2t_text", "plaso_fseventsd",
            "zeekish", " zeek_conn", "evtx_rdp ", 5, None, "", "l2t_utmpx"]
    return [text("src/car_file.jsonl", *[row("file", source_artefact=a) for a in arts])]


def _trees() -> list[tuple[str, list[dict]]]:
    proc = row("process")
    return [
        ("an empty directory", [{"dir": "empty"}]),
        ("every object, every check passing", _every_object()),
        ("every check failing", _every_check_failing()),
        ("sane values in careful shapes", _odd_values()),
        ("which families a tree covers", _families()),
        ("relationships and nothing else", [text("car_relationships.jsonl", edge())]),
        ("objects and no relationships", [text("car_process.jsonl", proc)]),
        ("an empty relationships file", [text("car_process.jsonl", proc), {"file": "car_relationships.jsonl", "text": ""}]),
        ("sources at several depths, the same object in each",
         [text("b/car_process.jsonl", row("process", guid="b")), text("a/x/y/car_process.jsonl", row("process", guid="a")),
          text("car_process.jsonl", row("process", car_action="exploded")), text("a/car_file.jsonl", row("file")),
          text(".hidden/car_file.jsonl", row("file", file_path="")), text("a-b/car_file.jsonl", row("file")),
          text("_staging/car_flow.jsonl", row("flow"))]),
        ("lines that are not rows",
         [{"file": "car_process.jsonl", "text": "\n\n  \n" + jsonl(proc) + "not json\n[1, 2]\n5\n\"text\"\nnull\n{\"a\": \n"
           + json.dumps(row("process", guid="cr")) + "\r" + json.dumps(row("process", guid="crlf")) + "\r\n"
           + "  " + json.dumps(row("process", guid="padded")) + " \t\n" + json.dumps(row("process", guid="last"))},
          {"file": "car_file.jsonl", "text": "\ufeff" + jsonl(row("file"))},
          {"file": "car_flow.jsonl", "text": jsonl(row("flow")) + '{"car_action": NaN, "source_artefact": Infinity}\n'
           + '{"car_action": "create", "car_action": "", "source_artefact": "x"}\n'},
          {"file": "car_registry.jsonl", "hex": (json.dumps(row("registry", key="k\x00")).replace("\\u0000", "\x00")
                                                  .encode() + b"\n").hex()}]),
        ("bytes that are not UTF-8",
         [{"file": "car_file.jsonl", "hex": (b'{"car_action": "create", "source_artefact": "a\xff\xfeb", "file_path": "\xe2\x82"}\n'
                                             b'{"car_action": "cre\xc3", "source_artefact": "x", "file_path": "p"}\n'
                                             b'\xff{"car_action": "create"}\n').hex()}]),
        ("links: to a file, to a directory, and to nothing",
         [text("real/car_process.jsonl", proc), {"link": "car_process.jsonl", "to": "real/car_process.jsonl"},
          {"link": "linked", "to": "real"}, {"link": "car_file.jsonl", "to": "nowhere.jsonl"},
          {"link": "sub/car_flow.jsonl", "to": "../real"}]),
        ("a directory named like a file", [{"dir": "car_process.jsonl"}, text("car_process.jsonl/car_file.jsonl", row("file"))]),
        ("actions of every kind",
         [text("car_module.jsonl", row("module"), row("module", car_action="load "), row("module", car_action=True),
               row("module", car_action=1.5), row("module", car_action="\u00a0"), row("module", car_action=""))]),
        ("names close to the files", [text("car_processes.jsonl", proc), text("xcar_process.jsonl", proc),
                                      text("CAR_PROCESS.JSONL", proc), text("car_process.jsonl.bak", proc),
                                      text("car_inferred.jsonl", proc), text("car_content.jsonl", proc)]),
    ]


def _error_trees() -> list[tuple[str, list[dict]]]:
    return [
        ("an action that is a list", [text("car_file.jsonl", row("file", car_action=["create"]))]),
        ("an action that is an object", [text("car_file.jsonl", row("file", car_action={"a": 1}))]),
        ("a verb that is a list", [text("car_relationships.jsonl", edge(relationship=[VERB]))]),
        ("a verb that is an object", [text("car_file.jsonl", row("file")), text("car_relationships.jsonl", edge(relationship={}), edge(relationship={"a": 1}))]),
    ]


def build() -> dict:
    """Every case with what the Python module answers for it."""
    doc: dict = {"generated_by": "python tests/gen_go_verify_vectors.py", "verb": VERB, "property": PROP,
                 "calls": _calls(), "ip": _ip_calls(), "trees": [], "error_trees": []}
    for name, entries in _trees():
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, entries)
            c = verify.run(tmp)
            real = os.path.realpath(tmp)
            doc["trees"].append({
                "name": name, "entries": entries, "present": verify.present(tmp),
                "report": verify.report(c).replace(real, ROOT),
                "failures": [f.replace(real, ROOT) for f in verify.failures(c)],
                "passed": c.passed, "failed": c.failed, "skipped": c.skipped,
                "os_families_covered": c.os_families_covered, "os_families_total": c.os_families_total})
    for name, entries in _error_trees():
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, entries)
            try:
                verify.run(tmp)
            except Exception as exc:                                   # noqa: BLE001 - the kind is the vector
                doc["error_trees"].append({"name": name, "entries": entries, "raises": type(exc).__name__})
            else:
                raise AssertionError(f"{name}: the Python run-through did not raise")
    return doc


def render() -> str:
    return json.dumps(build(), indent=1, ensure_ascii=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    rendered = render()
    if "--check" in argv:
        try:
            with open(VECTORS, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            current = None
        if current != rendered:
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/verify.py: "
                  "run python tests/gen_go_verify_vectors.py")
            return 1
        print("go verify vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
