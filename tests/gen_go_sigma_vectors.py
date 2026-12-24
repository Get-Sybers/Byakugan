"""Record the Go sigma package's parity vectors from the Python Sigma layer.

    python tests/gen_go_sigma_vectors.py          # write the vectors
    python tests/gen_go_sigma_vectors.py --check  # exit 1 if they have drifted

go/internal/sigma is the Go port of byakugan/sigma.py. The Go engine takes
rules as JSON (SSOT/utils/import/detections_sigma/rules.py reads the YAML),
so every rule here is compiled by the Python module as it stands after a trip
through JSON. The vectors this writes
(go/internal/sigma/testdata/sigma_vectors.json) hold what the Python module
answers for:

- conditions: how each is split into tokens, and what it says of sets of
  selection results, or that it does not read;
- one value under each modifier against texts;
- tags, as techniques and tactics;
- a corpus of rules written to reach every branch, and one generated from the
  rows' own values: each rule as it compiles or the reason it does not, the
  report, and every hit over the rows.

`go test` replays them, and tests/test_go_sigma.py holds them in step with
the Python module for as long as it exists.
"""
from __future__ import annotations

import dataclasses
import json
import os
import random
import sys

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import sigma  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "sigma", "testdata", "sigma_vectors.json")
SKIP_IDS = ["noisy-1", "excluded-2"]


def _conditions() -> list[str]:
    return ["a", "a and c", "a and b", "a or b", "a and not b", "(a or b) and not (b and c)", "not a", "not not a", "A", "a AND c",
            "1 of sel*", "all of sel*", "any of sel*", "all of them", "1 of them", "1 of filter_*", "not 1 of filter_*",
            "1 of sel* and not 1 of filter_*", "1 of Sel*", "all of SEL*", "1 of sel1", "all of sel1", "1 of", "all of", "1", "all",
            "any", "them", "of", "and", "a and", "(a", "a)", ")", "(", "", "a b", "a or or b", "not", "1 of sel* extra",
            "1 of selection-*", "sel1|count > 5", "a and (b or (c and not (a or b)))", "all*", "1 of all*", "android", "a and_x",
            "and_x", "x_and", "notable", "sel1 and them", "1 of them and all of them", "a\u00e9 and b", "\u00e9and a", "a and\u00e9 b",
            "\u017f", "1 of \u017f*", "a  AND\tNOT  b", "a&b", "a, b", "1 of (sel*)", "all of them or a", "sel*", "*", "1 of *"]


def _results() -> list[dict]:
    return [{"a": True, "b": False, "c": True}, {"a": False, "b": False, "c": False}, {},
            {"sel1": True, "sel2": False, "sel3": True, "filter_x": False}, {"sel1": True, "sel2": True, "Sel3": True},
            {"sel1": False, "filter_x": True, "all": True, "any": False, "1": True, "them": True, "and_x": True, "x_and": False},
            {"selection": True, "\u017f": True, "a\u00e9": True, "all*": True, "*": True, "android": True, "notable": False}]


def _matcher_probes() -> list[list]:
    values = ["cmd.exe", "CMD", "c*d", "c?d.exe", r"c\*d", r"c\?d", r"c\\d", "", "*", "?", "%windir%", "a.b", "(x)", "[a]", "a|b", "^a$",
              r"C:\Windows\cmd.exe", "/c who", "\u0130", "i", "\u017f", "line", "a b", "x\\", "\\", r"\d+", r"(?i)cmd", r"^cmd\.exe$",
              "(", r"\p{L}", r"\z", r"cmd\Z", r"(?<n>a)", r"(?P<n>a)", r"\x{41}", r"\x41", "a{2}", "a{,2}", "[{,2}]", r"[]a]+", r"[^]a]",
              r"\bcmd\b", r"[\w]+\.exe", "cmd$", r"\Qa.b\E", r"\u0041", r"[\u0041-\u0043]", r"\\u0041", r"(?:a|b)+?", r"\U00000041"]
    texts = ["cmd.exe", "CMD.EXE", r"C:\Windows\System32\cmd.exe", "C:/Windows/cmd.exe", "cmd.exe /c whoami", "xcmd", "c*d", "c?d.exe",
             "cXd.exe", "cd", r"c\d", "", "a.b", "axb", "%windir%", "(x)", "[a]", "a", "b", "a|b", "^a$", "\u0130", "I", "\u0131", "s",
             "line\n", "a\nb", "a b", "x\\", "12", "A", "aa", "cmd", "cmd\n", "a.b ", "abab", "aaa"]
    return [[mode, v, t] for mode in ("exact", "contains", "startswith", "endswith", "re") for v in values for t in texts]


# Patterns Python's re reads and Go's does not: a lookaround, a backreference,
# an atomic group, a possessive repeat, verbose mode. In Go a test with one
# never holds; the vectors keep them apart so that the difference is pinned.
PYTHON_ONLY = [r"cmd(?=\.exe)", r"cmd(?!\.exe)", r"(?<=c)md", r"(?<!x)cmd", r"(a)\1", r"(?P<n>a)(?P=n)", "(?x) a b", "a++", "(?>a)", "(?#note)a",
               r"(a)?(?(1)b|c)"]


def _tag_probes() -> list:
    return [["attack.t1059.001", "attack.execution"], ["ATTACK.T1059", "attack.T1059", "attack.t1059"], ["attack.defense-evasion", "attack.Defense-Evasion"],
            ["attack.t105", "attack.t10599", "attack.t1059.01", "attack.t1059.0011", "xattack.t1059", "attack.t1059x", "attack.t1059.001 "],
            ["attack.made-up", "attack.", "attack", "car.2013-05-004", "cve.2021.1234"], None, [], "attack.t1059", {"attack.t1059": 1},
            [1, None, True, "attack.t1003"], ["attac\u212a.t1059", "attack.t\u0661\u0662\u0663\u0664", "attack.impact", "attack.g0032"],
            ["attack.t1059.001", "attack.t1059", "attack.T1059.001", "attack.execution", "attack.execution", "attack.persistence"]]


def _rule(rid, category="process_creation", tags=("attack.t1059",), detection=None, **extra) -> dict:
    doc = {"title": f"rule {rid}", "id": rid, "logsource": {"category": category, "product": "windows"},
           "detection": detection if detection is not None else {"selection": {"Image|endswith": "\\cmd.exe"}, "condition": "selection"},
           "tags": list(tags), "level": "high"}
    doc.update(extra)
    return {k: v for k, v in doc.items() if v is not ...}


def _hand_rules() -> list:
    d = lambda sel, cond="selection", **more: {"selection": sel, **more, "condition": cond}      # noqa: E731
    cmd = {"Image|endswith": "\\cmd.exe"}
    return [
        _rule("plain"), _rule("exact-name", detection=d({"Image": "cmd.exe"})), _rule("exact-path", detection=d({"Image": r"C:\Windows\System32\cmd.exe"})),
        _rule("contains", detection=d({"CommandLine|contains": "whoami"})), _rule("contains-list", detection=d({"CommandLine|contains": ["nope", "/c WHO"]})),
        _rule("contains-all", detection=d({"CommandLine|contains|all": ["/c", "whoami"]})), _rule("contains-all-miss", detection=d({"CommandLine|contains|all": ["/c", "nope"]})),
        _rule("startswith", detection=d({"CommandLine|startswith": "cmd"})), _rule("endswith", detection=d({"CommandLine|endswith": ["ami", "xyz"]})),
        _rule("re", detection=d({"CommandLine|re": r"/c\s+who"})), _rule("regex", detection=d({"CommandLine|regex": r"^CMD"})),
        _rule("re-bad", detection=d({"CommandLine|re": "("})), _rule("re-anchored", detection=d({"CommandLine|re": r"^cmd\.exe\s.{,20}$"})),
        _rule("re-go-only", detection=d({"CommandLine|re": r"\p{L}+"})), _rule("windash", detection=d({"CommandLine|windash|contains": "/c"})),
        _rule("wildcards", detection=d({"CommandLine": "cmd* /c who?mi"})), _rule("escaped", detection=d({"CommandLine|contains": r"100\*"})),
        _rule("percent", detection=d({"CommandLine|contains": "%windir%"})), _rule("number", detection=d({"ProcessId": 4242})),
        _rule("number-list", detection=d({"ProcessId": [1, 4242]})), _rule("null", detection=d({"CommandLine": None})),
        _rule("null-in-list", detection=d({"CommandLine|contains": [None, "whoami"]})), _rule("bool", detection=d({"Elevated": True})),
        _rule("base64", detection=d({"CommandLine|base64": "whoami"})), _rule("cidr", detection=d({"DestinationIp|cidr": "10.0.0.0/8"})),
        _rule("utf16", detection=d({"CommandLine|contains|utf16le": "whoami"})), _rule("mods-case", detection=d({"CommandLine|CONTAINS|All": ["/C", "WHOAMI"]})),
        _rule("gate-only", detection=d({"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational"})),
        _rule("gate-and-field", detection=d({"EventID": 1, "Image|endswith": "\\cmd.exe"})), _rule("gate-with-mod", detection=d({"EventID|contains": "1"})),
        _rule("two-fields", detection=d({"Image|endswith": "\\cmd.exe", "ParentImage|endswith": "\\explorer.exe"})),
        _rule("list-of-blocks", detection=d([{"Image|endswith": "\\nope.exe"}, cmd])), _rule("block-not-a-mapping", detection=d("text")),
        _rule("empty-block", detection=d({})), _rule("native-field", detection=d({"OriginalFileName": "Cmd.Exe"})),
        _rule("hashes", detection=d({"Hashes|contains": "ABCDEF"})), _rule("sha256", detection=d({"sha256": "abcdef0123"})),
        _rule("and-not", detection=d(cmd, "selection and not filter", filter={"CommandLine|contains": "safe"})),
        _rule("one-of", detection={"sel_a": {"Image|endswith": "\\nope.exe"}, "sel_b": cmd, "condition": "1 of sel_*"}),
        _rule("all-of", detection={"sel_a": {"CommandLine|contains": "/c"}, "sel_b": cmd, "condition": "all of sel_*"}),
        _rule("all-of-them", detection={"a": cmd, "b": {"CommandLine|contains": "nope"}, "condition": "all of them"}),
        _rule("one-of-them", detection={"a": cmd, "b": {"CommandLine|contains": "nope"}, "condition": "1 of them"}),
        _rule("of-nothing", detection={"a": cmd, "condition": "1 of missing*"}), _rule("upper-names", detection={"SelA": cmd, "condition": "1 of Sel*"}),
        _rule("condition-list", detection={"a": {"Image": "nope.exe"}, "b": cmd, "condition": ["a", "b and not a"]}),
        _rule("condition-bad", detection=d(cmd, "selection and")), _rule("condition-number", detection=d(cmd, 1)),
        _rule("condition-none", detection=d(cmd, None)), _rule("condition-unknown-name", detection=d(cmd, "other")),
        _rule("no-condition", detection={"selection": cmd}), _rule("no-selections", detection={"condition": "selection"}),
        _rule("detection-not-a-mapping", detection="text"), _rule("no-detection", detection=...),
        _rule("no-tags", tags=()), _rule("tactic-only", tags=("attack.execution",)), _rule("many-tags", tags=("attack.t1059.001", "attack.T1003", "attack.execution", "attack.t1059.001")),
        _rule("deprecated", status="deprecated"), _rule("Deprecated-case", status="DEPRECATED"), _rule("noisy-1"), _rule("excluded-2"),
        _rule("unknown-category", category="antivirus"), _rule("no-category", category=None), _rule("category-number", category=7),
        {**_rule("no-logsource"), "logsource": None}, {**_rule("x"), "id": None}, {**_rule("x"), "id": None, "title": None},
        {**_rule("numeric-id"), "id": 123, "level": 3}, {**_rule("no-level"), "level": None}, {**_rule("dated"), "date": "2021-01-01"},
        "not a rule", None, [], 7,
        _rule("file", category="file_event", detection=d({"TargetFilename|endswith": ".ps1"})), _rule("file-delete", category="file_delete", detection=d({"TargetFilename|contains": "temp"})),
        _rule("registry", category="registry_set", detection=d({"TargetObject|contains": "\\Run\\", "Details|contains": "powershell"})),
        _rule("network", category="network_connection", detection=d({"DestinationPort": 4444, "Initiated": "true"})),
        _rule("dns", category="dns_query", detection=d({"QueryName|endswith": ".evil.example"})), _rule("image-load", category="image_load", detection=d({"ImageLoaded|endswith": "\\evil.dll"})),
        _rule("driver", category="driver_load", detection=d({"ImageLoaded|contains": "driver"})), _rule("access", category="process_access", detection=d({"TargetImage|endswith": "\\lsass.exe"})),
        _rule("remote-thread", category="create_remote_thread", detection=d({"TargetImage|endswith": "\\lsass.exe"})),
    ]


def _rows() -> dict[str, list[dict]]:
    """Rows of each object a rule can run over, as a build leaves them."""
    def r(obj, n, action="create", **kw):
        return {"car_object": obj, "car_action": action, "guid": f"{obj}-{n}", "timestamp": "2026-01-01T00:00:00Z", "source_host": "H", **kw}
    cmd = r"C:\Windows\System32\cmd.exe"
    return {
        "process": [r("process", 1, exe=cmd, image_path=cmd, command_line="cmd.exe /c whoami", parent_exe=r"C:\Windows\explorer.exe", pid="4242",
                      sha256_hash="ABCDEF0123", native={"OriginalFileName": "Cmd.Exe", "Elevated": True}),
                    r("process", 2, exe="cmd.exe", command_line="CMD /C WHOAMI safe 100* %windir%", pid=4242, md5_hash="abcdef"),
                    r("process", 3, "terminate", exe=cmd, command_line="cmd"), r("process", 4, exe="/bin/sh", command_line="sh -c 'whoami'\nline two"),
                    r("process", 5, exe=None, command_line=""), r("process", 6, "access", exe="x.exe", native={"TargetImage": r"C:\Windows\System32\lsass.exe"}),
                    r("process", 7, exe=cmd, image_path=cmd, command_line="cmd.exe", pid="1", native={"ProcessId": "999"})],
        "file": [r("file", 1, file_path=r"C:\Users\a\x.ps1"), r("file", 2, "delete", file_path=r"C:\Temp\y.tmp"), r("file", 3, native={"TargetFilename": "z.PS1"})],
        "registry": [r("registry", 1, "modify", key=r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x", value="powershell -enc AAAA",
                       native={"TargetObject": r"HKLM\...\Run\x", "Details": "PowerShell -enc"}),
                     r("registry", 2, "modify", key="HKCU\\Other", native={"TargetObject": "HKCU\\Other", "Details": "DWORD (0x1)"})],
        "flow": [r("flow", 1, "start", dest_port="4444", dest_ip="10.1.2.3", native={"Initiated": "true", "QueryName": "a.evil.example"}),
                 r("flow", 2, "message", dest_port=53, native={"QueryName": "b.EVIL.example"}), r("flow", 3, "start", dest_port=4444, native={"Initiated": True})],
        "module": [r("module", 1, "load", image_path=r"C:\x\evil.dll", module_path=r"C:\x\evil.dll"), r("module", 2, "load", native={"ImageLoaded": "C:\\x\\EVIL.DLL"})],
        "driver": [r("driver", 1, "load", image_path=r"C:\Windows\System32\drivers\driver.sys", native={"ImageLoaded": "x\\driver.sys"})],
        "thread": [r("thread", 1, "remote_create", native={"TargetImage": r"C:\Windows\System32\lsass.exe"}), r("thread", 2, "remote_create", tgt_exe="lsass.exe")],
    }


def _generated_rules(rows: dict[str, list[dict]], seed: int = 157, count: int = 220) -> list[dict]:
    """Rules made from the rows' own values, so that they fire as often as not."""
    rng = random.Random(seed)
    categories = sorted(sigma.LOGSOURCE)
    rules = []
    for n in range(count):
        category = rng.choice(categories)
        obj = sigma.LOGSOURCE[category][0]
        table = sigma._FIELDS_BY_OBJECT.get(obj, {})                         # noqa: SLF001
        values = [str(v) for r in rows.get(obj, []) for v in list(r.values()) + list((r.get("native") or {}).values())
                  if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v)]
        def leaf():
            field = rng.choice(sorted(table) + ["OriginalFileName", "TargetImage", "Initiated", "Hashes", "sha256", "EventID", "Nope"])
            value = rng.choice(values or ["x"])
            cut = rng.choice(["whole", "head", "tail", "middle", "wild", "upper", "other"])
            if cut == "head":
                mod, value = "startswith", value[:max(1, len(value) // 2)]
            elif cut == "tail":
                mod, value = "endswith", value[len(value) // 2:]
            elif cut == "middle":
                mod, value = "contains", value[len(value) // 4:max(len(value) // 4 + 1, 3 * len(value) // 4)]
            elif cut == "wild":
                mod, value = "", value[:2] + "*" + value[-2:]
            elif cut == "upper":
                mod, value = rng.choice(["", "contains"]), value.swapcase()
            elif cut == "other":
                mod, value = rng.choice(["", "contains", "re", "contains|all"]), rng.choice(["nope", "cmd", r"\\", ".", "e"])
            else:
                mod = ""
            if rng.random() < 0.2:
                value = [value, rng.choice(values or ["y"]), "never-there"][:rng.randrange(1, 4)]
            return (field + ("|" + mod if mod else ""), value)
        names = [f"sel{i}" for i in range(rng.randrange(1, 4))] + (["filter"] if rng.random() < 0.3 else [])
        detection = {name: dict(leaf() for _ in range(rng.randrange(1, 3))) for name in names}
        detection["condition"] = rng.choice(["1 of sel*", "all of sel*", "sel0", " and ".join(names), " or ".join(names), "all of them",
                                             "sel0 and not filter" if "filter" in names else "not sel0", "1 of them"])
        rules.append(_rule(f"gen-{n}", category=category, detection=detection,
                           tags=rng.choice([("attack.t1059",), ("attack.t1003.001", "attack.credential-access"), ()])))
    return rules


def _describe(an) -> dict | None:
    if an is None:
        return None
    return {"id": an.id, "title": an.title, "runnable": an.runnable, "skip_reason": an.skip_reason, "car_object": an.car_object,
            "car_action": an.car_action, "severity": an.severity, "coverage": [dataclasses.asdict(c) for c in an.coverage],
            "clauses": [{"name": c.name, "source": c.source} for c in an.clauses]}


def _run(rules: list, rows: dict[str, list[dict]], honor: bool) -> dict:
    """A corpus compiled and run: each rule as the engine sees it (after JSON),
    the report and the hits."""
    seen = json.loads(json.dumps(rules, default=str))
    ans = [sigma.compile_rule(doc, skip_ids=set(SKIP_IDS) if honor else set(), skip_deprecated=honor) for doc in seen]
    kept = [a for a in ans if a is not None]
    hits = [h for a in kept if a.runnable for h in sigma.run_rule(a, rows.get(a.car_object, []))]
    return {"honor_lists": honor, "compiled": [_describe(a) for a in ans], "report": sigma.coverage_report(kept),
            "hits": [dataclasses.asdict(h) for h in hits], "rules_fired": len({h.analytic_id for h in hits})}


def build() -> dict:
    """Every case with what the Python module answers for it."""
    doc: dict = {"generated_by": "python tests/gen_go_sigma_vectors.py", "skip_ids": SKIP_IDS, "conditions": [], "matchers": [], "tags": [],
                 "python_only": PYTHON_ONLY}
    results = _results()
    doc["results"] = results
    for cond in _conditions():
        entry = {"condition": cond, "tokens": sigma._tokenize(cond)}       # noqa: SLF001
        try:
            ast = sigma._CondParser(sigma._tokenize(cond)).parse()         # noqa: SLF001
            entry["says"] = [bool(sigma._eval_cond(ast, r)) for r in results]   # noqa: SLF001
        except Exception:                                                  # noqa: BLE001 - a condition that does not read
            entry["says"] = None
        doc["conditions"].append(entry)
    for mode, value, text in _matcher_probes():
        doc["matchers"].append([mode, value, text, bool(sigma._matcher(mode, value)(text))])   # noqa: SLF001
    for tags in _tag_probes():
        try:
            techs, tactics = sigma.technique_tags(tags)
            doc["tags"].append({"tags": tags, "techniques": techs, "tactics": tactics})
        except TypeError:
            doc["tags"].append({"tags": tags, "raises": True})
    rows = _rows()
    hand = _hand_rules()
    generated = _generated_rules(rows)
    doc["rows"] = rows
    doc["rules"] = json.loads(json.dumps(hand + generated, default=str))
    doc["runs"] = [_run(hand + generated, rows, honor=True), _run(hand + generated, rows, honor=False)]
    return doc


def render() -> str:
    return json.dumps(build(), ensure_ascii=True, separators=(",", ":")) + "\n"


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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/sigma.py: "
                  "run python tests/gen_go_sigma_vectors.py")
            return 1
        print("go sigma vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
