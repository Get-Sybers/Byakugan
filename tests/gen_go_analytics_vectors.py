"""Record the Go analytics package's parity vectors from the Python behaviour layer.

    python tests/gen_go_analytics_vectors.py          # write the vectors
    python tests/gen_go_analytics_vectors.py --check  # exit 1 if they have drifted

go/internal/analytics is the Go port of byakugan/analytics.py. The vectors
this writes (go/internal/analytics/testdata/analytics_vectors.json) hold what
the Python module answers for:

- the pinned corpus: each analytic as it compiles, or the reason it does not,
  and the coverage report;
- pseudocode written to reach every branch of the compiler;
- filter expressions over rows, comparisons of every operator, field lookups;
- rows built from the corpus's own literals, with every hit the runnable
  analytics score on them.

`go test` replays them, and tests/test_go_analytics.py holds them in step
with the Python module for as long as it exists.
"""
from __future__ import annotations

import dataclasses
import json
import os
import random
import re
import sys

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import analytics  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "analytics", "testdata", "analytics_vectors.json")


def _corpus(ans) -> list[dict]:
    return [{"id": a.id, "title": a.title, "runnable": a.runnable, "skip_reason": a.skip_reason,
             "car_object": a.car_object, "car_action": a.car_action,
             "clauses": [{"name": c.name, "source": c.source} for c in a.clauses],
             "coverage": [dataclasses.asdict(c) for c in a.coverage],
             "pseudocode": a.pseudocode, "severity": a.severity} for a in ans]


def _pseudocode() -> list[str]:
    f = 'filter p where (exe == "a.exe")'
    return [
        "p = search Process:Create\n" + f, "search Process:Create\n" + f, "p = search Process:Create",
        "nothing here", "", "p = search Process:Create\nq = search File:Create\n" + f,
        "p = search Process:Create\n" + f + "\nx = join p", "p = search Process:Create\ncount = " + f,
        "p = search Process:Create\nGROUP by host\n" + f, "p = search Process:Create\nq = filter p where (a == 1)\nr = filter q where (b == 2)",
        "p = search Process:Create\n" + f + "\nrecent = filter p where (t > now)", "p = search Process:Create\nx = a - b\n" + f,
        "p = search Process:Create\n" + f + "\nhistoric_x = 1", "p = search Process:Create\ncurrent_set = 1\n" + f,
        "p = search Process:Create\nfilter p where exe == a.exe", "p = search Process:Create\nfilter p where (exe == \"a.exe\"",
        "p = search Process:Create\nfilter p where (exe ==)", "p = search Process:Create\nfilter p where (exe \u201ca\u201d)",
        "p = search Process:Create\nbad = filter p where (== 1)\ngood = filter p where (pid >= 4)\nfilter p where (a = b)\nfilter p where (c != d)",
        "p = search Process:Create\nFILTER p WHERE(exe==\"a\")", "p = search Process:Create\nx=filter p where\n\n  ( (a == 1) or (b == 2) ) trailing (c == 3)",
        "p=search   Process : Create\nfilter p where (a == 1)", "p = search User_Session:Log_In\nfilter p where (a == 1)",
        "p = search Process:Create\nout = filter p where (a == 1)\nout2 = filter  p  where (b in [1, \"two\", three])",
        "p = search Process:Create filter p where (a == 1) filter p where (b == 2)",
        "p = search Process:Create\n" + f + "\nnowhere = 1", "p = search Process:Create\n" + f + "\n-- a - b",
        "research Process:Create\n" + f, "p = search Process:Create\nprefilter p where (a == 1)",
        "p1 = search Process:Create\nfilter p1 where (a == 1)\nfilter p2 where (b == 2)",
    ]


def _expressions() -> list[str]:
    return ['exe == "cmd.exe"', "exe == cmd.exe", "exe = 'CMD.EXE'", 'exe != "cmd.exe"', 'exe == "c*.exe" and pid >= 100',
            'exe == "a.exe" or exe == "b.exe" and pid < 5', '(exe == "a.exe" or exe == "b.exe") and pid < 5',
            'not exe == "a.exe"', 'not not exe == "a.exe"', 'NOT (exe == "a.exe" OR pid == 4)', 'command_line match "-R .* -pw"',
            'command_line MATCH "^cmd"', 'exe in ["a.exe", "b.exe", c.exe]', "exe in a.exe", 'exe in []', "exe in [a.exe",
            'pid > "9"', "pid <= 4.5", "pid > abc", 'image_path == "C:\\Windows\\System32\\cmd.exe"',
            'image_path == "*\\system32\\*"', 'command_line == "*%APPDATA%*"', 'command_line == "%%"', 'command_line == "100%"',
            'native.EventID == 1', "native.a.b == x", "a.b == 1", 'exe == "a.exe" extra', "(exe == 1", "exe == 1)", "",
            "exe", "exe ==", "== 1", 'exe == "unterminated', "exe ~ 1", "exe == [a, b]", "exe == [(, )]", "and == 1",
            "not", "exe match", 'exe match "(unclosed"', 'exe match "[a-z]+\\.EXE$"', 'exe == "\u0130.exe"', 'exe == "*\u017f*"',
            "exe\u00a0==\u2003cmd.exe", "exe == 'it''s'", 'exe=="a"and pid=4', "pid = 4 or pid = 0x4", "pid >= 1_0"]


def _rows() -> list[dict]:
    return [
        {"car_action": "create", "exe": "cmd.exe", "pid": 4, "command_line": "cmd /c x -R 1 -pw y"},
        {"exe": r"C:\Windows\System32\CMD.EXE", "pid": "100", "image_path": r"C:\Windows\System32\cmd.exe"},
        {"exe": "/usr/bin/c1.exe", "pid": "9", "command_line": r"echo %APPDATA%\x"}, {"exe": "b.exe", "pid": 4.5, "command_line": "%%"},
        {"exe": None, "pid": None}, {}, {"exe": "", "pid": ""}, {"exe": "a.exe", "pid": "abc", "command_line": "100%"},
        {"exe": {"nested": 1}, "native": {"exe": "a.exe", "EventID": 1, "a": {"b": "x"}}}, {"_native": {"exe": "c.exe", "EventID": "1"}},
        {"a": {"b": 1}, "native": {"a.b": 2}}, {"a.b": "1", "a": {"b": 2}}, {"exe": ["a.exe"], "pid": True}, {"exe": 5, "pid": "1e2"},
        {"exe": "I.EXE", "command_line": "x\ncmd y"}, {"exe": "\u0131.exe", "pid": " 10 "}, {"exe": "X\u017fY", "pid": "0x4"},
        {"exe": "it's", "pid": "10"}, {"exe": "c.exe\n", "pid": "nan"}, {"exe": "A.EXE", "native": "not a record", "pid": "inf"},
    ]


def _compare_probes() -> list[list]:
    values = [None, "cmd.exe", "CMD.EXE", r"C:\Windows\cmd.exe", "C:/Windows/cmd.exe", "", "a", "10", " 10 ", 10, 10.0, "9", True,
              False, 0, "abc", ["a"], {"a": 1}, "x\ny", "line\n", "caf\u00e9", "\u0130", "1_0", "0x10", "inf", "nan", "1e3", "-5"]
    rhs = ["cmd.exe", "CMD.exe", "c*.exe", "*", "", r"C:\Windows\cmd.exe", r"*\cmd.exe", "%windir%\\cmd.exe", "%%", "%", "a%b",
           "10", "9", "abc", ["a", "cmd.exe"], [], ["c*"], "x.y", "^cmd", "(", "i", "\u0131", "[a-z]+", "line", "1000", "-5", "nan"]
    ops = ["==", "=", "!=", "match", ">", ">=", "<", "<=", "in", "like", ""]
    return [[v, op, r] for v in values for op in ops for r in rhs]


def _lower_probes() -> list[str]:
    """Text whose lower case is not letter by letter: the dotted capital I,
    and the capital sigma, which is a final sigma where it ends a word."""
    S = "\u03a3"
    return ["ABC", "\u0130", "\u0130STANBUL", "I\u0307", "\u0131", S, "\u0391" + S, S + "\u0391", "\u0391" + S + "\u0391",
            "\u039f\u0394\u039f" + S, "\u039f\u0394\u039f" + S + " \u039f\u0394\u039f" + S, "A" + S, "a" + S, "1" + S, " " + S,
            "A" + S + "1", "A" + S + ".", "A" + S + ".B", "A" + S + "'", "A" + S + "'B", "A'" + S, "A." + S + " ", "A\u0301" + S,
            "A" + S + "\u0301", "A" + S + "\u0301B", "A:" + S, "A-" + S, "A-" + S + "-B", "A" + S + S, "A" + S + S + "A", S + S,
            "\u00df" + S, "\u01c5" + S, "\u02b0" + S, "A\u02b0" + S, "A" + S + "\u02b0", "A" + S + "\u02b0B", "A\u00ad" + S,
            "A" + S + "\u00adB", "A\u2019" + S + "\u2019B", "A\u00b7" + S, "\u2160" + S, "\u24b6" + S, "A" + S + "\u24d0",
            "\u0391\u03a3\u03a3\u039f\u03a3", "\U0001d400" + S, "\u0410" + S, "A\u200d" + S, "A_" + S, "A" + S + "_B", "\u00aa" + S,
            "C:\\Users\\\u0393\u0399\u03a9\u03a1\u0393\u039f\u03a3\\x.EXE", "\u1e9e", "\u212a", "\ufb01", "\u1f88"]


def _comparisons(source: str) -> list[tuple[str, str, str]]:
    """The (field, operator, literal) comparisons a clause is made of."""
    toks = analytics._lex(source)                                          # noqa: SLF001
    out = []
    for i, (kind, text) in enumerate(toks):
        if kind == "word" and i + 2 < len(toks) and (toks[i + 1][0] == "op" or toks[i + 1][1].lower() in ("match", "in")):
            value = toks[i + 2][1]
            out.append((text, toks[i + 1][1].lower(), value[1:-1] if toks[i + 2][0] == "str" else value))
    return out


def _fuzz_rows(ans, seed: int = 157, loose: int = 250, aimed: int = 12) -> dict[str, list[dict]]:
    """Rows of each object the runnable analytics search, built from the
    literals the corpus compares its fields to. Some are aimed at one clause,
    with every field it tests set to something it tests for; the rest mix the
    literals of every clause, so that clauses are missed as well as met."""
    rng = random.Random(seed)

    def concrete(lit: str) -> str:
        """A value a literal could match: its stars and variables filled in."""
        lit = re.sub(r"%[^%]*%", lambda _m: rng.choice(["C:\\Users\\x", "", "%VAR%"]), lit)
        lit = lit.replace(".*", rng.choice(["", " mid "])).replace("*", rng.choice(["", "x", " -a ", "C:\\dir\\"]))
        lit = re.sub(r"\(([^()|]*)\{\{pipe\}\}[^()]*\)", r"\1", lit).replace("\\.", ".").lstrip("$^")
        return rng.choice([lit, lit, lit.upper(), lit.lower(), "C:\\Windows\\System32\\" + lit, lit + " ", "x" + lit])

    def put(row: dict, field: str, value) -> None:
        """Set a field, dotted or not, on the row or in its native record."""
        at = row.setdefault("native", {}) if rng.random() < 0.15 else row
        *path, leaf = field.split(".")
        for part in path:
            nxt = at.get(part)
            at[part] = nxt = nxt if isinstance(nxt, dict) else {}
            at = nxt
        at[leaf] = value

    out: dict[str, list[dict]] = {}
    by_object: dict[str, list[tuple[str, list[tuple[str, str, str]]]]] = {}
    for a in ans:
        if a.runnable:
            for c in a.clauses:
                by_object.setdefault(a.car_object, []).append((a.car_action, _comparisons(c.source)))
    for obj, clauses in by_object.items():
        rows = []
        actions = sorted({action for action, _ in clauses})
        everything = [cmp for _action, cmps in clauses for cmp in cmps]

        def base(action: str) -> dict:
            return {"car_object": obj, "car_action": action, "guid": f"{obj}-{len(rows)}",
                    "timestamp": "2026-01-01T00:00:00Z", "source_host": rng.choice(["H1", "H2", None])}
        for action, cmps in clauses:
            wanted: dict[str, list[str]] = {}
            for field, op, lit in cmps:
                if op != "!=":
                    wanted.setdefault(field, []).append(lit)
            for _ in range(aimed):
                row = base(action if rng.random() < 0.9 else "other")
                for field, lits in wanted.items():
                    if rng.random() < 0.08:
                        put(row, field, rng.choice(["unrelated.exe", "", None, 7]))
                    elif len(lits) > 1 and rng.random() < 0.6:      # one value that meets every test of the field
                        put(row, field, " ".join(concrete(lit).strip() for lit in lits))
                    else:
                        put(row, field, concrete(rng.choice(lits)))
                rows.append(row)
        for _ in range(loose):
            row = base(rng.choice(actions + ["other"]))
            for field, _op, lit in rng.sample(everything, k=min(len(everything), rng.randrange(1, 6))):
                put(row, field, rng.choice([concrete(lit), concrete(lit), None, "", 0, 443, "443", True]))
            rows.append(row)
        out[obj] = rows
    return out


def build() -> dict:
    """Every case with what the Python module answers for it."""
    ans = analytics.load_analytics()
    doc: dict = {"generated_by": "python tests/gen_go_analytics_vectors.py", "corpus": _corpus(ans),
                 "report": analytics.coverage_report(ans), "pseudocode": [], "expressions": [], "compare": [], "words": []}
    for code in _pseudocode():
        obj, act, clauses, reason = analytics.compile_pseudocode(code)
        doc["pseudocode"].append({"code": code, "object": obj, "action": act, "reason": reason,
                                  "clauses": [{"name": c.name, "source": c.source} for c in clauses]})
    rows = _rows()
    doc["rows"] = rows
    for text in _expressions():
        try:
            pred = analytics._compile_expr(text)                           # noqa: SLF001
        except analytics._ExprError:                                       # noqa: SLF001
            doc["expressions"].append({"expr": text, "matches": None})
            continue
        doc["expressions"].append({"expr": text, "matches": [bool(pred(r)) for r in rows]})
    doc["fields"] = [{"row": n, "name": name, "want": analytics._field(r, name)}      # noqa: SLF001
                     for n, r in enumerate(rows) for name in ("exe", "pid", "native.exe", "EventID", "a.b", "native", "a", "missing")]
    probes = _compare_probes()
    random.Random(157).shuffle(probes)
    doc["compare"] = [[v, op, r, analytics._cmp(v, op, r)] for v, op, r in probes[:3000]]       # noqa: SLF001
    for word in ["Process", "process", "UserSession", "User Session", "user_session", "Thread", "REGISTRY", "Nope", "", "File!", "Flow2"]:
        obj = analytics._car_object(word)                                  # noqa: SLF001
        doc["words"].append({"word": word, "snake": analytics._snake(word), "object": obj,                       # noqa: SLF001
                             "actions": {w: analytics._car_action(w, obj) for w in                               # noqa: SLF001
                                         ("Create", "create", "RemoteCreate", "remote create", "LogIn", "Log_in", "nope")}
                             if obj else None})
    doc["lower"] = [[w, w.lower()] for w in _lower_probes()]
    fuzz = _fuzz_rows(ans)
    hits = analytics.flag_rows(fuzz, ans)
    doc["fuzz"] = {"rows": fuzz, "hits": [dataclasses.asdict(h) for h in hits],
                   "analytics_hit": len({h.analytic_id for h in hits})}
    return doc


def render() -> str:
    return json.dumps(build(), indent=None, ensure_ascii=True, separators=(",", ":")) + "\n"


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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/analytics.py: "
                  "run python tests/gen_go_analytics_vectors.py")
            return 1
        print("go analytics vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
