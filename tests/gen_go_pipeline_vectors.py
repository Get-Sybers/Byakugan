"""Record the Go pipeline package's parity vectors from the Python pipeline.

    python tests/gen_go_pipeline_vectors.py          # write the vectors
    python tests/gen_go_pipeline_vectors.py --check  # exit 1 if they have drifted

go/internal/pipeline is the Go port of byakugan/pipeline.py. The vectors this
writes (go/internal/pipeline/testdata/pipeline_vectors.json) hold what the
Python module answers for:

- which maps a file name is routed to;
- whether a file is a raw log2timeline container;
- which sources a processed tree holds, for trees written from a list of
  their files, directories and links;
- which files make up one source.

`go test` replays them, and tests/test_go_pipeline.py holds them in step with
the Python module for as long as it exists.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from byakugan import pipeline  # noqa: E402

VECTORS = os.path.join(_REPO, "go", "internal", "pipeline", "testdata", "pipeline_vectors.json")
ROOT = "ROOT"   # stands for the directory a tree was written under


def _route_names() -> list[str]:
    names = []
    for pattern, _keys in pipeline.ROUTES:
        names += [pattern, f"HOST_{pattern}", f"/data/processed/x/{pattern}", f"{pattern}.bak"]
        if pattern.endswith(".jsonl"):
            tool = pattern[:-6]
            names += [f"{tool}/asset-1.jsonl", f"/p/{tool}/img_C.jsonl", f"{tool}/sub/asset.jsonl",
                      f"{tool}/asset.json", f"x{tool}/asset.jsonl"]
    names += ["", "/", "nothing.txt", "unknown.jsonl", "dir/", "gore/", "gore/x.jsonl/", "a/b/c.jsonl",
              "conn.json", "CONN.JSON", "x_conn.json.gz", "Security_EvtxECmd_Output.json",
              "goevtx.jsonl", "sub/goevtx.jsonl", "timeline.jsonl", "car.db", ".jsonl", "x/.jsonl",
              "//x.jsonl", "gore//asset.jsonl", "caf\u00e9/gore.jsonl", "gore/caf\u00e9.jsonl"]
    return list(dict.fromkeys(names))


_EVENT = {"data_type": "windows:prefetch:execution", "parser": "prefetch", "timestamp": 1}
_WRAPPED = {"Record": _EVENT, "RecordId": 1, "data_type": "x"}


def _raw_cases() -> list[dict]:
    one = json.dumps(_EVENT)
    cases = [
        ("a bare Plaso event", "image.jsonl", one + "\n"),
        ("a wrapped table row", "table.jsonl", json.dumps(_WRAPPED) + "\n"),
        ("a record with no data_type", "x.jsonl", '{"parser": "prefetch"}\n'),
        ("not a .jsonl name", "image.json", one + "\n"),
        ("an upper-case extension", "image.JSONL", one + "\n"),
        ("an empty file", "empty.jsonl", ""),
        ("only blank lines and brackets", "blank.jsonl", "\n  \n[\n]\n,\n"),
        ("brackets and blanks before the record", "array.jsonl", "[\n\n  " + one + ",\n]\n"),
        ("a trailing comma on the record", "comma.jsonl", one + ",,,\n"),
        ("only the first record decides", "first.jsonl", json.dumps(_WRAPPED) + "\n" + one + "\n"),
        ("the first record is not JSON", "bad.jsonl", "not json\n" + one + "\n"),
        ("the first record is a list", "list.jsonl", "[1, 2]\n" + one + "\n"),
        ("the first record is a string", "text.jsonl", '"data_type"\n'),
        ("carriage returns end lines", "cr.jsonl", "\r\r" + one + "\r" + json.dumps(_WRAPPED) + "\r"),
        ("a byte order mark is not stripped", "bom.jsonl", "\ufeff" + one + "\n"),
        ("a byte order mark after a blank line", "bom2.jsonl", "\n\ufeff" + one + "\n"),
        ("no newline at the end", "nonl.jsonl", one),
        ("whitespace of other kinds around the record", "ws.jsonl", "\x1c\u00a0\u2003" + one + "\u3000\x1f\n"),
        ("a data_type that is null", "null.jsonl", '{"data_type": null}\n'),
        ("a Record key that is null", "nullrec.jsonl", '{"data_type": "x", "Record": null}\n'),
        ("keys in another case", "case.jsonl", '{"Data_Type": "x"}\n'),
        ("a truncated record", "cut.jsonl", '{"data_type": "x"'),
        ("NaN is JSON here", "nan.jsonl", '{"data_type": NaN}\n'),
    ]
    out = [{"name": n, "file": f, "bytes": text.encode("utf-8").hex()} for n, f, text in cases]
    out.append({"name": "bytes that are not UTF-8 before the record", "file": "latin.jsonl",
                "bytes": (b"\xff\xfe\n" + one.encode()).hex()})
    out.append({"name": "bytes that are not UTF-8 inside the record", "file": "inside.jsonl",
                "bytes": b'{"data_type": "caf\xe9"}\n'.hex()})
    out.append({"name": "a file that does not exist", "file": "absent.jsonl", "bytes": None})
    return out


def _f(*paths: str) -> list[dict]:
    return [{"file": p} for p in paths]


def _trees() -> list[dict]:
    return [
        {"name": "every lane, in its current layouts",
         "entries": _f("windowlicker/goevtx/HOST01_Security.evtx/goevtx.jsonl",
                       "windowlicker/case-7/gore/HOST01/img_SOFTWARE/gore.jsonl",
                       "windowlicker/gomft/asset-1.jsonl", "windowlicker/gomft/asset-2.jsonl",
                       "windowlicker/gomft/asset-3.jsonl.part", "windowlicker/gomft/notes.txt",
                       "windowlicker/case-7/goprefetch/asset-9.jsonl",
                       "windowlicker/hostA/Security_EvtxECmd_Output.json",
                       "windowlicker/hostA/System_EvtxECmd_Output.json",
                       "daemonhunter/newtool/item-1/newtool.jsonl", "daemonhunter/newtool/item-2/other.jsonl",
                       "daemonhunter/odd/item/gore.jsonl",
                       "zeek/cap1/conn.json", "zeek/cap1/dns.json", "zeek/case-7/cap2/zeek.jsonl",
                       "zeek/empty/readme.txt", "zeek/conn.json",
                       "log2timeline/HOSTX/timeline.jsonl", "log2timeline/HOSTX/psort.jsonl",
                       "log2timeline/HOSTX/image_export.jsonl", "log2timeline/case-7/HOSTY/timeline.jsonl",
                       "log2timeline/image1.jsonl", "log2timeline/case-7/image2.jsonl",
                       "log2timeline/timeline.jsonl",
                       "anamnesis/IMG-1/car.db", "anamnesis/case-7/IMG-2/car.db", "anamnesis/car.db",
                       "anamnesis/IMG-3/car.db.part",
                       "byakugan/zeek_cap1/car_flow.jsonl", "byakugan-load/x/goevtx.jsonl",
                       "exchange/x/conn.json", "detections/sigma/x.jsonl")},
        {"name": "the older layouts, beside staging directories",
         "entries": _f("windows_logs/HOST01_Security.evtx/goevtx.jsonl",
                       "windows_logs/hostA/Security_EvtxECmd_Output.json",
                       "windows_logs/_extracted_evtx/img/export/x_EvtxECmd_Output.json",
                       "log2timeline/jsonl/M57-JO.E01/timeline.jsonl", "log2timeline/storage/M57-JO.E01/extra.jsonl",
                       "log2timeline/jsonl/top.jsonl", "log2timeline/_extracted/img/image.jsonl",
                       "jsonl/SRC/timeline.jsonl", "jsonl/raw.jsonl", "jsonl/storage/kept/timeline.jsonl",
                       "godfir-toolz/gore/img_SOFTWARE/gore.jsonl", "godfir-toolz/gore/img_SYSTEM/gore.jsonl",
                       "godfir-toolz/goese/item/NetworkDataUsage.jsonl", "godfir-toolz/goese/item/goese.jsonl",
                       "godfir-toolz/HOSTB/PrefetchDump_Output.json", "godfir-toolz/hostc/readme.txt",
                       "godfir-toolz/newtool/item/newtool.jsonl.part",
                       "godfir-toolz/othertool/item/othertool.jsonl",
                       "godfir-toolz/gowxt/readme.txt", "godfir-toolz/_extracted/img/gore.jsonl",
                       "godfir-toolz/stray.jsonl",
                       "memory/OLD/car.db", "memory/_staging/IMG/car.db")},
        {"name": "event logs at the lane root, and names that fold to one",
         "entries": _f("windows_logs/top_EvtxECmd_Output.json", "windows_logs/a_b/x_EvtxECmd_Output.json",
                       "windows_logs/a/b/y_EvtxECmd_Output.json", "windows_logs/a/b_c/goevtx.jsonl",
                       "windows_logs/a_b/c/goevtx.jsonl", "zeek/a_b/conn.json", "zeek/a/b/conn.json",
                       "anamnesis/a_b/car.db", "anamnesis/a/b/car.db")},
        {"name": "links: one to a directory is never entered, one to a file is a file",
         "entries": _f("zeek/cap1/conn.json", "godfir-toolz/HOSTB/x.json")
         + [{"link": "zeek/linked", "to": "cap1"}, {"link": "zeek/cap3/conn.json", "to": "../cap1/conn.json"},
            {"dir": "zeek/cap3"}, {"link": "zeek/cap4/broken.json", "to": "nowhere"}, {"dir": "zeek/cap4"},
            {"link": "godfir-toolz/HOSTLINK", "to": "HOSTB"}, {"link": "anamnesis", "to": "zeek"},
            {"link": "memory/IMG/car.db", "to": "/dev/null"}, {"dir": "memory/IMG"}]},
        {"name": "tool directories by shape, and hosts in other scripts",
         "entries": _f("godfir-toolz/gore/readme.txt", "godfir-toolz/custom/item/custom.jsonl",
                       "godfir-toolz/half/item/half.jsonl.part", "godfir-toolz/host-\u00e9/x.json",
                       "godfir-toolz/host/item/other.jsonl", "godfir-toolz/deep/a/b/deep.jsonl",
                       "godfir-toolz/gojle/a/b/c/gojle.jsonl", "godfir-toolz/x/gomft.jsonl",
                       "godfir-toolz/gomft/x/y.jsonl")
         + [{"dir": "godfir-toolz/emptyhost"}, {"dir": "godfir-toolz/_staged"}]},
        {"name": "the root named with a slash at its end", "root_suffix": "/",
         "entries": _f("zeek/cap1/conn.json", "anamnesis/IMG-1/car.db", "windows_logs/h/goevtx.jsonl",
                       "log2timeline/h/timeline.jsonl", "godfir-toolz/gore/i/gore.jsonl", "godfir-toolz/HOST/x.json")},
        {"name": "lanes that are files, and lanes that are empty",
         "entries": _f("zeek", "windowlicker", "log2timeline") + [{"dir": "anamnesis"}, {"dir": "godfir-toolz"},
                                                                   {"dir": "windows_logs/empty"}]},
        {"name": "an empty tree", "entries": []},
        {"name": "a tree that does not exist", "entries": None},
    ]


def _file_cases() -> list[dict]:
    return [
        {"name": "a directory's files, in name order",
         "entries": _f("src/b.json", "src/a.json", "src/C.json", "src/_x.json", "src/10.json", "src/9.json"),
         "path": "src"},
        {"name": "a file is a source of one", "entries": _f("src/a.json"), "path": "src/a.json"},
        {"name": "a path that does not exist is handed on as it is", "entries": [], "path": "absent/x.json"},
        {"name": "an empty directory", "entries": [{"dir": "src"}], "path": "src"},
        {"name": "one level of sub-directory", "entries": _f("src/z.json", "src/sub/b.json", "src/sub/a.json"),
         "path": "src"},
        {"name": "a link to a file is a file; a link to a directory is not entered",
         "entries": _f("src/a.json", "elsewhere/inner.json")
         + [{"link": "src/l.json", "to": "a.json"}, {"link": "src/d", "to": "../elsewhere"}], "path": "src"},
    ]


def write_tree(root: str, entries: list[dict]) -> None:
    """Write a tree from its entries: files (empty), directories and links."""
    for e in entries:
        path = os.path.join(root, e.get("file") or e.get("dir") or e["link"])
        if "dir" in e:
            os.makedirs(path, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if "link" in e:
            os.symlink(e["to"], path)
        else:
            with open(path, "w", encoding="utf-8"):
                pass


def _placed(path: str, root: str) -> str:
    """A path under the tree's root, with the root replaced by its stand-in."""
    assert path.startswith(root), (path, root)
    return ROOT + path[len(root):]


def build() -> dict:
    """Every case with what the Python pipeline answers for it."""
    doc: dict = {"generated_by": "python tests/gen_go_pipeline_vectors.py",
                 "evtx_maps": list(pipeline.EVTX_MAPS), "routes": [], "raw_l2t": [], "trees": [], "files": []}
    for name in _route_names():
        doc["routes"].append({"path": name, "artefacts": pipeline.route(name)})
    for case in _raw_cases():
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, case["file"])
            if case["bytes"] is not None:
                with open(path, "wb") as fh:
                    fh.write(bytes.fromhex(case["bytes"]))
            doc["raw_l2t"].append({**case, "raw": pipeline._is_raw_l2t(path)})  # noqa: SLF001
    for tree in _trees():
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "processed")
            if tree["entries"] is not None:
                os.makedirs(root)
                write_tree(root, tree["entries"])
            given = root + tree.get("root_suffix", "")
            sources = [[name, _placed(path, root), host] for name, path, host in pipeline.discover_sources(given)]
            doc["trees"].append({"name": tree["name"], "entries": tree["entries"],
                                 "root_suffix": tree.get("root_suffix", ""), "sources": sources})
    for case in _file_cases():
        with tempfile.TemporaryDirectory() as tmp:
            write_tree(tmp, case["entries"])
            files = [_placed(p, tmp) for p in pipeline._iter_source_files(os.path.join(tmp, case["path"]))]  # noqa: SLF001
            doc["files"].append({**case, "source_files": files})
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
            print(f"{os.path.relpath(VECTORS, _REPO)} has drifted from byakugan/pipeline.py: "
                  "run python tests/gen_go_pipeline_vectors.py")
            return 1
        print("go pipeline vectors OK:", os.path.relpath(VECTORS, _REPO))
        return 0
    os.makedirs(os.path.dirname(VECTORS), exist_ok=True)
    with open(VECTORS, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("wrote", os.path.relpath(VECTORS, _REPO))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
