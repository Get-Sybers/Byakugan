#!/usr/bin/env python3
"""The live-Elasticsearch end-to-end gate (epic #99 phase 8): the one claim
unit tests cannot make — that a real Elasticsearch + Kibana, driven only
through `elastic.loader.load`/`go/internal/timeline`'s own public surface,
actually behaves the way the projection contract and the rendered elastic/
tree promise. `tests/test_load.py` (a stdlib `http.server` stand-in) and
`tests/test_timeline_elastic.py` already prove the WIRE PROTOCOL against a
stub; this proves the CLUSTER — real templates, a real Kibana space, real
aliases, a real least-privilege identity, a real re-push — which only CI
(GitHub's ubuntu-latest, `.github/workflows/elastic-e2e.yml`: a throwaway
Elasticsearch + Kibana started with plain `docker run`, no compose file or
stack of this repo's own) can run, since this sandbox has no Docker daemon.

Nine steps, run in order:

  A. Materialise a small, honest CAR tree — 2 sources, written by the engine
     itself (`byakugan-parse store-export`, then `relationships --derive`: the
     sequence a build runs once its rows are enriched), never hand-built JSON
     pretending to be one.
  A2. That tree as `byakugan_loader`, on a cluster that has none of the
     templates yet, into a namespace of its own: Elasticsearch takes every
     document and guesses the types, so the load must fail and say why. It
     needs a cluster nobody has set up, as step B's Kibana space does.
  B. First load, push mode, as the `elastic` superuser: `--setup` (templates +
     the Kibana space) + a genuine push; assert per-stream created == bundled,
     every stream verified, the composed `logs-car-process` index template
     exists, the `byakugan` Kibana space exists, and the
     `car-timeline-dashboard` saved object was imported INTO that space.
  C. Prove the CAR-name field ALIASES are live: a term query on
     `car.process.command_line` (an Elasticsearch field alias onto
     `process.command_line` — see `SSOT/utils/generator/elastic_templates.py`)
     finds the one process row seeded with it; a `logs-car.rel-*` document
     carries `car.rel.relationship`.
  C2. The native relationship JOIN, live: `FROM logs-car.process-<ns> | LOOKUP
     JOIN car-relationships-<ns> ON event.id` stamps process rows with their
     edges (car.related.*) — the layer the car-relationships lookup index
     (SSOT/model/relationships/lookup.yaml) adds ON TOP of the logs-car.rel-* edge
     stream and `byakugan timeline`, never replacing them.
  D. Re-push the SAME tree, `--force`, authenticated as `byakugan_loader`
     (role `logs_car_writer`: create_doc/create_index/auto_configure/read/
     view_index_metadata on `logs-car.*` and `car-relationships-*` only — no
     template/cluster privileges; the workflow creates both with the same two
     calls DX_DFIR's stack deploy makes) —
     proves both idempotency (100% already_present against a live cluster)
     and that this identity's narrower grant is sufficient for the
     steady-state path.
  E. The engine's timeline of the local tree vs `--elastic` (the same
     namespace) — byte-compare `timeline.jsonl`.
  F. The model's own fixtures (`SSOT/fixtures/valid`), as `byakugan_loader`,
     into a namespace of their own: this identity can start a case,
     Elasticsearch takes every row the model must accept, and what each stream
     maps on the cluster is, field for field, what the schema gives.
  G. What `byakugan_loader` may not do to the case it has just loaded: delete
     or change a document, change a stream, or add a field by writing one.

`--offline-selftest` runs only step A, the LOCAL half of step E (build the
tree, build+write the local timeline, check the tree/count invariants) and the
bundles of step F, and touches no network — this is what this script's own
logic can be proven against without a live cluster.

    python scripts/e2e_elastic.py --offline-selftest
    python scripts/e2e_elastic.py --es-url http://127.0.0.1:9200 --kibana-url http://127.0.0.1:5601 \
        --es-user elastic --es-password "$ELASTIC_PASSWORD" \
        --loader-user byakugan_loader --loader-password "$BYAKUGAN_LOADER_PASSWORD" \
        --namespace e2e

Every assertion failure prints exactly what differed (to stderr) and exits
non-zero; success prints a compact proof summary and exits 0.

Dependencies: the standard library and this repository's own Python tools (no
`requests`, no elasticsearch client — the same stdlib-`urllib` posture as
`elastic.loader.load` itself, via `elastic.loader.load`'s own re-exported
`_http` helpers).
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import sys
import tempfile
import uuid

import yaml

# The tools are modules named by their path, found from the repository's root:
# put it on this process's path, and on the path of the tools the engine starts.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ["PYTHONPATH"] = os.pathsep.join(p for p in (_ROOT, os.environ.get("PYTHONPATH")) if p)

from SSOT.utils import tree  # noqa: E402
from elastic.loader import load  # noqa: E402

# the engine's timeline starts the Elasticsearch reader with this interpreter
os.environ.setdefault("BYAKUGAN_PYTHON", sys.executable)

# --------------------------------------------------------------------------- #
# The fixture: 2 sources, replicated (not imported) from tests/test_load.py's
# own `_events`/`_build_tree` approach. Replicated rather than imported
# because tests/ is not an importable package outside pytest collection
# (pyproject.toml's `[tool.pytest.ini_options] pythonpath = ["tests"]` only
# takes effect under pytest itself; this script runs standalone, in CI and
# under --offline-selftest alike) — see the module docstring above for what
# this extends test_load.py's fixture WITH (a parent link, an owned file, an
# authentication<->user_session LUID pair, a trivial derived edge).
# --------------------------------------------------------------------------- #
SOURCES = (("hostA", "srcA-"), ("hostB", "srcB-"))
N_SOURCES = len(SOURCES)
OBJECTS_PER_SOURCE = 5             # 2 process + file + authentication + user_session
# per source: parent->child (declared), owner->file (declared), auth->session
# (declared, the LUID pair) + the process<->file sha256 match (derived) —
# see _make_events's comments for exactly which row produces which edge.
DECLARED_EDGES_PER_SOURCE = 3
DERIVED_EDGES_PER_SOURCE = 1
EDGES_PER_SOURCE = DECLARED_EDGES_PER_SOURCE + DERIVED_EDGES_PER_SOURCE
STREAM_OBJECTS = ("process", "file", "authentication", "user_session")


def _make_events(host: str, prefix: str, seeded_command_line: str | None) -> list[dict]:
    """One source's events — plain dicts, already-resolved links, exactly the
    shape tests/test_load.py's own `_events()` constructs (car_object/
    car_action/guid/source_host/timestamp/source_artefact/link_confidence +
    the object's own fields + `_native` for the header's native-only bag) —
    fed straight to CarStore/build_from_events/derive, never through enrich
    (which resolves those links FROM raw pid/offset windows; here they are
    already known, as a finished pipeline run would have left them)."""
    sha256 = hashlib.sha256(f"{prefix}payload".encode("utf-8")).hexdigest()
    luid = f"{prefix}LUID-1"
    image_path = rf"C:\Users\a\{prefix}payload.exe"
    return [
        # process: the parent (create; no parent link of its own).
        {"car_object": "process", "car_action": "create", "guid": f"{prefix}P-parent",
         "source_host": host, "timestamp": "2024-01-01T00:00:00Z",
         "source_artefact": "evtx_sysmon", "link_confidence": "definitive",
         "exe": "explorer.exe", "command_line": r"C:\Windows\explorer.exe",
         "image_path": r"C:\Windows\explorer.exe"},
        # process: the child — create WITH a parent link (-> a declared
        # "parent_process" edge parent--created-->child) and a sha256_hash
        # shared with the file row below (-> the derived pass's
        # process_image_content DERIVED edge, class=derived, method=shared_hash).
        # The FIRST source's child also carries the seeded command_line step C
        # searches for via the car.process.command_line alias.
        {"car_object": "process", "car_action": "create", "guid": f"{prefix}P-child",
         "parent_guid": f"{prefix}P-parent", "source_host": host, "timestamp": "2024-01-01T00:00:01Z",
         "source_artefact": "evtx_sysmon", "link_confidence": "definitive",
         "exe": "payload.exe",
         "command_line": seeded_command_line if seeded_command_line else f"payload.exe --host {host}",
         "image_path": image_path, "sha256_hash": sha256},
        # file: owned by the child process (owning_guid -> a declared
        # spoke_owner "created" edge, process--created-->file) and sharing the
        # child's sha256_hash + path (-> the derived edge above).
        {"car_object": "file", "car_action": "create", "guid": f"{prefix}F-1",
         "owning_guid": f"{prefix}P-child", "source_host": host, "timestamp": "2024-01-01T00:00:02Z",
         "source_artefact": "evtx_sysmon", "link_confidence": "definitive",
         "file_path": image_path, "file_name": f"{prefix}payload.exe", "sha256_hash": sha256},
        # authentication: names the logon session it opened by LUID, native
        # (target_session_guid — not a CAR schema field, so it lives in the
        # header's own native bag, where the engine reads it).
        {"car_object": "authentication", "car_action": "success", "guid": f"{prefix}A-1",
         "source_host": host, "timestamp": "2024-01-01T00:00:03Z",
         "source_artefact": "evtx_security", "link_confidence": "definitive",
         "app_name": "winlogon.exe", "auth_service": "Active Directory", "method": "Kerberos",
         "target_ad_domain": "CORP", "hostname": host, "target_uid": "U-1001", "target_user": "alice",
         "_native": {"target_session_guid": luid, "target_session_link": "definitive"}},
        # user_session: the session the authentication above names — guid ==
        # that same LUID (-> a declared "auth_session" edge, authentication
        # --created--> user_session; the "LUID pair" the task names).
        {"car_object": "user_session", "car_action": "login", "guid": luid,
         "source_host": host, "timestamp": "2024-01-01T00:00:04Z",
         "source_artefact": "evtx_security", "link_confidence": "definitive",
         "hostname": host, "user": "alice", "uid": "U-1001",
         "login_id": luid, "login_type": "interactive", "login_successful": True},
    ]


def build_tree(work_dir: str, marker: str) -> tuple[str, dict]:
    """Step A: a materialised CAR tree over N_SOURCES synthetic sources,
    written by the engine itself: its row store exports the events
    (`byakugan-parse store-export`), then its relationship stages write the
    declared edges and, with the derived pass, the derived ones, the inferred
    nodes and the content nodes (`byakugan-parse relationships --derive`).
    That is the sequence a build runs once its rows are enriched, so the tree
    this produces is what a real build would leave on disk. Returns
    (car_dir, {"seeded_command_line": ...})."""
    car_dir = os.path.join(work_dir, "car")
    seeded_command_line = f"payload.exe --e2e-mark {marker}"
    for i, (host, prefix) in enumerate(SOURCES):
        d = os.path.join(car_dir, host)
        os.makedirs(d, exist_ok=True)
        events = _make_events(host, prefix, seeded_command_line if i == 0 else None)
        tree.engine(["store-export", "--in", "-", "--out-dir", d], events)
        tree.engine(["relationships", "--in", "-", "--out-dir", d, "--derive"], events)

    db_files = sorted(glob.glob(os.path.join(car_dir, "**", "*.db"), recursive=True))
    _check(not db_files, f"materialised tree holds .db file(s) (the engine is JSONL-only): {db_files}")
    return car_dir, {"seeded_command_line": seeded_command_line}


# --------------------------------------------------------------------------- #
# Small helpers: fail loud, diff loud.
# --------------------------------------------------------------------------- #
def _proof(msg: str) -> None:
    print(f"[e2e] {msg}")


def _fail(msg: str) -> None:
    sys.stderr.write(f"E2E FAIL: {msg}\n")
    raise SystemExit(1)


def _check(cond: bool, msg: str) -> None:
    if not cond:
        _fail(msg)


def _first_difference(path_a: str, path_b: str, label_a: str, label_b: str) -> str | None:
    """None when the two files are byte-identical; else exactly what
    differed — the first differing line (or a line-count mismatch)."""
    a = open(path_a, "rb").read()
    b = open(path_b, "rb").read()
    if a == b:
        return None
    la = a.decode("utf-8", "replace").splitlines()
    lb = b.decode("utf-8", "replace").splitlines()
    for i, (x, y) in enumerate(zip(la, lb), 1):
        if x != y:
            return (f"first difference at line {i}:\n"
                    f"  {label_a}:   {x}\n  {label_b}: {y}")
    return f"identical for {min(len(la), len(lb))} lines, but line counts differ: " \
          f"{label_a}={len(la)} {label_b}={len(lb)}"


# --------------------------------------------------------------------------- #
# HTTP: elastic.loader.load's own stdlib-urllib helpers (auth/TLS/request),
# re-exported off `load` — no separate client, no separate auth code path.
# --------------------------------------------------------------------------- #
def _get(url: str, user: str, password: str):
    return load.http_json(url, "GET", None, load.auth_headers("", user, password), load.ssl_context(None))


def _search(args, stream: str, body: dict, user: str, password: str):
    headers = {**load.auth_headers("", user, password), "Content-Type": "application/json"}
    url = f"{args.es_url.rstrip('/')}/{stream}/_search"
    return load.http_json(url, "POST", json.dumps(body, separators=(",", ":")), headers, load.ssl_context(None))


def _query(args, esql: str, user: str, password: str):
    """POST _query (ES|QL) — the LOOKUP JOIN surface step C2 proves. Returns the
    parsed `{columns, values}` response."""
    headers = {**load.auth_headers("", user, password), "Content-Type": "application/json"}
    url = f"{args.es_url.rstrip('/')}/_query"
    return load.http_json(url, "POST", json.dumps({"query": esql}, separators=(",", ":")),
                         headers, load.ssl_context(None))


# --------------------------------------------------------------------------- #
# Step B: first load, push mode, as the elastic superuser.
# --------------------------------------------------------------------------- #
def step_b_first_load(args, car_dir: str, out_dir: str) -> dict:
    _proof("step B: first load, push mode, as the elastic superuser (--setup --kibana-url)")
    summary = load.run(car_dir, out_dir, args.namespace, es_url=args.es_url,
                       es_user=args.es_user, es_password=args.es_password,
                       kibana_url=args.kibana_url, setup=True, force=True)
    _check(summary["status"] == "ok",
          f"step B: load status={summary['status']!r} (expected 'ok'); "
          f"failures={summary.get('failures')}; setup={summary.get('setup')}")

    # "rel" = the relationship timeline; "content" = the attribution layer
    # (the seeded hashes mint content nodes — global by content key — so
    # car_content.jsonl populates logs-car.content-* since the D5 stream landed).
    # car-relationships-<ns> = the relationship LOOKUP index (NOT a logs-car.*
    # data stream): the native-Elastic join layer the edges also fan out to
    # (SSOT/model/relationships/lookup.yaml) — in addition to logs-car.rel-*.
    expected_streams = {f"logs-car.{o}-{args.namespace}" for o in (*STREAM_OBJECTS, "rel", "content")}
    expected_streams.add(f"car-relationships-{args.namespace}")
    got_streams = set(summary["streams"])
    _check(got_streams == expected_streams,
          f"step B: populated streams {sorted(got_streams)} != expected {sorted(expected_streams)}")

    for name, st in sorted(summary["streams"].items()):
        _check(st["created"] == st["documents"],
              f"step B: stream {name}: created={st['created']} != bundled documents={st['documents']}")
        _check(st["failed"] == 0, f"step B: stream {name}: failed={st['failed']} (expected 0)")
        _check(st["verified"] is True and st.get("verify_total") == st["documents"],
              f"step B: stream {name}: verified={st['verified']} verify_total={st.get('verify_total')} "
              f"documents={st['documents']} (expected verified=True, verify_total==documents)")

    setup = summary.get("setup") or {}
    _check(setup.get("ok") is True, f"step B: --setup did not report ok: {setup}")
    _check((setup.get("kibana") or {}).get("ok") is True,
          f"step B: Kibana import did not report ok: {setup.get('kibana')}")

    status, parsed, raw = _get(f"{args.es_url.rstrip('/')}/_index_template/logs-car-process",
                               args.es_user, args.es_password)
    templates = (parsed or {}).get("index_templates") or []
    _check(status == 200 and any(t.get("name") == "logs-car-process" for t in templates),
          f"step B: GET _index_template/logs-car-process: HTTP {status}, body={raw[:300]!r}")

    kheaders = {**load.auth_headers("", args.es_user, args.es_password), "kbn-xsrf": "true"}
    surl = f"{args.kibana_url.rstrip('/')}/api/spaces/space/byakugan"
    sstatus, sparsed, sraw = load.http_json(surl, "GET", None, kheaders, load.ssl_context(None))
    _check(sstatus == 200 and (sparsed or {}).get("id") == "byakugan",
          f"step B: Kibana GET {surl}: HTTP {sstatus}, body={sraw[:300]!r} (the byakugan space must exist)")
    _check((setup.get("kibana") or {}).get("spaces", {}).get("byakugan", {}).get("space") == "created",
          f"step B: the byakugan space was not reported created: {setup.get('kibana')}")
    kurl = f"{args.kibana_url.rstrip('/')}/s/byakugan/api/saved_objects/_find?type=dashboard"
    kstatus, kparsed, kraw = load.http_json(kurl, "GET", None, kheaders, load.ssl_context(None))
    ids = [o.get("id") for o in (kparsed or {}).get("saved_objects") or []]
    _check(kstatus == 200 and "car-timeline-dashboard" in ids,
          f"step B: Kibana GET {kurl}: HTTP {kstatus}, dashboard ids={ids}, body={kraw[:300]!r}")

    total_docs = sum(s["documents"] for s in summary["streams"].values())
    _proof(f"step B OK: {total_docs} documents created across {len(summary['streams'])} streams "
          f"(as {args.es_user}); logs-car-process index template + the byakugan space "
          "+ its car-timeline-dashboard confirmed")
    return summary


# --------------------------------------------------------------------------- #
# Step A2: a load before the templates are there.
# --------------------------------------------------------------------------- #
def step_a2_without_templates(args, car_dir: str, work_dir: str) -> None:
    namespace = f"{args.namespace}bare"
    _proof(f"step A2: a load without the templates, as {args.loader_user}, into the namespace {namespace}")
    summary = load.run(car_dir, os.path.join(work_dir, "bare-out"), namespace, es_url=args.es_url,
                       es_user=args.loader_user, es_password=args.loader_password, force=True)
    _check(summary["status"] == "failed", f"step A2: load status={summary['status']!r} (expected 'failed')")
    for name, st in sorted(summary["streams"].items()):
        _check(st["failed"] == st["documents"] and "without this contract's templates" in "".join(st["errors"]),
               f"step A2: stream {name}: {st}")
    _proof(f"step A2 OK: refused for each of its {len(summary['streams'])} streams, with what to do about it")


# --------------------------------------------------------------------------- #
# Step C: the CAR-name alias + the rel edge, both live.
# --------------------------------------------------------------------------- #
def step_c_alias_and_field_proof(args, info: dict) -> None:
    _proof("step C: live alias + field proof")
    seeded = info["seeded_command_line"]
    stream = f"logs-car.process-{args.namespace}"
    status, parsed, raw = _search(args, stream, {"query": {"term": {"car.process.command_line": seeded}}},
                                  args.es_user, args.es_password)
    total = (((parsed or {}).get("hits") or {}).get("total") or {}).get("value")
    _check(status == 200 and total == 1,
          f"step C: term car.process.command_line={seeded!r} on {stream}: HTTP {status}, "
          f"hits.total.value={total} (expected exactly 1); body={raw[:300]!r}")
    hit_source = parsed["hits"]["hits"][0]["_source"]
    actual_cmd = (hit_source.get("process") or {}).get("command_line")
    _check(actual_cmd == seeded,
          f"step C: the one hit's process.command_line={actual_cmd!r} != seeded {seeded!r} "
          "(the car.process.command_line alias resolved to the wrong concrete field)")

    rel_stream = f"logs-car.rel-{args.namespace}"
    rstatus, rparsed, rraw = _search(args, rel_stream, {"query": {"match_all": {}}, "size": 1},
                                     args.es_user, args.es_password)
    hits = ((rparsed or {}).get("hits") or {}).get("hits") or []
    _check(rstatus == 200 and hits,
          f"step C: {rel_stream} _search match_all: HTTP {rstatus}, 0 hits; body={rraw[:300]!r}")
    rel_value = ((hits[0].get("_source") or {}).get("car") or {}).get("rel", {}).get("relationship")
    _check(bool(rel_value),
          f"step C: {rel_stream} hit carries no car.rel.relationship: _source={hits[0].get('_source')}")

    event_id = (hit_source.get("event") or {}).get("id")
    _proof(f"step C OK: car.process.command_line={seeded!r} -> 1 hit (event.id={event_id}); "
          f"{rel_stream} doc car.rel.relationship={rel_value!r} present")


# --------------------------------------------------------------------------- #
# Step C2: the native-Elastic relationship join, live — the one claim the
# car-relationships LOOKUP index exists to make (SSOT/model/relationships/lookup.yaml).
# --------------------------------------------------------------------------- #
def step_c2_lookup_join_proof(args) -> None:
    """ES|QL `FROM logs-car.process-<ns> | LOOKUP JOIN car-relationships-<ns> ON
    event.id` stamps each process row with its relationships inline. Asserts the
    join resolves at least one edge (car.related.*), proving the lookup index is
    in lookup mode and joinable — the native layer, in ADDITION to the
    logs-car.rel-* edge stream step C just proved and to `byakugan timeline`."""
    _proof("step C2: native LOOKUP JOIN proof (logs-car.process-* -> car-relationships-*)")
    ns = args.namespace
    esql = (f"FROM logs-car.process-{ns} "
            f"| LOOKUP JOIN car-relationships-{ns} ON event.id "
            f"| WHERE car.related.guid IS NOT NULL "
            f"| KEEP event.id, car.related.direction, car.related.relationship, "
            f"car.related.object, car.related.guid "
            f"| LIMIT 50")
    status, parsed, raw = _query(args, esql, args.es_user, args.es_password)
    _check(status == 200 and isinstance(parsed, dict) and "values" in parsed,
          f"step C2: POST _query LOOKUP JOIN: HTTP {status}, body={raw[:300]!r}")
    cols = [c.get("name") for c in parsed.get("columns") or []]
    values = parsed.get("values") or []
    _check(bool(values),
          f"step C2: LOOKUP JOIN returned 0 rows — no process row resolved a relationship "
          f"(columns={cols}); the car-relationships-{ns} join did not stamp anything")
    # every returned row must carry a related guid + verb (the WHERE guarantees the
    # guid; assert the stamp is whole, not a null-padded join artefact)
    rel_i = cols.index("car.related.relationship") if "car.related.relationship" in cols else None
    guid_i = cols.index("car.related.guid") if "car.related.guid" in cols else None
    _check(rel_i is not None and guid_i is not None,
          f"step C2: LOOKUP JOIN result is missing car.related.* columns: {cols}")
    stamped = [row for row in values if row[guid_i] and row[rel_i]]
    _check(bool(stamped),
          f"step C2: no joined row carried both car.related.guid and car.related.relationship "
          f"(columns={cols}, first row={values[0] if values else None})")
    _proof(f"step C2 OK: LOOKUP JOIN ON event.id stamped {len(stamped)} process row(s) with their "
          f"relationships (e.g. {dict(zip(cols, stamped[0]))})")


# --------------------------------------------------------------------------- #
# Step D: idempotent re-push, as the least-privilege byakugan_loader.
# --------------------------------------------------------------------------- #
def step_d_idempotent_least_priv(args, car_dir: str, out_dir: str) -> dict:
    _proof("step D: idempotent re-push, as byakugan_loader (no --setup, --force)")
    summary = load.run(car_dir, out_dir, args.namespace, es_url=args.es_url,
                       es_user=args.loader_user, es_password=args.loader_password, force=True)
    _check(summary["status"] == "ok",
          f"step D: load status={summary['status']!r} (expected 'ok'); "
          f"failures={summary.get('failures')}; setup={summary.get('setup')}")
    for name, st in sorted(summary["streams"].items()):
        _check(st["created"] == 0, f"step D: stream {name}: created={st['created']} (expected 0)")
        _check(st["failed"] == 0, f"step D: stream {name}: failed={st['failed']} (expected 0)")
        _check(st["already_present"] == st["documents"],
              f"step D: stream {name}: already_present={st['already_present']} != "
              f"documents={st['documents']} (expected 100% already_present)")
    total_docs = sum(s["documents"] for s in summary["streams"].values())
    _proof(f"step D OK: {total_docs}/{total_docs} documents already_present via {args.loader_user} "
          "(least privilege) — 0 created, 0 failed")
    return summary


# --------------------------------------------------------------------------- #
# Step E: local timeline vs --elastic, byte-compared.
# --------------------------------------------------------------------------- #
def _timeline(car_dir: str, out_path: str, *source: str) -> dict:
    """The engine's timeline of the tree, or of what `source` names instead
    (`--elastic URL ...`), written to `out_path`. Returns its summary: entries,
    objects, relationships."""
    return json.loads(tree.engine(["timeline", car_dir, "--out", out_path, *source]))


def step_e_timeline_bytecompare(args, car_dir: str, work_dir: str) -> None:
    _proof("step E: timeline byte-compare (local build vs --elastic)")
    local_path = os.path.join(work_dir, "timeline.local.jsonl")
    local = _timeline(car_dir, local_path)

    remote_path = os.path.join(work_dir, "timeline.elastic.jsonl")
    try:
        _timeline(car_dir, remote_path, "--elastic", args.es_url, "--namespace", args.namespace,
                  "--es-user", args.es_user, "--es-password", args.es_password)
    except SystemExit as e:
        raise RuntimeError(f"the timeline from Elasticsearch failed ({e.code})") from e

    diff = _first_difference(local_path, remote_path, "local", "elastic")
    _check(diff is None, f"step E: timeline.jsonl differs, local ({local_path}) vs --elastic "
          f"({remote_path}): {diff}")
    _proof(f"step E OK: timeline byte-identical — {local['entries']} entries, "
          f"{os.path.getsize(local_path)} bytes, local == --elastic")


# --------------------------------------------------------------------------- #
# Step F: the fixtures, and what the cluster maps against what the schema gives.
# --------------------------------------------------------------------------- #
FIXTURES = os.path.join(_ROOT, "SSOT", "fixtures", "valid")


def fixture_tree(work_dir: str) -> tuple[str, int]:
    """The valid fixtures laid out as one source of a CAR tree. A file's name
    starts with the kind of its row: an object's, or relationships, inferred or
    content. Returns (car_dir, how many rows)."""
    car_dir = os.path.join(work_dir, "fixtures")
    source = os.path.join(car_dir, "valid")
    os.makedirs(source, exist_ok=True)
    rows: dict[str, list[dict]] = {}
    for path in sorted(glob.glob(os.path.join(FIXTURES, "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            rows.setdefault(os.path.basename(path).split(".", 1)[0], []).append(yaml.safe_load(fh))
    for kind, of_kind in rows.items():
        with open(os.path.join(source, f"car_{kind}.jsonl"), "w", encoding="utf-8") as fh:
            fh.write("".join(json.dumps(row) + "\n" for row in of_kind))
    return car_dir, sum(map(len, rows.values()))


def _mapped(properties: dict, prefix: str = "") -> dict[str, str]:
    """{path: its type, or what it is an alias of} of a mapping's properties."""
    out: dict[str, str] = {}
    for name, spec in properties.items():
        path = prefix + name
        if "properties" in spec:
            out.update(_mapped(spec["properties"], path + "."))
        else:
            out[path] = f"alias of {spec['path']}" if spec["type"] == "alias" else spec["type"]
    return out


def _template(kind: str, name: str) -> dict:
    with open(os.path.join(load.TEMPLATES_DIR, kind, f"{name}.json"), encoding="utf-8") as fh:
        return json.load(fh)["template"]


def _generated_mapping(stream: str) -> dict[str, str]:
    """What the generated templates give a stream: the header's component and
    its own, or the lookup index's template."""
    family, name = stream.split(".", 1) if "." in stream else (None, stream)
    if family is None:
        return _mapped(_template("lookup", name)["mappings"]["properties"])
    return {path: es_type for component in ("logs-car@header", f"logs-car@{name}")
            for path, es_type in _mapped(_template("component", component)["mappings"]["properties"]).items()}


def step_f_fixtures(args, work_dir: str) -> str:
    """As the least-privilege identity, and the first load of a namespace. The
    first document of a stream sets its data_stream.* constants, a change of its
    mapping: that is what `logs_car_writer` has `auto_configure` for."""
    namespace = f"{args.namespace}fixtures"
    _proof(f"step F: the model's fixtures, as {args.loader_user}, into the namespace {namespace}")
    car_dir, n = fixture_tree(work_dir)
    summary = load.run(car_dir, os.path.join(work_dir, "fixtures-out"), namespace, es_url=args.es_url,
                       es_user=args.loader_user, es_password=args.loader_password, force=True)
    _check(summary["status"] == "ok" and not summary["failures"],
           f"step F: load status={summary['status']!r}; failures={summary['failures']}")
    lookup = f"car-relationships-{namespace}"
    rows = sum(st["created"] for name, st in summary["streams"].items() if name != lookup)
    _check(rows == n, f"step F: {rows} documents created from {n} fixtures")
    for name, st in sorted(summary["streams"].items()):
        _check(st["created"] == st["documents"] and st["verified"] is True, f"step F: stream {name}: {st}")
        status, parsed, raw = _get(f"{args.es_url.rstrip('/')}/{name}/_mapping", args.es_user, args.es_password)
        _check(status == 200 and len(parsed or {}) == 1, f"step F: GET {name}/_mapping: HTTP {status}, body={raw[:300]!r}")
        live = _mapped(next(iter(parsed.values()))["mappings"]["properties"])
        want = _generated_mapping(name.removesuffix(f"-{namespace}"))
        wrong = {path: (live.get(path), want.get(path)) for path in set(live) | set(want) if live.get(path) != want.get(path)}
        _check(not wrong, f"step F: {name}: the cluster and the schema differ, {{path: (cluster, schema)}}: {wrong}")
    _proof(f"step F OK: {n} fixtures taken, over {len(summary['streams'])} streams whose mappings are the schema's")
    return namespace


# --------------------------------------------------------------------------- #
# Step G: what the least-privilege identity may not do.
# --------------------------------------------------------------------------- #
def step_g_guard_rails(args, namespace: str) -> None:
    """Evidence stays as it was loaded: the role holds that, not the loader. The
    lookup index is a plain index, and Elasticsearch lets whoever may create a
    document in one add a field to its mapping too, so that is not tried there."""
    _proof(f"step G: what {args.loader_user} may not do to {namespace}")
    es_url = args.es_url.rstrip("/")
    headers = {**load.auth_headers("", args.loader_user, args.loader_password), "Content-Type": "application/json"}
    everything = json.dumps({"query": {"match_all": {}}})
    stream, lookup = f"logs-car.process-{namespace}", f"car-relationships-{namespace}"
    n = 0
    for name, itself in ((stream, f"_data_stream/{stream}"), (lookup, lookup)):
        _status, found, raw = _search(args, name, {"size": 1, "seq_no_primary_term": True}, args.es_user, args.es_password)
        hits = ((found or {}).get("hits") or {}).get("hits") or []
        _check(bool(hits), f"step G: {name} has no document: {raw[:300]!r}")
        hit = hits[0]
        doc = f"{hit['_index']}/_doc/{hit['_id']}"
        seen = f"?if_seq_no={hit['_seq_no']}&if_primary_term={hit['_primary_term']}"
        tries = [("DELETE", doc, None), ("PUT", doc + seen, json.dumps(hit["_source"])),
                 ("POST", doc.replace("/_doc/", "/_update/"), json.dumps({"doc": {"message": "changed"}})),
                 ("POST", f"{name}/_delete_by_query", everything), ("POST", f"{name}/_update_by_query", everything),
                 ("DELETE", itself, None)]
        if name == stream:
            tries.append(("PUT", f"{name}/_mapping", json.dumps({"properties": {"unknown": {"type": "keyword"}}})))
        for method, path, body in tries:
            status, _parsed, raw = load.http_json(f"{es_url}/{path}", method, body, headers, load.ssl_context(None))
            _check(status == 403, f"step G: {method} {path}: HTTP {status} (expected 403), body={raw[:300]!r}")
        n += len(tries)
        # a new document with a field the contract does not have: stored without it being mapped, or refused
        before = _get(f"{es_url}/{name}/_mapping", args.es_user, args.es_password)[1]
        body = json.dumps({**hit["_source"], "unknown": "x"})
        status, _parsed, raw = load.http_json(f"{es_url}/{name}/_create/unknown?refresh=wait_for", "PUT", body, headers,
                                              load.ssl_context(None))
        _check(status == (201 if name == stream else 400), f"step G: a new document in {name}: HTTP {status}, body={raw[:300]!r}")
        _check(_get(f"{es_url}/{name}/_mapping", args.es_user, args.es_password)[1] == before,
               f"step G: a document added a field to the mapping of {name}")
    _proof(f"step G OK: {n} requests refused, and no document adds a field")


# --------------------------------------------------------------------------- #
# Orchestration.
# --------------------------------------------------------------------------- #
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="scripts/e2e_elastic.py",
        description="the live-Elasticsearch end-to-end gate: a real elastic.loader.load push, "
                    "the CAR-name aliases, the byakugan_loader least-privilege identity, an "
                    "idempotent re-push and a byte-identical go/internal/timeline --elastic, against "
                    "a real Elasticsearch + Kibana (.github/workflows/elastic-e2e.yml, in CI).")
    ap.add_argument("--es-url", default="", help="Elasticsearch base URL (e.g. http://127.0.0.1:9200)")
    ap.add_argument("--kibana-url", default="", help="Kibana base URL (e.g. http://127.0.0.1:5601)")
    ap.add_argument("--es-user", default="elastic", help="superuser for --setup + the first push (step B)")
    ap.add_argument("--es-password", default="")
    ap.add_argument("--loader-user", default="byakugan_loader",
                    help="the least-privilege identity (steps A2, D, F and G)")
    ap.add_argument("--loader-password", default="")
    ap.add_argument("--namespace", default="e2e", help="the Elastic data-stream namespace to use")
    ap.add_argument("--work", default="", help="working directory (default: a fresh tempdir)")
    ap.add_argument("--offline-selftest", action="store_true",
                    help="build the tree + the local timeline only, assert tree/count invariants, "
                        "and exit — no network. Proves this script's own logic without a live cluster.")
    args = ap.parse_args(argv)

    work_dir = args.work or tempfile.mkdtemp(prefix="byakugan-e2e-")
    os.makedirs(work_dir, exist_ok=True)
    marker = uuid.uuid4().hex[:12]

    _proof(f"step A: materialising a synthetic CAR tree ({N_SOURCES} sources) under {work_dir}")
    car_dir, info = build_tree(work_dir, marker)
    _proof(f"step A OK: {N_SOURCES} sources, {N_SOURCES * OBJECTS_PER_SOURCE} objects, "
          f"{N_SOURCES * EDGES_PER_SOURCE} relationship edges, no .db files under {car_dir}")

    if args.offline_selftest:
        local_path = os.path.join(work_dir, "timeline.local.jsonl")
        local = _timeline(car_dir, local_path)
        n_obj, n_rel = local["objects"], local["relationships"]
        _check(n_obj == N_SOURCES * OBJECTS_PER_SOURCE,
              f"offline-selftest: {n_obj} local object entries, expected {N_SOURCES * OBJECTS_PER_SOURCE}")
        _check(n_rel == N_SOURCES * EDGES_PER_SOURCE,
              f"offline-selftest: {n_rel} local relationship entries, expected {N_SOURCES * EDGES_PER_SOURCE}")
        fixtures, n_fixtures = fixture_tree(work_dir)
        bundled = load.run(fixtures, os.path.join(work_dir, "fixtures-out"), "fixtures", force=True)
        n_docs = sum(st["documents"] for name, st in bundled["streams"].items() if name.startswith("logs-car."))
        _check(n_docs == n_fixtures and not bundled["failures"],
              f"offline-selftest: {n_docs} documents from {n_fixtures} fixtures; failures={bundled['failures']}")
        _proof(f"offline-selftest OK: local timeline {local_path} — {local['entries']} entries "
              f"({n_obj} objects, {n_rel} relationships), {n_fixtures} fixtures projected; no network used")
        return 0

    _check(bool(args.es_url), "--es-url is required outside --offline-selftest")
    _check(bool(args.kibana_url), "--kibana-url is required outside --offline-selftest (step B imports Kibana assets)")
    _check(bool(args.es_password), "--es-password is required outside --offline-selftest (the superuser password)")
    _check(bool(args.loader_password),
          "--loader-password is required outside --offline-selftest (the byakugan_loader password)")

    out_dir = os.path.join(work_dir, "out")
    try:
        step_a2_without_templates(args, car_dir, work_dir)
        b_summary = step_b_first_load(args, car_dir, out_dir)
        step_c_alias_and_field_proof(args, info)
        step_c2_lookup_join_proof(args)
        d_summary = step_d_idempotent_least_priv(args, car_dir, out_dir)
        step_e_timeline_bytecompare(args, car_dir, work_dir)
        step_g_guard_rails(args, step_f_fixtures(args, work_dir))
    except (OSError, RuntimeError) as e:
        _fail(f"network/Elasticsearch error: {e}")

    total_docs = sum(s["documents"] for s in b_summary["streams"].values())
    already = sum(s["already_present"] for s in d_summary["streams"].values())
    print("")
    print("E2E OK — the live Elasticsearch loop is proven end to end")
    print(f"  namespace:               {args.namespace}")
    print(f"  sources:                 {N_SOURCES}")
    print(f"  streams:                 {', '.join(sorted(b_summary['streams']))}")
    print(f"  documents (1st load):    {total_docs} created, as {args.es_user}")
    print(f"  alias hit:               car.process.command_line == {info['seeded_command_line']!r} -> 1")
    print("  relationship join:       LOOKUP JOIN car-relationships-* ON event.id stamped process rows")
    print(f"  re-push (2nd load):      {already}/{total_docs} already_present, as {args.loader_user} "
         "(least privilege)")
    print("  timeline:                byte-identical, local build vs --elastic")
    print(f"  fixtures:                every valid row taken as {args.loader_user}, every stream mapped as the schema says")
    print(f"  least privilege:         {args.loader_user} starts a case, and cannot change or delete what is in it")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
