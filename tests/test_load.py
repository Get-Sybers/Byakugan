"""`byakugan load` — a materialised CAR tree -> Elasticsearch `_bulk` NDJSON
bundles (bundle mode) or pushed data streams (push mode) (epic #99 phase 2)."""
import hashlib
import http.server
import json
import os
import threading
import urllib.parse

import pytest

from engine import cli, superset, write_events, write_rows
from elastic.loader import load, projection


# --------------------------------------------------------------------------- #
# A real materialised tree: CarStore + SupersetStore over 2 synthetic sources.
# --------------------------------------------------------------------------- #
def _events(host, prefix):
    return [
        {"car_object": "process", "car_action": "create", "guid": f"{prefix}P1",
         "source_host": host, "timestamp": "2020-01-01T00:00:00Z",
         "source_artefact": "evtx_sysmon", "link_confidence": "definitive",
         "exe": "a.exe", "command_line": "a -x", "_native": {"EventId": 1}},
        {"car_object": "module", "car_action": "load", "guid": f"{prefix}M1",
         "source_host": host, "timestamp": "2020-01-01T00:00:01Z",
         "owning_guid": f"{prefix}P1", "link_confidence": "definitive",
         "source_artefact": "evtx_sysmon", "image_path": r"C:\a.exe"},
        # a row with no timestamp: materialised (car.db allows it), never bundled
        {"car_object": "file", "car_action": "create", "guid": None,
         "source_host": host, "timestamp": None, "source_artefact": "evtx_sysmon",
         "file_path": r"C:\x"},
    ]


def _build_tree(root, sources=("sysmon1", "sysmon2")):
    """<root>/<source>/car_<object>.jsonl + car_relationships.jsonl +
    car_inferred.jsonl for each of `sources` — via the real engine stores,
    exactly as `byakugan build` would leave them."""
    for i, name in enumerate(sources):
        d = os.path.join(root, name)
        os.makedirs(d, exist_ok=True)
        events = _events(f"HOST{i}", f"{name}-")
        write_events(d, events)
        superset.build_from_events(d, events)                # the declared edges, written by the engine
        write_rows(os.path.join(d, "car_inferred.jsonl"), [    # an inferred node made up for the loader to read
            {"node_id": f"{name}-inferred-1", "source_host": f"HOST{i}", "object": "process",
             "identity_key": "guid", "identity_value": f"{name}-ghost",
             "reason": "reconstructed", "method": "native_guid",
             "corroborated_by": [f"{name}-P1"], "properties": {"pid": 42},
             "first_seen": "2020-01-01T00:00:02Z", "last_seen": "2020-01-01T00:00:02Z"}], superset.INFERRED_COLUMNS)
    return root


def _read_ndjson(path):
    with open(path, encoding="utf-8") as fh:
        lines = [json.loads(x) for x in fh if x.strip()]
    return list(zip(lines[0::2], lines[1::2]))          # [(action, doc), ...]


# --------------------------------------------------------------------------- #
# Bundle mode.
# --------------------------------------------------------------------------- #
def test_bundle_mode_streams_ids_and_manifest(tmp_path):
    car = _build_tree(str(tmp_path / "car"))
    out = str(tmp_path / "out")
    summary = load.run(car, out, "default")

    assert summary["status"] == "ok" and summary["mode"] == "bundle"
    # process + module + rel + inferred populated (2 sources each); file has
    # no timestamp anywhere, so logs-car.file-default is never created. The rel
    # edges ALSO fan out to the car-relationships-default LOOKUP index (one bundle,
    # not a logs-car.* data stream) — SSOT/model/relationships/lookup.yaml.
    elastic = os.path.join(out, "elastic")
    files = sorted(os.listdir(elastic))
    assert files == sorted([
        "car-relationships-default.ndjson",
        "logs-car.inferred-default.ndjson", "logs-car.module-default.ndjson",
        "logs-car.process-default.ndjson", "logs-car.rel-default.ndjson",
        "manifest.json"])

    manifest = json.load(open(os.path.join(elastic, "manifest.json"), encoding="utf-8"))
    assert manifest["namespace"] == "default" and manifest["mode"] == "bundle"
    assert manifest["contract"]["version"] == 4
    proc = manifest["streams"]["logs-car.process-default"]
    assert proc["documents"] == 2                        # one process row per source
    # per-line create ids: match project_event's own id for each row, and
    # the manifest's sha256 matches the actual bundle bytes
    pairs = _read_ndjson(os.path.join(out, proc["bundle"]))
    assert len(pairs) == 2
    for action, doc in pairs:
        assert set(action) == {"create"} and set(action["create"]) == {"_id"}
        assert doc["car"]["object"] == "process"
    actual_sha = hashlib.sha256(open(os.path.join(out, proc["bundle"]), "rb").read()).hexdigest()
    assert actual_sha == proc["sha256"]
    # a source's record/skip counts: 2 records (process, module) + 1 skip (file)
    # + whatever the rel/inferred rows contribute
    for name in ("sysmon1", "sysmon2"):
        s = manifest["sources"][name]
        assert s["skipped"] == 1 and s["failed"] == 0
        assert s["records"] >= 2

    # file (no timestamp anywhere) never got a stream at all
    assert "logs-car.file-default" not in manifest["streams"]
    assert summary["skip_reasons"] == {projection.SKIP_NO_TIMESTAMP: 2}


def test_bundle_mode_second_run_skips_without_force(tmp_path):
    car = _build_tree(str(tmp_path / "car"))
    out = str(tmp_path / "out")
    load.run(car, out, "default")
    bundle = os.path.join(out, "elastic", "logs-car.process-default.ndjson")
    mtime1 = os.path.getmtime(bundle)

    again = load.run(car, out, "default")
    assert again["status"] == "ok" and again.get("skipped_run") is True
    assert again["processed"] == 0 and again["skipped"] > 0
    assert os.path.getmtime(bundle) == mtime1             # untouched


def test_bundle_mode_force_rerenders_byte_identical(tmp_path):
    car = _build_tree(str(tmp_path / "car"))
    out = str(tmp_path / "out")
    load.run(car, out, "default")
    bundle = os.path.join(out, "elastic", "logs-car.process-default.ndjson")
    before = open(bundle, "rb").read()

    forced = load.run(car, out, "default", force=True)
    assert forced["status"] == "ok" and not forced.get("skipped_run")
    after = open(bundle, "rb").read()
    assert before == after


def test_bundle_mode_empty_tree_is_nothing_and_writes_no_output(tmp_path):
    empty = str(tmp_path / "empty")
    os.makedirs(empty)
    out = str(tmp_path / "out")
    with pytest.raises(SystemExit, match="no materialised CAR"):
        load.run(empty, out, "default")
    assert not os.path.exists(out)


def test_find_sources_mirrors_timeline_find_stores(tmp_path):
    root = str(tmp_path)
    assert load.find_sources(root) == []
    a = os.path.join(root, "a")
    os.makedirs(a)
    open(os.path.join(a, "car_process.jsonl"), "w").close()
    assert load.find_sources(root) == [a]
    b = os.path.join(root, "nested", "b")
    os.makedirs(b)
    open(os.path.join(b, "car_relationships.jsonl"), "w").close()
    # once the ROOT itself holds no car_*.jsonl, every dir beneath it that does
    root2 = str(tmp_path / "tree")
    for name in ("s1", "s2/sub"):
        d = os.path.join(root2, name)
        os.makedirs(d)
        open(os.path.join(d, "car_file.jsonl"), "w").close()
    assert load.find_sources(root2) == sorted([os.path.join(root2, "s1"), os.path.join(root2, "s2", "sub")])


def test_a_bad_row_is_a_failure_not_a_crash(tmp_path):
    src = tmp_path / "car" / "s1"
    src.mkdir(parents=True)
    (src / "car_process.jsonl").write_text(
        "not json at all\n"
        + json.dumps({"car_object": "process", "timestamp": "2020-01-01T00:00:00Z",
                     "car_action": "create", "guid": "P1", "source_host": "H"}) + "\n")
    summary = load.run(str(tmp_path / "car"), str(tmp_path / "out"), "default")
    assert summary["failed"] == 1 and summary["records"] == 1
    assert summary["failures"][0]["line"] == 1


# --------------------------------------------------------------------------- #
# Push mode: a stdlib http.server stand-in for Elasticsearch/Kibana.
# --------------------------------------------------------------------------- #
class _StubES(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):                            # noqa: A003 — silence the stub
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _json(self, status, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        st = self.server.state
        parts = self.path.split("?", 1)[0].strip("/").split("/")
        if parts[:3] == ["api", "spaces", "space"] and len(parts) == 4:
            space = st["spaces"].get(parts[3])
            self._json(200, space) if space else self._json(404, {"statusCode": 404})
            return
        if len(parts) == 2 and parts[0] in ("_component_template", "_index_template"):
            store_ = st["component"] if parts[0] == "_component_template" else st["index"]
            if parts[1] in store_:
                key = parts[0][1:] + "s"
                inner = parts[0][1:]
                self._json(200, {key: [{"name": parts[1], inner: store_[parts[1]]}]})
            else:
                self._json(404, {"error": "not_found"})
            return
        if len(parts) == 2 and parts[1] == "_mapping" and parts[0] in st["mappings"]:
            self._json(200, {f".ds-{parts[0]}-000001": {"mappings": st["mappings"][parts[0]]}})
            return
        self._json(404, {"error": "not_found"})

    def do_PUT(self):
        st = self.server.state
        parts = self.path.split("?", 1)[0].strip("/").split("/")
        body = json.loads(self._body() or b"{}")
        if parts[:3] == ["api", "spaces", "space"] and len(parts) == 4:
            st["spaces"][parts[3]] = body
            st["space_calls"].append(f"PUT {parts[3]}")
            self._json(200, body)
            return
        if len(parts) == 2 and parts[0] in ("_component_template", "_index_template"):
            store_ = st["component"] if parts[0] == "_component_template" else st["index"]
            store_[parts[1]] = body
            st["puts"].append(f"{parts[0]}/{parts[1]}")
            self._json(200, {"acknowledged": True})
            return
        self._json(404, {"error": "not_found"})

    def do_POST(self):
        st = self.server.state
        path = self.path.split("?", 1)[0].strip("/")
        parts = path.split("/")
        raw = self._body()
        if len(parts) == 2 and parts[1] == "_bulk":
            stream = parts[0]
            st["bulk_calls"].append(stream)
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            st["bulk_queries"].append(query)
            index = st["indices"].setdefault(stream, {})
            lines = raw.decode("utf-8").splitlines()
            items = []
            for i in range(0, len(lines), 2):
                action, doc = json.loads(lines[i]), json.loads(lines[i + 1])
                doc_id = action["create"]["_id"]
                if stream in st["fail_streams"]:
                    items.append({"create": {"status": 500, "error": {"type": "stub_forced_failure"}}})
                elif doc_id in index:
                    items.append({"create": {"status": 409,
                                             "error": {"type": "version_conflict_engine_exception"}}})
                else:
                    index[doc_id] = doc
                    items.append({"create": {"status": 201}})
            if st["drop_bulk_items_when_filter_path"] and "filter_path" in query:
                self._json(200, {"errors": any(it["create"]["status"] >= 300 for it in items)})
                return
            self._json(200, {"errors": any(it["create"]["status"] >= 300 for it in items), "items": items})
            return
        if len(parts) == 2 and parts[1] == "_search":
            stream = parts[0]
            index = st["indices"].get(stream, {})
            q = json.loads(raw or b"{}")
            ids = ((q.get("query") or {}).get("ids") or {}).get("values") or []
            total = sum(1 for i in ids if i in index)
            self._json(200, {"hits": {"total": {"value": total}}})
            return
        if path == "api/spaces/space":
            space = json.loads(raw)
            st["spaces"][space["id"]] = space
            st["space_calls"].append(f"POST {space['id']}")
            self._json(200, space)
            return
        if path == "api/saved_objects/_import":
            st["kibana_imports"].append((None, raw))
            self._json(200, {"success": True, "successCount": 2})
            return
        if len(parts) == 5 and parts[0] == "s" and parts[2:] == ["api", "saved_objects", "_import"]:
            if parts[1] not in st["spaces"]:
                self._json(404, {"statusCode": 404, "message": f"space {parts[1]} not found"})
                return
            st["kibana_imports"].append((parts[1], raw))
            self._json(200, {"success": True, "successCount": 4})
            return
        self._json(404, {"error": "not_found"})


@pytest.fixture
def es_stub():
    state = {"component": {}, "index": {}, "indices": {}, "bulk_calls": [], "bulk_queries": [],
            "puts": [], "kibana_imports": [], "spaces": {}, "space_calls": [], "fail_streams": set(),
            "drop_bulk_items_when_filter_path": False, "mappings": {}}
    server = http.server.HTTPServer(("127.0.0.1", 0), _StubES)
    server.state = state
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        t.join(timeout=5)


def _big_tree(root, n=2500):
    """One source, `n` synthetic process rows — enough to force several
    _bulk chunks at BULK_MAX_ACTIONS=1000."""
    d = os.path.join(root, "big")
    os.makedirs(d)
    with open(os.path.join(d, "car_process.jsonl"), "w", encoding="utf-8") as fh:
        for i in range(n):
            fh.write(json.dumps({
                "car_object": "process", "car_action": "create", "guid": f"P{i}",
                "source_host": "H", "timestamp": f"2020-01-01T00:00:{i % 60:02d}Z",
                "source_artefact": "evtx_sysmon", "link_confidence": "definitive",
                "exe": "a.exe"}) + "\n")
    return d


def test_push_mode_chunks_and_verifies(tmp_path, es_stub):
    es_url, state = es_stub
    car = str(tmp_path / "car")
    _big_tree(car, 2500)
    out = str(tmp_path / "out")
    summary = load.run(car, out, "default", es_url=es_url)

    assert summary["status"] == "ok" and summary["mode"] == "push"
    stream = "logs-car.process-default"
    assert summary["streams"][stream]["documents"] == 2500
    assert summary["streams"][stream]["created"] == 2500
    assert summary["streams"][stream]["failed"] == 0
    assert summary["streams"][stream]["verified"] is True
    assert summary["streams"][stream]["verify_total"] == 2500
    # chunking observed: 2500 actions at <=1000/chunk needs >= 3 _bulk calls
    assert state["bulk_calls"].count(stream) >= 3
    assert len(state["indices"][stream]) == 2500


def test_push_mode_es_url_scheme_is_plain_http_not_https(tmp_path, es_stub):
    """`--es-url` takes the URL's OWN scheme — push mode never requires or
    assumes https. A lab Elasticsearch with HTTP TLS off (the elastic-e2e
    workflow's throwaway cluster) is reached over plain http://, so this
    makes that contract explicit rather than incidental: every `es_stub` push
    test above already runs over http (the stub only ever serves plain HTTP),
    proving it end to end; this test just names why that is safe. `load.run`
    always builds a TLS `ssl_context` (`elastic.loader._http.ssl_context`, shared
    with `go/internal/timeline --elastic`) regardless of `--es-url`'s scheme —
    `urllib` simply never consults an SSL context for a plain http:// request,
    so passing one is harmless and pushing to an http:// stack works exactly
    like pushing to an https:// one would."""
    es_url, _state = es_stub
    assert es_url.startswith("http://") and not es_url.startswith("https://")
    car = str(tmp_path / "car")
    _build_tree(car, sources=("s1",))
    out = str(tmp_path / "out")
    summary = load.run(car, out, "default", es_url=es_url)
    assert summary["status"] == "ok" and summary["mode"] == "push"
    assert summary["streams"]["logs-car.process-default"]["created"] == 1


def test_push_mode_does_not_filter_bulk_item_statuses(tmp_path, es_stub):
    es_url, state = es_stub
    state["drop_bulk_items_when_filter_path"] = True
    car = str(tmp_path / "car")
    _build_tree(car, sources=("s1",))
    out = str(tmp_path / "out")
    summary = load.run(car, out, "default", es_url=es_url)

    assert summary["status"] == "ok"
    assert summary["streams"]["logs-car.process-default"]["created"] == 1
    assert state["bulk_queries"]
    assert all(q.get("refresh") == ["wait_for"] for q in state["bulk_queries"])
    assert all("filter_path" not in q for q in state["bulk_queries"])


def test_push_mode_conflict_is_already_present(tmp_path, es_stub):
    es_url, state = es_stub
    car = str(tmp_path / "car")
    _build_tree(car, sources=("s1",))
    out = str(tmp_path / "out")
    first = load.run(car, out, "default", es_url=es_url)
    assert first["streams"]["logs-car.process-default"]["created"] == 1

    again = load.run(car, out, "default", es_url=es_url, force=True)
    st = again["streams"]["logs-car.process-default"]
    assert st["created"] == 0 and st["already_present"] == 1 and st["failed"] == 0
    assert st["verified"] is True


def test_push_mode_one_stream_failing_is_partial(tmp_path, es_stub):
    es_url, state = es_stub
    car = str(tmp_path / "car")
    _build_tree(car, sources=("s1",))
    state["fail_streams"] = {"logs-car.module-default"}
    out = str(tmp_path / "out")
    summary = load.run(car, out, "default", es_url=es_url)

    assert summary["status"] == "partial"
    assert summary["streams"]["logs-car.process-default"]["failed"] == 0
    # the push is refused and the check does not find the document: that is one failure, not two
    module = summary["streams"]["logs-car.module-default"]
    assert module["failed"] == module["documents"] == 1 and module["verified"] is False
    assert summary["failed"] == 1 and summary["processed"] == summary["records"] - 1


def test_two_rows_of_one_id_are_one_document(tmp_path, es_stub):
    """A tree of an older engine has the edge of a logon twice when the session that
    asked for it is the one it opened. One document is right, and nothing failed."""
    es_url, _state = es_stub
    car = str(tmp_path / "car")
    _build_tree(car, sources=("s1",))
    path = os.path.join(car, "s1", "car_relationships.jsonl")
    with open(path, encoding="utf-8") as fh:
        edges = fh.read()
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(edges)
    summary = load.run(car, str(tmp_path / "out"), "default", es_url=es_url)
    rel = summary["streams"]["logs-car.rel-default"]
    assert rel["documents"] == 2 * rel["created"] and rel["already_present"] == rel["created"] > 0
    assert rel["verified"] is True and rel["failed"] == 0
    assert summary["status"] == "ok" and summary["failed"] == 0


@pytest.mark.parametrize(("mapping", "guessed"), [
    ({"properties": {}}, True),                                                 # no template at all
    ({"dynamic": "true", "properties": {}}, True),
    ({"dynamic": "false", "_meta": {"note": "n"}, "properties": {}}, False),     # a stream of the contract
    ({"dynamic": "strict", "properties": {}}, False),                           # its lookup index
    ({"dynamic": "true", "_meta": {"note": "n"}, "properties": {}}, False),      # a site's logs-car@custom opened it
])
def test_a_stream_made_without_the_templates_is_a_failure(tmp_path, es_stub, mapping, guessed):
    """Elasticsearch makes a stream at its first document, by the templates it has
    then. Without the contract's it guesses the types, and takes every document:
    the load has to say so, and to stop writing there."""
    es_url, state = es_stub
    _big_tree(str(tmp_path / "car"), 2500)
    stream = "logs-car.process-default"
    state["mappings"][stream] = mapping
    summary = load.run(str(tmp_path / "car"), str(tmp_path / "out"), "default", es_url=es_url)
    got = summary["streams"][stream]
    if not guessed:
        assert summary["status"] == "ok" and got["created"] == 2500 and got["verified"] is True
        return
    assert summary["status"] == "failed" and summary["processed"] == 0
    assert got["failed"] == got["documents"] == 2500 and got["verified"] is False
    assert got["created"] == 1000 and state["bulk_calls"] == [stream]           # the first chunk, and no more
    assert "without this contract's templates" in got["errors"][0] and "--setup" in got["errors"][0]


def test_push_mode_every_stream_failing_is_failed(tmp_path, es_stub):
    es_url, state = es_stub
    car = str(tmp_path / "car")
    _build_tree(car, sources=("s1",))
    state["fail_streams"] = {"logs-car.process-default", "logs-car.module-default",
                             "logs-car.rel-default", "logs-car.inferred-default",
                             "car-relationships-default"}
    out = str(tmp_path / "out")
    summary = load.run(car, out, "default", es_url=es_url)
    assert summary["status"] == "failed"
    assert summary["processed"] == 0 and summary["failed"] > 0


def test_setup_applies_templates_then_reports_unchanged(tmp_path, es_stub):
    es_url, state = es_stub
    ctx = load.ssl_context(None)
    result1 = load.run_setup(es_url, {}, None, kibana_url=None)
    assert result1["ok"] and result1["unchanged"] == []
    assert len(result1["applied"]) == len(state["puts"])
    assert any(p.startswith("_component_template/") for p in state["puts"])
    assert any(p.startswith("_index_template/") for p in state["puts"])
    n_applied = len(result1["applied"])
    puts_after_first = list(state["puts"])

    result2 = load.run_setup(es_url, {}, None, kibana_url=None)
    assert result2["applied"] == [] and len(result2["unchanged"]) == n_applied
    assert state["puts"] == puts_after_first                # no new PUTs on the no-op pass


def test_setup_with_kibana_url_creates_the_space_and_imports_into_it(tmp_path, es_stub):
    """The Kibana half of --setup is the rendered elastic/kibana/dashboards/ tree:
    the byakugan space created from its space.json, then that directory's
    *.ndjson imported INTO the space (/s/byakugan/...) as one payload — the
    data view first, the dashboard last."""
    es_url, state = es_stub
    result = load.run_setup(es_url, {}, None, kibana_url=es_url)
    assert result["ok"] is True
    assert result["kibana"]["ok"] is True
    assert result["kibana"]["spaces"]["byakugan"]["space"] == "created"
    assert state["space_calls"] == ["POST byakugan"]
    assert state["spaces"]["byakugan"]["color"] == "#4682B4"
    assert len(state["kibana_imports"]) == 1
    space_id, payload = state["kibana_imports"][0]
    assert space_id == "byakugan"
    # the multipart body: the part headers, a blank line, the ndjson, the closing boundary
    assert b'filename="byakugan-saved-objects.ndjson"' in payload
    ndjson = payload.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
    objs = [json.loads(ln) for ln in ndjson.decode("utf-8").splitlines() if ln.strip()]
    assert objs[0]["type"] == "index-pattern" and objs[-1]["type"] == "dashboard"
    assert {o["id"] for o in objs} == {"car-logs-all", "car-timeline",
                                       "car-timeline-histogram", "car-timeline-dashboard"}

    # a re-setup leaves the space alone (unchanged) and re-imports with overwrite
    result2 = load.run_setup(es_url, {}, None, kibana_url=es_url)
    assert result2["kibana"]["spaces"]["byakugan"]["space"] == "unchanged"
    assert state["space_calls"] == ["POST byakugan"]
    assert len(state["kibana_imports"]) == 2


def test_setup_updates_a_space_whose_fields_drifted(tmp_path, es_stub):
    es_url, state = es_stub
    state["spaces"]["byakugan"] = {"id": "byakugan", "name": "Old name", "initials": "By",
                                  "color": "#000000", "disabledFeatures": []}
    result = load.run_setup(es_url, {}, None, kibana_url=es_url)
    assert result["kibana"]["spaces"]["byakugan"]["space"] == "updated"
    assert state["space_calls"] == ["PUT byakugan"]
    assert state["spaces"]["byakugan"]["name"] == "Byakugan"


def test_discover_spaces_reads_the_dashboards_tree(tmp_path):
    """discover_spaces walks <dir>/<id>/space.json + that dir's sorted *.ndjson
    — the DX_DFIR elastic/kibana/dashboards/ shape — and ignores a dir without one."""
    d = tmp_path / "dashboards"
    (d / "alpha").mkdir(parents=True)
    (d / "alpha" / "space.json").write_text(json.dumps({"id": "alpha", "name": "A"}))
    (d / "alpha" / "10-b.ndjson").write_text("{}\n")
    (d / "alpha" / "00-a.ndjson").write_text("{}\n")
    (d / "not-a-space").mkdir()
    (d / "not-a-space" / "x.ndjson").write_text("{}\n")
    spaces = load.discover_spaces(str(d))
    assert [s["id"] for s, _ in spaces] == ["alpha"]
    assert [os.path.basename(f) for f in spaces[0][1]] == ["00-a.ndjson", "10-b.ndjson"]


def test_setup_that_finds_nothing_to_apply_fails(tmp_path, es_stub, monkeypatch):
    """A tree that is not where the loader looks (moved, or left out of an image)
    must not read as a setup that worked: the documents would load untyped."""
    es_url, _ = es_stub
    kibana = load.run_kibana_setup(es_url, {}, None, dashboards_dir=str(tmp_path / "nowhere"))
    assert kibana["ok"] is False and "no Kibana space or saved objects under" in kibana["error"]
    monkeypatch.setattr(load, "TEMPLATES_DIR", str(tmp_path / "nowhere"))
    setup = load.run_setup(es_url, {}, None, kibana_url=None)
    assert setup["ok"] is False
    assert [e.split(" under ")[0] for e in setup["errors"]] == ["no component templates", "no index templates", "no lookup templates"]


def test_run_with_setup_true_runs_setup_before_loading(tmp_path, es_stub):
    es_url, state = es_stub
    car = str(tmp_path / "car")
    _build_tree(car, sources=("s1",))
    summary = load.run(car, str(tmp_path / "out"), "default", es_url=es_url, setup=True)
    assert "setup" in summary and summary["setup"]["ok"]
    assert state["puts"]                                     # templates really were applied


# --------------------------------------------------------------------------- #
# cli.py wiring.
# --------------------------------------------------------------------------- #
def _write(car_dir, source, obj, rows):
    d = car_dir / source
    d.mkdir(parents=True, exist_ok=True)
    (d / f"car_{obj}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def _row(obj, action, **fields):
    return {"car_object": obj, "timestamp": "2020-01-01T00:00:00Z", "car_action": action,
           "guid": f"{obj}-1", "owning_guid": None, "link_confidence": "definitive",
           "source_artefact": "evtx_sysmon", "source_host": "PC1", "native": {}, **fields}


def _summary(capsys):
    captured = capsys.readouterr()
    lines = [line for line in captured.out.splitlines() if line.strip()]
    assert len(lines) == 1, captured.out
    return json.loads(lines[0]), captured.err


@pytest.fixture
def env(monkeypatch, tmp_path):
    for key in list(os.environ):
        if key.startswith("BYAKUGAN_"):
            monkeypatch.delenv(key)
    return monkeypatch


def test_cli_load_bad_log_level_is_config_error_before_input_scan(tmp_path, env, capsys):
    # the input dir does not exist — if LOG_LEVEL were checked AFTER the input
    # scan this would fail on BYAKUGAN_LOAD_INPUT_DIR instead
    env.setenv("BYAKUGAN_LOAD_INPUT_DIR", str(tmp_path / "does-not-exist"))
    env.setenv("BYAKUGAN_LOAD_LOG_LEVEL", "bogus")
    assert cli.main(["load"]) == 2
    s, _err = _summary(capsys)
    assert s["status"] == "config_error"
    assert "BYAKUGAN_LOAD_LOG_LEVEL" in s["error"]


def test_cli_load_empty_tree_is_nothing_with_no_elastic_dir(tmp_path, env, capsys):
    car, out = tmp_path / "car", tmp_path / "out"
    car.mkdir()
    env.setenv("BYAKUGAN_LOAD_INPUT_DIR", str(car))
    env.setenv("BYAKUGAN_LOAD_OUT_DIR", str(out))
    assert cli.main(["load"]) == 1
    s, _err = _summary(capsys)
    assert (s["subtool"], s["status"], s["exit"]) == ("load", "nothing", 1)
    assert not os.path.exists(out / "elastic")


def test_cli_load_a_populated_tree(tmp_path, env, capsys):
    car, out = tmp_path / "car", tmp_path / "out"
    _write(car, "sysmon", "process", [_row("process", "create", exe="a.exe")])
    env.setenv("BYAKUGAN_LOAD_INPUT_DIR", str(car))
    env.setenv("BYAKUGAN_LOAD_OUT_DIR", str(out))
    env.setenv("BYAKUGAN_LOAD_NAMESPACE", "Case 42")
    assert cli.main(["load"]) == 0
    s, _err = _summary(capsys)
    assert s["status"] == "ok" and s["records"] == 1 and s["processed"] == 1
    assert s["outputs"] == [str(out / "elastic")]
    assert (out / "elastic" / "logs-car.process-case-42.ndjson").is_file()
    assert (out / "load.txt").is_file()

    # rerun without FORCE: skipped, still ok
    assert cli.main(["load"]) == 0
    s2, _err = _summary(capsys)
    assert s2["status"] == "ok" and s2["skipped"] == 1 and s2["processed"] == 0


def test_cli_load_namespace_slugify_and_empty_slug_is_config_error(tmp_path, env, capsys):
    car, out = tmp_path / "car", tmp_path / "out"
    _write(car, "sysmon", "process", [_row("process", "create")])
    env.setenv("BYAKUGAN_LOAD_INPUT_DIR", str(car))
    env.setenv("BYAKUGAN_LOAD_OUT_DIR", str(out))
    env.setenv("BYAKUGAN_LOAD_NAMESPACE", "!!!")
    assert cli.main(["load"]) == 2
    s, _err = _summary(capsys)
    assert s["status"] == "config_error" and "BYAKUGAN_LOAD_NAMESPACE" in s["error"]


def test_cli_load_is_dispatchable_as_pass_through(tmp_path, env):
    car = tmp_path / "car"
    _write(car, "sysmon", "process", [_row("process", "create")])
    out = tmp_path / "out"
    assert cli.main(["load", str(car), "--out", str(out), "--namespace", "default"]) == 0
    assert (out / "elastic" / "logs-car.process-default.ndjson").is_file()
