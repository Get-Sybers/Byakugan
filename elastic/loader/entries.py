"""The timeline's Elasticsearch source: `python -m elastic.loader.entries`.

Every document of `logs-car.*-<namespace>` that is an event, read with a
point-in-time and `search_after`, and inverted back to the timeline entry the
engine makes from the local tree (`inverse_projection`), one JSON object a
line on stdout.

The engine's timeline command runs this for `--elastic`, and then filters,
orders and writes the entries exactly as it does a tree's: no local file is
read, and the two sources give the same timeline. Two datasets are not events
and the query leaves them out: `car.inferred` (reconstructed evidence about
an object) and `car.content` (the attribution layer's content nodes). See
the inferred-node and content-node rows in SSOT/model/relationships/rows.yaml.

Auth and TLS are the loader's own (`_http`): `--es-api-key`, or `--es-user`
with `--es-password` or `--es-password-file`, and `--es-ca-file`. A connection
failure, or a refusal from Elasticsearch, ends on one line,
`--elastic <url>: <why>`, and exit 1.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import inverse_projection
from ._http import auth_headers, http_json, ssl_context

# Documents per `_search` page. BYAKUGAN_ES_PAGE_SIZE or --page-size lowers it,
# which a test does to prove paging on a small fixture.
PAGE_SIZE = 1000
PAGE_SIZE_ENV = "BYAKUGAN_ES_PAGE_SIZE"
_PIT_KEEP_ALIVE = "2m"


def _pit_open(es_url: str, namespace: str, headers: dict, context) -> str:
    status, parsed, raw = http_json(
        f"{es_url}/logs-car.*-{namespace}/_pit?keep_alive={_PIT_KEEP_ALIVE}",
        "POST", None, headers, context)
    if status >= 300 or not parsed or "id" not in parsed:
        raise RuntimeError(f"open PIT on logs-car.*-{namespace}: HTTP {status}: {raw[:200]!r}")
    return parsed["id"]


def _pit_close(es_url: str, pit_id: str, headers: dict, context) -> None:
    try:
        http_json(f"{es_url}/_pit", "DELETE", json.dumps({"id": pit_id}, separators=(",", ":")),
                  {**headers, "Content-Type": "application/json"}, context)
    except OSError:
        pass                 # best-effort close; an unclosed PIT just expires on its keep_alive


def fetch_hits(es_url: str, namespace: str, headers: dict, context, page_size: int | None = None):
    """Every logs-car.*-<namespace> document's `_source`, EXCEPT the
    non-timeline datasets (event.dataset car.inferred and car.content) —
    sorted `@timestamp` asc with the PIT tiebreak (`_shard_doc`),
    `page_size` (default: the module's PAGE_SIZE) per `_search`."""
    if page_size is None:
        page_size = PAGE_SIZE
    headers = {**headers, "Content-Type": "application/json"}
    query = {"bool": {"must_not": [{"terms": {"event.dataset": ["car.inferred", "car.content"]}}]}}
    sort = [{"@timestamp": "asc"}, {"_shard_doc": "asc"}]
    pit_id = _pit_open(es_url, namespace, headers, context)
    try:
        search_after = None
        while True:
            body = {"size": page_size, "pit": {"id": pit_id, "keep_alive": _PIT_KEEP_ALIVE},
                    "sort": sort, "query": query}
            if search_after is not None:
                body["search_after"] = search_after
            status, parsed, raw = http_json(f"{es_url}/_search", "POST",
                                            json.dumps(body, separators=(",", ":")), headers, context)
            if status >= 300 or not parsed:
                raise RuntimeError(f"search logs-car.*-{namespace}: HTTP {status}: {raw[:200]!r}")
            pit_id = parsed.get("pit_id") or pit_id
            hits = (parsed.get("hits") or {}).get("hits") or []
            if not hits:
                return
            for hit in hits:
                yield hit["_source"]
            search_after = hits[-1].get("sort")
            if not search_after:
                return
    finally:
        _pit_close(es_url, pit_id, headers, context)


def invert_hit(source: dict) -> tuple[bool, dict]:
    """(is_relationship, entry) — the one place a hit's `event.dataset` is
    read to pick which inverse projector owns it."""
    if (source.get("event") or {}).get("dataset") == "car.rel":
        return True, inverse_projection.invert_relationship(source)
    return False, inverse_projection.invert_object(source)


def read_entries(es_url: str, namespace: str = "default", *, es_api_key: str = "", es_user: str = "",
                 es_password: str = "", es_ca_file: str | None = None, page_size: int | None = None):
    """Each event document of `logs-car.*-<namespace>` as (is_relationship,
    entry), in the order Elasticsearch pages them. Raises OSError on a
    connection failure and RuntimeError on a refusal."""
    headers = auth_headers(es_api_key, es_user, es_password)
    context = ssl_context(es_ca_file)
    for source in fetch_hits(es_url.rstrip("/"), namespace, headers, context, page_size):
        yield invert_hit(source)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="elastic.loader.entries",
        description="the timeline entries of the logs-car.* data streams, one JSON object a line")
    ap.add_argument("--elastic", required=True, help="Elasticsearch base URL")
    ap.add_argument("--namespace", default="default", help="the Elastic data-stream namespace")
    ap.add_argument("--es-api-key", default="")
    ap.add_argument("--es-user", default="")
    ap.add_argument("--es-password", default="")
    ap.add_argument("--es-password-file", default="")
    ap.add_argument("--es-ca-file", default="", help="CA bundle for the Elasticsearch TLS certificate")
    ap.add_argument("--page-size", type=int, default=int(os.environ.get(PAGE_SIZE_ENV) or PAGE_SIZE),
                    help=f"documents per search page (default: ${PAGE_SIZE_ENV}, else {PAGE_SIZE})")
    a = ap.parse_args(argv)

    password = a.es_password
    if a.es_password_file:
        with open(a.es_password_file, encoding="utf-8") as fh:
            password = fh.read().strip()
    try:
        for _is_relationship, entry in read_entries(
                a.elastic, a.namespace, es_api_key=a.es_api_key, es_user=a.es_user, es_password=password,
                es_ca_file=a.es_ca_file or None, page_size=a.page_size):
            sys.stdout.write(json.dumps(entry, default=str) + "\n")
    except (OSError, RuntimeError) as e:
        # a connection failure (DNS, refused, TLS, timeout) or a non-2xx answer:
        # one line the caller reports as it is, never a traceback
        raise SystemExit(f"--elastic {a.elastic}: {e}") from e
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
