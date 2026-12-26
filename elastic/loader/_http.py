"""The requests to Elasticsearch and Kibana: the login, TLS, and one request of JSON. Every one goes through here, so
that there is one way to do each. The standard library is all they need."""
from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request


def auth_headers(api_key: str, user: str, password: str) -> dict:
    if api_key:
        return {"Authorization": f"ApiKey {api_key}"}
    if user:
        token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}
    return {}


def ssl_context(ca_file: str | None) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()


def http_json(url: str, method: str, body, headers: dict, context: ssl.SSLContext | None,
             timeout: float = 30.0):
    """(status, the JSON of the answer or None, its bytes). An error that the server answers is returned: its body says
    what is wrong. A connection that fails raises `OSError`, for the caller to count."""
    data = None
    if body is not None:
        data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method, headers=dict(headers))
    try:
        with urllib.request.urlopen(req, context=context, timeout=timeout) as resp:
            raw, status = resp.read(), resp.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        parsed = None
    return status, parsed, raw
