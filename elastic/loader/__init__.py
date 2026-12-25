"""Byakugan's Elastic runtime: the CAR->ECS projection engine and the
load/timeline Elastic transport.

These files live in `elastic/loader/`, beside the tree they load, and the
package is named by that path: `import elastic.loader.load`,
`python -m elastic.loader.load`, with the repository's root on the Python
path. What they need that is not here (the published model, the built tree's
readers) they import by full name from `SSOT.utils`.

`projection.py` is the forward CAR->ECS projector and `inverse_projection.py`
its companion inverse (ECS->CAR, `byakugan timeline --elastic`); `load.py` is
`byakugan load` — a materialised CAR tree projected into an Elastic stack's
`logs-car.*` data streams, bundle or push mode; `_http.py` is the shared
stdlib-only HTTP plumbing (auth headers, TLS context, the one JSON request
primitive) both `load.py` and `entries.py`, the timeline's Elasticsearch
source (`byakugan timeline --elastic` starts it), go through. The projection
CONTRACT these modules read is not code. Where every column and field goes is
written on it in the schema (`SSOT/model/`), and reaches them as one generated
file, `car_projection.json`, beside this one. The same build writes the
templates and the Byakugan Kibana space (`elastic/elasticsearch/`,
`elastic/kibana/`) that `load.py --setup` applies (see elastic/README.md).
"""
