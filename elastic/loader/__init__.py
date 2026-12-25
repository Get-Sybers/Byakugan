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
CONTRACT these modules read is not code. Where the header's columns, each
object's fields and the columns of the relationship, inferred-node and
content-node rows go is written in the schema (`SSOT/model/`), and reaches
them as the file generated from it, `car_projection.json`, beside this one.
The rest (conventions.yml, ecs_types.yml, rel_lookup.yml) lives at the repo
root's `SSOT/model/projection/` (see that directory's own README.md); the
RENDERED tree it produces — the
repo-root `elastic/` (component/index templates, the Byakugan Kibana space)
— is what `load.py --setup` applies (see elastic/README.md).
"""
