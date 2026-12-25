#!/usr/bin/env python3
"""Materialize the SSOT/model/ snapshot from the project's own model code.

Single source that (re)generates every file under SSOT/model/ from the pinned
sources (the SSOT/model/sources/car submodule + the vendored, frozen ATT&CK data-sources
file under SSOT/model/sources/attack-datasources/) via the SAME code the pipeline
runs — nothing here re-implements the schema:

    SSOT/model/car/objects/<object>.yml   one file per CAR object (13): the common
                                     store header + the object's MITRE CAR fields
                                     (descriptions/examples from the CAR model),
                                     plus its superset car_action list.
    SSOT/model/superset/model-objects.yml       the CAR+ATT&CK object catalogue (~38)
    SSOT/model/superset/relationship-types.yml  the ATT&CK relationship vocabulary (~243)
    SSOT/model/superset/relationship-schema.yml the relationship-instance row shape
                                     (the columns SSOT/model/projection/relationships.yml
                                     declares, which are the engine's own)
    SSOT/model/spindle/identity.yml       the spindle row-identity registry (the IR's
                                     spindle section + the spindle.yml notes) resolved against the maps
    SSOT/model/spindle/record.yml         the shape of a spindle — a minted-identity CAR row
    SSOT/model/spindle/golden.yml         the golden vectors: per entry the key + guid the engine
                                     mints for its sample; the positional and recipe vectors
    SSOT/model/relationships/declared.yml the DECLARED relationship model, readable: per object
                                     the owner-edge verb per action (typing-tiered against the
                                     pinned ATT&CK catalogue), the special edges, and the
                                     association properties each edge carries — rendered from
                                     SSOT/model/relationships/cascade_relationships.yml
    SSOT/model/relationships/derived.yml  the DERIVED relationship model, readable: the strong
                                     identities, 1:1 links and reconstruction rules — rendered
                                     from SSOT/model/relationships/relationships.yml `derived:`

The sources of truth are the pinned submodules (and, for SSOT/model/spindle/, the
registry — the IR's spindle section + the SSOT/model/spindle/spindle.yml notes — and the maps); a model refresh
is a submodule pin bump — or a registry / map change — after which re-running
this script re-materializes SSOT/model/ deterministically.

    python SSOT/model/generate.py
"""
from __future__ import annotations

import glob
import os
import re
import subprocess
import sys

import yaml

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
# Import the project's own model code (works installed or from a bare checkout).
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from SSOT.utils import tree  # noqa: E402

from SSOT.utils.generator import build_data_model, l1physical_ddl, spindle  # noqa: E402

_CAR_DM = os.path.join(_ROOT, "SSOT", "model", "sources", "car", "data_model")

# The 13 CAR objects, in the canonical order used everywhere else.
CAR_OBJECTS = [
    "authentication", "driver", "email", "file", "flow", "http", "module",
    "process", "registry", "service", "socket", "thread", "user_session",
]


# --------------------------------------------------------------------------- #
# YAML: block style, source order preserved, no anchors/aliases, deterministic.
# --------------------------------------------------------------------------- #
class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):  # never emit &anchors / *aliases
        return True


def _yaml(obj) -> str:
    return yaml.dump(obj, Dumper=_Dumper, sort_keys=False,
                     default_flow_style=False, allow_unicode=True, width=100)


def _write(path: str, header_comment: str, body: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(header_comment)
        fh.write(body)


def _submodule_sha(rel_path: str) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", os.path.join(_ROOT, rel_path), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL)
        return out.decode().strip()
    except Exception:
        return "<unknown — submodule not checked out>"


def _vendored_pin(rel_path: str) -> str:
    """The upstream commit a vendored, frozen file was taken at — its own header
    carries it (`#   commit: <sha> (...)`), there is no submodule to ask."""
    try:
        with open(os.path.join(_ROOT, rel_path), encoding="utf-8") as fh:
            for line in fh:
                if not line.startswith("#"):
                    break
                m = re.match(r"#\s+commit:\s*([0-9a-f]{40})", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return "<unknown — no commit pin in the file header>"


_ADS_FILE = "SSOT/model/sources/attack-datasources/attack_data_sources_objects.yaml"
CAR_SHA = _submodule_sha("SSOT/model/sources/car")
ADS_SHA = _vendored_pin(_ADS_FILE)

_PROVENANCE = (f"# Source of truth (pinned sources):\n"
               f"#   SSOT/model/sources/car (submodule) @ {CAR_SHA}\n"
               f"#   {_ADS_FILE} (vendored) @ {ADS_SHA}\n")


def _car_yaml_header(obj: str) -> str:
    return (f"# GENERATED by `python SSOT/model/generate.py` — do not edit by hand.\n"
            f"# The `{obj}` CAR object: reconstructed from the pinned car data model and the\n"
            f"# stored header (properties) and build_data_model.build_superset (car_action),\n"
            f"# enriched with field descriptions from the pinned car data_model/{obj}.yaml.\n"
            f"{_PROVENANCE}\n")


def _superset_yaml_header(what: str) -> str:
    return (f"# GENERATED by `python SSOT/model/generate.py` — do not edit by hand.\n"
            f"# {what}\n"
            f"# Reconstructed by SSOT/utils/generator/build_data_model.py.\n"
            f"{_PROVENANCE}\n")


# --------------------------------------------------------------------------- #
# Read the raw CAR data_model YAMLs for human descriptions/examples. The field
# LIST + header separation are taken from the project's code (carmodel / store);
# only the prose descriptions come from here (the CAR model is their only source).
# These descriptions/examples are emitted VERBATIM (see SSOT/model/README.md) and may
# carry upstream typos or imperfect example values; corrections belong upstream.
# --------------------------------------------------------------------------- #
def _load_car_raw() -> dict[str, dict]:
    raw: dict[str, dict] = {}
    for path in sorted(glob.glob(os.path.join(_CAR_DM, "*.yaml"))):
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        key = re.sub(r"[^a-z0-9]+", "_", doc["name"].lower()).strip("_")
        raw[key] = doc
    return raw


def gen_car_objects() -> int:
    raw = _load_car_raw()
    model = build_data_model.car_model()
    sup_model, _ = build_data_model.build_superset()
    sup_actions = {(o["name"][0] if isinstance(o["name"], list) else o["name"]):
                   list(o.get("actions", [])) for o in sup_model["objects"]}

    header = tree.header()
    n = 0
    for obj in CAR_OBJECTS:
        doc = raw.get(obj, {})
        field_desc = {f["name"]: f for f in (doc.get("fields") or [])}

        object_fields = []
        for name in model[obj]["fields"]:
            if name in header:  # as the engine's store does: header wins, never dup
                continue
            src = field_desc.get(name, {})
            entry = {"name": name}
            if src.get("description"):
                entry["description"] = str(src["description"]).strip()
            if "example" in src and src["example"] is not None:
                entry["example"] = src["example"]
            object_fields.append(entry)

        out: dict = {"name": obj}
        if doc.get("description"):
            out["description"] = str(doc["description"]).strip()
        # car_action list comes from the superset model_object.actions (CAR
        # actions unioned with any ATT&CK-data-component actions), as the DB seeds it.
        out["car_action"] = sup_actions.get(obj, list(model[obj]["actions"]))
        out["properties"] = {
            # the stored header: the common CAR-event header shared by all 13
            # objects (projection/conventions.yml common_header; the engine's
            # store.Header). The CAR model does not describe these.
            "common_header": list(header),
            # the object's MITRE CAR fields (SSOT/model/sources/car data_model/<obj>.yaml).
            "object_fields": object_fields,
        }
        _write(os.path.join(_HERE, "car", "objects", f"{obj}.yml"),
               _car_yaml_header(obj), _yaml(out))
        n += 1
    return n


def gen_model_objects() -> int:
    sup_model, _ = build_data_model.build_superset()
    objects = []
    for o in sup_model["objects"]:
        name = o["name"][0] if isinstance(o["name"], list) else o["name"]
        objects.append({
            "name": name,
            "source": o.get("source"),
            "actions": list(o.get("actions", [])),
            "definition": o.get("definition"),
        })
    objects.sort(key=lambda d: d["name"])
    _write(os.path.join(_HERE, "superset", "model-objects.yml"),
           _superset_yaml_header(
               "The CAR + ATT&CK data-sources object catalogue (superset model_object):\n"
               "# name / source (car | attack | car+attack) / actions / definition."),
           _yaml({"model_objects": objects}))
    return len(objects)


def gen_relationship_types() -> int:
    _, rels = build_data_model.build_superset()
    grouped: dict[str, list] = {}
    for r in rels:
        grouped.setdefault(r["source"], []).append(
            {"relationship": r["relationship"], "target": r["target"]})
    ordered = {}
    for src in sorted(grouped):
        ordered[src] = sorted(grouped[src],
                              key=lambda d: (d["relationship"], d["target"]))
    _write(os.path.join(_HERE, "superset", "relationship-types.yml"),
           _superset_yaml_header(
               f"The ATT&CK data-source relationship vocabulary ({len(rels)} edge-types),\n"
               "# grouped by source element: source --relationship--> target. This is the\n"
               "# cascade vocabulary; cascade_relationships.yml maps our joins onto it."),
           _yaml({"relationship_types": ordered}))
    return len(rels)


def gen_relationship_schema() -> None:
    """The relationship-instance row shape: the columns the projection
    contract declares (SSOT/model/projection/relationships.yml), which are
    the ones the engine writes (go/internal/superset, RelColumns). The column
    list itself IS the schema."""
    cols = [{"name": name} for name in tree.relationship_columns()]
    schema = {"relationship_instance": {
        "columns": cols,
        "description": ("One row per materialized edge: a source_object "
                        "--relationship--> target_object instance, timestamped and "
                        "pointing back at the object events by guid. See "
                        "go/internal/superset (RelColumns)."),
    }}
    _write(os.path.join(_HERE, "superset", "relationship-schema.yml"),
           _superset_yaml_header(
               "The relationship-instance row shape: the columns the engine writes\n"
               "# (go/internal/superset), as SSOT/model/projection/relationships.yml declares them."),
           _yaml(schema))


# --------------------------------------------------------------------------- #
# SSOT/model/relationships/ — the DECLARED + DERIVED relationship model, readable.
# --------------------------------------------------------------------------- #
# CAR object -> the ATT&CK data-element names it corresponds to, for the typing
# tier the rendering carries: an edge is `exact` when its (source element,
# verb, target element) triple exists in the pinned catalogue under this
# aliasing; anything else is `extension` — a catalogue verb applied where
# Byakugan's evidence is finer-grained than ATT&CK's elements
# (docs/research/relationship-model-gaps.md §2). Presentation logic only:
# nothing at runtime reads it.
_ELEMENT_ALIASES = {
    "process": {"process"},
    "file": {"file"},
    "registry": {"windows registry key", "windows registry key value"},
    "module": {"module", "kernel module"},
    "driver": {"driver"},
    "service": {"service"},
    "user_session": {"logon session"},
    "flow": {"network traffic", "network traffic flow", "ip", "port", "host"},
    "socket": {"port"},
    "thread": {"thread"},
    "http": {"web traffic"},
    "user_account": {"user"},
    "authentication": set(),       # CAR-only event object: no ATT&CK element
    "email": set(),                # no ATT&CK element (Application Log at best)
}

# The special edges' endpoints and triggers — mirrors go/internal/superset
# edges_from_events (every branch is exercised by tests/test_superset.py).
_EDGE_SHAPES = {
    "parent_process": ("process", ["process"],
                       "a process/create row's resolved parent_guid"),
    "process_access": ("process", ["process"],
                       "a process/access row's owner -> its target_guid (Sysmon 10)"),
    "thread_injection": ("process", ["process"],
                         "a thread row's owner -> native.target_process_guid (Sysmon 8)"),
    "file_executed": ("process", ["file"],
                      "native.executed_as_process_guid (file_path == image_path, CAR-2014-02-001)"),
    "auth_session": ("authentication", ["user_session"],
                     "native.target_session_guid / subject_session_guid (the LUID join)"),
    "flow_contains": ("flow", ["http", "file"],
                      "native.flow_guid on a zeek spoke (the shared capture uid, R3)"),
    "process_modify": ("process", ["process"],
                       "a process/modify row's native.modifier_process_guid (the declared contract)"),
}

# the process hub's actions, whose relationships are the special edges (or a
# recorded non-edge), never spoke_owner entries
_PROCESS_HUB = {
    "access": {"via_edge": "process_access"},
    "create": {"via_edge": "parent_process"},
    "execute": {"via_edge": "file_executed"},
    "metadata": {"status": "no edge — the user-dimension family "
                           "(relationship-model gap register §3.2.1, decision D3)"},
    "modify": {"via_edge": "process_modify"},
    "terminate": {"status": "no edge — no artefact names the terminator "
                            "(register §3.3, an honest null)"},
}


def _typing(triples: set, s_obj: str, verb: str, t_obj: str) -> str:
    for se in _ELEMENT_ALIASES.get(s_obj, {s_obj}):
        for te in _ELEMENT_ALIASES.get(t_obj, {t_obj}):
            if (se, verb, te) in triples:
                return "exact"
    return "extension"


def _assoc_list(spec: dict) -> dict:
    return {k: (list(v) if isinstance(v, list) else [v]) for k, v in spec.items()}


def _relationships_header(what: str) -> str:
    return (f"# GENERATED by `python SSOT/model/generate.py` — do not edit by hand.\n"
            f"# {what}\n"
            f"# typing: exact = the (source element, verb, target element) triple exists in the\n"
            f"# pinned ATT&CK catalogue (element aliasing in SSOT/model/generate.py); extension = a\n"
            f"# catalogue verb applied where Byakugan's evidence is finer-grained than ATT&CK's\n"
            f"# elements (docs/research/relationship-model-gaps.md §2).\n"
            f"{_PROVENANCE}\n")


def gen_relationships() -> tuple[int, int]:
    _, rels = build_data_model.build_superset()
    triples = {(x["source"], x["relationship"], x["target"]) for x in rels}
    r = tree.cascade_rules()
    spoke, default = r["spoke_owner"], r["default_spoke_verb"]
    assoc = r.get("association_properties") or {}
    model = build_data_model.car_model()

    per_object: dict = {}
    n = 0
    for obj in CAR_OBJECTS:
        entries = []
        for act in model[obj]["actions"]:
            e: dict = {"car_action": act}
            if obj == "process":
                e.update(_PROCESS_HUB.get(act, {"status": "unmapped hub action"}))
            else:
                verb = (spoke.get(obj) or {}).get(act)
                if verb is None:
                    e["relationship"] = None
                    e["status"] = ("decision-flagged (register §9 D1/D2): undeclared, the "
                                   f"default verb {default!r} applies")
                else:
                    e["relationship"] = verb
                    e["form"] = f"process --{verb}--> {obj}"
                    e["typing"] = _typing(triples, "process", verb, obj)
                props = assoc.get(f"{obj}/{act}")
                if props:
                    e["association_properties"] = _assoc_list(props)
            entries.append(e)
            n += 1
        per_object[obj] = entries

    edges = []
    for name, verb in (r.get("edges") or {}).items():
        s_obj, t_objs, trigger = _EDGE_SHAPES[name]
        e = {"name": name, "relationship": verb,
             "form": [f"{s_obj} --{verb}--> {t}" for t in t_objs],
             "typing": {t: _typing(triples, s_obj, verb, t) for t in t_objs},
             "trigger": trigger}
        props = assoc.get(f"edge:{name}")
        if props:
            e["association_properties"] = _assoc_list(props)
        edges.append(e)

    _write(os.path.join(_HERE, "relationships", "declared.yml"),
           _relationships_header(
               "The DECLARED relationship model (class=declared), readable: per CAR object the\n"
               "# owner-edge verb per action, the special edges, and the association properties\n"
               "# each edge carries (facts OF the relationship — the #108 pattern). Rendered from\n"
               "# SSOT/model/relationships/cascade_relationships.yml; the engine is go/internal/superset."),
           _yaml({"declared_relationships": {
               "default_spoke_verb": default,
               "spoke_owner": per_object,
               "edges": edges}}))

    d = tree.relationship_rules().get("derived") or {}
    identities = {}
    for iname in sorted(d.get("identities") or {}):
        spec = d["identities"][iname]
        identities[iname] = {k: spec[k] for k in
                             ("kind", "guid_form", "normalize", "accept", "node",
                              "fields", "properties", "sources") if k in spec}
    links = []
    for rule in d.get("links") or []:
        links.append({
            "name": rule["name"],
            "form": f"{rule['source']} --{rule['relationship']}--> {rule['target']}",
            "typing": _typing(triples, rule["source"], rule["relationship"], rule["target"]),
            "identity": rule["identity"], "method": rule["method"],
            "confidence": rule.get("confidence", "definitive"),
            **({"join": rule["join"]} if "join" in rule else {}),
            **({"prefer": rule["prefer"]} if "prefer" in rule else {}),
        })
    actors = []
    for rule in d.get("actors") or []:
        tgt = "user_account" if "target_source" in rule \
            else (rule.get("on") or "").partition("/")[0]
        a = {"name": rule["name"], "on": rule.get("on"),
             "form": f"user_account --{rule['relationship']}--> {tgt}",
             "typing": _typing(triples, "user_account", rule["relationship"], tgt),
             "identity": rule["identity"], "source": list(rule["source"]),
             "method": rule["method"],
             "confidence": rule.get("confidence", "definitive")}
        if "target_source" in rule:
            a["target_source"] = list(rule["target_source"])
        actors.append(a)
    recon = []
    for rule in d.get("reconstruct") or []:
        verb = rule["relationship"]
        if verb == "spoke_owner":
            form = ("process --<spoke_owner[(object, action)]>--> <spoke> "
                    "(the missing owner takes the spoke's declared verb)")
            typing = "per spoke_owner entry"
        else:
            s_obj = rule["node"] if rule.get("end", "source") == "source" else \
                rule.get("observed", {}).get("object", rule.get("on", "").partition("/")[0])
            t_obj = rule.get("on", "").partition("/")[0] if rule.get("end", "source") == "source" \
                else rule["node"]
            form = f"{s_obj or '<observed>'} --{verb}--> {t_obj or '<observed>'}"
            typing = _typing(triples, s_obj or "", verb, t_obj or "")
        recon.append({
            "name": rule["name"], "on": rule.get("on"), "node": rule["node"],
            "inferred_end": rule.get("end", "source"), "form": form, "typing": typing,
            "identity": rule["identity"], "reference": rule["reference"],
            "unless_linked": rule.get("unless_linked"), "method": rule["method"],
            "properties": rule.get("properties") or {},
        })
    _write(os.path.join(_HERE, "relationships", "derived.yml"),
           _relationships_header(
               "The DERIVED relationship model (class=derived), readable: the strong identities,\n"
               "# the both-ends-observed 1:1 links, and the reconstruction rules whose missing end\n"
               "# becomes a flagged inferred_node. Rendered from SSOT/model/relationships/relationships.yml\n"
               "# `derived:`; the engine is go/internal/derive."),
           _yaml({"derived_relationships": {
               "identities": identities, "links": links, "actors": actors,
               "reconstruct": recon}}))
    return n, len(edges)


def gen_spindle() -> int:
    """SSOT/model/spindle/: the spindle row-identity registry snapshot + the spindle
    record shape — resolved from the IR's spindle section, the spindle.yml notes, the live maps and
    ids.py by the SAME code the engine mints with (SSOT.utils.generator.spindle), so
    the snapshot can never describe an identity the pipeline does not mint."""
    problems = spindle.verify_registry()
    if problems:
        raise SystemExit("spindle registry invalid:\n  - " + "\n  - ".join(problems))
    try:
        # the change protocol's gate: an entry's golden guid moves only with its version
        return len(spindle.write_snapshot(os.path.join(_HERE, "spindle")))
    except ValueError as exc:
        raise SystemExit(f"spindle snapshot not written — {exc}") from None


def gen_l1_physical() -> str:
    """go/l1physical/schema.sql: the L1-physical registry DDL byakugan owns — the
    static source of truth the Go shared module (go/l1physical) go:embeds.
    Emitted here, like the spindle snapshot, from the one renderer
    (l1physical_ddl.verify_ddl / `python -m SSOT.utils.generator.l1physical_ddl --check`).
    It lives under go/ (not SSOT/model/) because go:embed cannot reach outside its
    module — the same shape as go/internal/ir/ir.json."""
    return l1physical_ddl.write_ddl()


def main() -> int:
    n_car = gen_car_objects()
    n_obj = gen_model_objects()
    n_rel = gen_relationship_types()
    gen_relationship_schema()
    n_pairs, n_edges = gen_relationships()
    n_sp = gen_spindle()
    ddl = gen_l1_physical()
    print(f"SSOT/model/ materialized: {n_car} CAR object files | "
          f"{n_obj} superset model-objects | {n_rel} relationship-types | "
          f"relationship-schema | declared/derived relationships "
          f"({n_pairs} (object, action) pairs, {n_edges} special edges) | "
          f"{n_sp} spindle files")
    print(f"L1-physical DDL: {os.path.relpath(ddl, _ROOT)}")
    print(f"pins: car @ {CAR_SHA[:12]} | attack-datasources @ {ADS_SHA[:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
