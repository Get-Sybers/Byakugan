"""Trial: render the logs-car@<object> component templates from the LinkML
schema ALONE (annotations on classes and slots), then compare the mapping
with what main commits under elastic/templates/component/.

Usage: python emit_es.py <schema.yaml> <committed elastic/templates/component dir>
"""
import json, os, sys
from linkml_runtime.utils.schemaview import SchemaView


def ann(el, key, default=None):
    a = el.annotations
    if not a or key not in a:
        return default
    v = a[key]
    return getattr(v, "value", v)


def nest(flat):
    root = {}
    for path, spec in flat.items():
        parts = path.split(".")
        node = root
        for p in parts[:-1]:
            node = node.setdefault(p, {}).setdefault("properties", {})
        node[parts[-1]] = spec
    return root


def pairs(s):
    return [tuple(x.rsplit(":", 1)) for x in (s or "").split(",") if x]


sv = SchemaView(sys.argv[1])
committed = sys.argv[2]
header_paths = set(ann(sv.get_class("CarRow"), "es_header_paths").split(","))
header_slots = set(sv.get_class("CarRow").attributes)
same = diff = 0
for cname, cls in sv.all_classes().items():
    obj = ann(cls, "car_object")
    if not obj:
        continue
    concrete, mapped = {}, []
    for sname in cls.attributes:               # the class's own slots, in authored order
        slot = cls.attributes[sname]
        if str(ann(slot, "es_native", "")).lower() == "true":
            concrete[f"car.{obj}.{sname}"] = {"type": ann(slot, "es_type")}
            continue
        primary = ann(slot, "ecs_field")
        if primary == "event.outcome":
            concrete[f"car.{obj}.{sname}"] = {"type": "keyword"}
            continue
        concrete.setdefault(primary, {"type": ann(slot, "es_type")})
        for path, t in pairs(ann(slot, "ecs_also")):
            concrete.setdefault(path, {"type": t})
        mapped.append((sname, primary))
    for path, t in pairs(ann(cls, "es_derived")):
        concrete.setdefault(path, {"type": t})
    flat = {p: s for p, s in concrete.items() if p not in header_paths}
    for sname, primary in mapped:
        a = f"car.{obj}.{sname}"
        if a not in concrete:
            flat[a] = {"type": "alias", "path": primary}
    mine = {"mappings": {"properties": nest(flat)}}
    theirs = json.load(open(os.path.join(committed, f"logs-car@{obj}.json")))["template"]
    if json.dumps(mine, sort_keys=True) == json.dumps(theirs, sort_keys=True):
        same += 1
    else:
        diff += 1
        print("DIFFERS:", obj)
print(f"component templates regenerated from the LinkML schema: {same} identical, {diff} different (of {same+diff})")
