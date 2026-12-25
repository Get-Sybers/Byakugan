"""Trial: mechanically fold Byakugan's CAR model into ONE LinkML schema.

Reads, from a checkout:
    SSOT/model/car/objects/<object>.yml            names, descriptions, examples, actions
    SSOT/model/projection/objects/<object>.yml     the CAR -> ECS decision per field
    SSOT/model/projection/ecs_types.yml            the non-keyword ES types
    SSOT/model/projection/conventions.yml          contract name/version
    SSOT/model/stix/objects.yml                    the CAR -> STIX decision per field
and writes one LinkML YAML in which every target decision is an annotation on
the slot it belongs to (the design doc's "meaning first, targets second").

Usage: python convert.py <repo-root> <out.yaml>
"""
import glob
import os
import sys

import yaml

ROOT, OUT = sys.argv[1], sys.argv[2]


def load(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


ecs_types = load("SSOT/model/projection/ecs_types.yml")["types"]
conv = load("SSOT/model/projection/conventions.yml")
stix = load("SSOT/model/stix/objects.yml")["objects"]

# ES mapping type -> LinkML range. Everything else stays a string: CAR rows are
# deliberately loose ("string | number | null" in wire/row.schema.json).
RANGE = {"long": "integer", "integer": "integer", "short": "integer",
         "float": "float", "double": "float", "scaled_float": "float",
         "date": "datetime", "boolean": "boolean"}


def es_type(path):
    return (ecs_types.get(path) or {}).get("type", "keyword")


def pascal(name):
    return "".join(p.capitalize() for p in name.split("_"))


HEADER = load("SSOT/model/car/objects/process.yml")["properties"]["common_header"]
# the header's ECS homes, as SSOT/model/projection/render_elastic.py hardcodes them
HEADER_ES = {
    "timestamp": ("@timestamp", "date"), "car_action": ("event.action", "keyword"),
    "guid": ("event.id", "keyword"), "owning_guid": ("process.entity_id", "keyword"),
    "volume_guid": ("car.volume_guid", "keyword"), "mac_address": ("car.mac_address", "keyword"),
    "device_serial": ("car.device_serial", "keyword"),
    "link_confidence": ("car.link_confidence", "float"),
    "source_artefact": ("event.provider", "keyword"), "source_host": ("host.name", "keyword"),
    "native": ("car.native", "flattened"),
}

schema = {
    "id": "https://github.com/Get-Sybers/Byakugan/model/car",
    "name": "byakugan_car",
    "version": "7.0.0",
    "description": "Trial - the 13 CAR objects, their header and their ECS/STIX homes in one schema.",
    "prefixes": {"linkml": "https://w3id.org/linkml/",
                 "car": "https://github.com/Get-Sybers/Byakugan/model/car/"},
    "default_prefix": "car",
    "default_range": "string",
    "imports": ["linkml:types"],
    "classes": {},
    "enums": {},
}

row = {"abstract": True,
       "description": "The common header every CAR event row carries (go/internal/store HEADER).",
       "annotations": {"es_contract": conv.get("name", "car-ecs-projection"),
                       "es_contract_version": conv.get("version")},
       "attributes": {}}
for h in HEADER:
    path, t = HEADER_ES[h]
    row["attributes"][h] = {"description": f"Common header column `{h}`.",
                            "annotations": {"ecs_field": path, "es_type": t}}
# the header component's full path set (constants included), as the renderer holds it
import importlib.util as _u
_spec = _u.spec_from_file_location("render_elastic", os.path.join(ROOT, "SSOT/model/projection/render_elastic.py"))
_r = _u.module_from_spec(_spec); _spec.loader.exec_module(_r)
row["annotations"]["es_header_paths"] = ",".join(sorted(set(_r._HEADER_CONCRETE) | set(_r._HEADER_ALIASES)))
row["annotations"]["es_contract_version"] = (conv.get("contract") or {}).get("version", conv.get("version"))
schema["classes"]["CarRow"] = row

n_fields = 0
for path in sorted(glob.glob(os.path.join(ROOT, "SSOT/model/car/objects/*.yml"))):
    car = yaml.safe_load(open(path, encoding="utf-8"))
    name = car["name"]
    proj = load(f"SSOT/model/projection/objects/{name}.yml")
    pfields = {e["car"]: e for e in proj.get("fields") or []}
    sprops = (stix.get(name) or {}).get("properties") or {}
    enum = pascal(name) + "Action"
    schema["enums"][enum] = {
        "description": f"The canonical car_action vocabulary of `{name}`.",
        "permissible_values": {a: {} for a in car["car_action"]}}
    cls = {"is_a": "CarRow",
           "description": car.get("description") or name,
           "annotations": {"car_object": name,
                           "es_data_stream": proj.get("data_stream"),
                           "stix_sco": str((stix.get(name) or {}).get("sco"))},
           "slot_usage": {"car_action": {"range": enum}},
           "attributes": {}}
    if proj.get("derived"):
        cls["annotations"]["es_derived"] = ",".join(f'{d["ecs"]}:{es_type(d["ecs"])}' for d in proj["derived"])
    for f in car["properties"]["object_fields"]:
        fname = f["name"]
        e = pfields.get(fname) or {}
        ann = {}
        if e.get("native") is True:
            ann["es_native"] = True
            ann["es_type"] = e["type"]
            t = e["type"]
        elif "ecs" in e:
            ann["ecs_field"] = e["ecs"]
            t = es_type(e["ecs"])
            ann["es_type"] = t
            if e.get("also"):
                ann["ecs_also"] = ",".join(f"{a}:{es_type(a)}" for a in e["also"])
            if e.get("fallback"):
                ann["ecs_fallback"] = True
        else:
            t = "keyword"
        if fname in sprops:
            ann["stix_home"] = str(sprops[fname])
        slot = {"description": (f.get("description") or "").strip() or fname,
                "range": RANGE.get(t, "string"),
                "annotations": ann}
        if f.get("example") not in (None, ""):
            slot["examples"] = [{"value": str(f["example"])}]
        cls["attributes"][fname] = slot
        n_fields += 1
    schema["classes"][pascal(name)] = cls

with open(OUT, "w", encoding="utf-8") as fh:
    fh.write("# Trial output - generated by convert.py from the SSOT/model/ tree.\n")
    yaml.safe_dump(schema, fh, sort_keys=False, allow_unicode=True, width=110)
print(f"wrote {OUT}: {len(schema['classes'])} classes, {len(schema['enums'])} enums, "
      f"{n_fields} object fields + {len(HEADER)} header columns")
