"""Trial: split the one-file trial schema into the folder layout from the
outline (SSOT/model/car/objects/<object>.yaml + a shared header + a root that
imports them), to check LinkML resolves imports across folders.

Usage: python split_modules.py byakugan_car.yaml <out-dir>
"""
import os, sys, yaml

src = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
out = sys.argv[2]
BASE = "https://github.com/Get-Sybers/Byakugan/ssot/model"
PREFIXES = src["prefixes"]

def write(rel, doc):
    path = os.path.join(out, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        yaml.safe_dump(doc, fh, sort_keys=False, allow_unicode=True, width=110)

def module(name, rel_id, imports, **body):
    return {"id": f"{BASE}/{rel_id}", "name": name, "prefixes": PREFIXES,
            "default_prefix": "car", "default_range": "string",
            "imports": imports, **body}

# layers as LinkML subsets: a second axis the folders cannot show
subsets = {
    "layer_car_row": {"description": "Object-model layer 2: the CAR event row."},
    "layer_projection_ecs": {"description": "Object-model layer 5: carries an ECS home."},
    "layer_projection_stix": {"description": "Object-model layer 5: carries a STIX home."},
}
row = dict(src["classes"]["CarRow"]); row["in_subset"] = ["layer_car_row"]
write("car/header.yaml", module("car_header", "car/header", ["linkml:types"],
                                subsets=subsets, classes={"CarRow": row}))
imports = ["linkml:types", "car/header"]
for cname, cls in src["classes"].items():
    if cname == "CarRow":
        continue
    obj = cls["annotations"]["car_object"]
    enum = cls["slot_usage"]["car_action"]["range"]
    cls = dict(cls); cls["in_subset"] = ["layer_car_row"]
    for sname, slot in cls["attributes"].items():
        tags = []
        a = slot.get("annotations") or {}
        if "ecs_field" in a or a.get("es_native"): tags.append("layer_projection_ecs")
        if "stix_home" in a: tags.append("layer_projection_stix")
        if tags: slot["in_subset"] = tags
    write(f"car/objects/{obj}.yaml",
          module(f"car_{obj}", f"car/objects/{obj}", ["linkml:types", "../header"],
                 classes={cname: cls}, enums={enum: src["enums"][enum]}))
    imports.append(f"car/objects/{obj}")
write("byakugan.yaml", {"id": BASE, "name": "byakugan", "version": src["version"],
                        "description": "Trial root: imports every module of the model.",
                        "prefixes": PREFIXES, "default_prefix": "car",
                        "default_range": "string", "imports": imports})
print("modules written:", sum(len(f) for _, _, f in os.walk(out)))
