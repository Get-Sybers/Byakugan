# `stix/`: what STIX gets

Generated from the model by `python -m SSOT.utils.generator.build`. Nothing here is
edited by hand but this page. [`SSOT/model/stix/`](../SSOT/model/stix/README.md)
describes what a bundle holds and how its ids are made.

| file | who uses it |
| --- | --- |
| `car_projection.json` | the exporter, `SSOT/utils/stix_export/stix.py`: for the rows of each object, what they become, and the property that each column fills |
| `schemas/bundle.schema.json` | whoever checks a bundle: `python -m SSOT.utils.stix_validator.wirecheck <bundle>` does. It refers to the other two |
| `schemas/objects.schema.json` | each type of object that a bundle may hold: what the model says of it (how its values are written, what is in its extensions), the properties of [the extension](../SSOT/model/schema/extensions/dxdfir-evidence.schema.json), and OASIS's schema of it for the rest |
| `schemas/relationship.schema.json` | each verb, and what may be at the two ends of it |

The schemas refer to OASIS's own, which are copied unchanged in
[`SSOT/model/schema/vendor/`](../SSOT/model/schema/vendor/oasis/VENDOR.md).
