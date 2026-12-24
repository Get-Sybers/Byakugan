# LinkML trial: the object model as one schema

A trial, not part of any check. It shows that the 13 CAR objects, the
11-column row header and the per-field ECS and STIX decisions fit in one
LinkML schema, and that LinkML's generators and one small emitter can work
from it. It is the starting point for the generator that replaces
`schema_gen`, `generate.py` and `render_elastic.py`.

Needs LinkML, which is not a dependency of the repository (tested with
1.12.2):

```bash
pip install linkml
```

## Running it

From the repository root:

```bash
python SSOT/utils/generator/linkml_trial/convert.py . /tmp/byakugan_car.yaml
```

```bash
linkml-lint /tmp/byakugan_car.yaml
```

```bash
python SSOT/utils/generator/linkml_trial/emit_es.py /tmp/byakugan_car.yaml elastic/templates/component
```

```bash
python SSOT/utils/generator/linkml_trial/split_modules.py /tmp/byakugan_car.yaml /tmp/model
```

| script | what it does |
| --- | --- |
| `convert.py` | reads `SSOT/model/car/objects/`, `SSOT/model/projection/` and `SSOT/model/stix/objects.yml`, and writes one LinkML schema: a `CarRow` header class, one class per CAR object, one action enum per object, and every ECS and STIX decision as an annotation on its field |
| `emit_es.py` | renders the `logs-car@<object>` component templates from the schema alone and compares their mappings with the committed ones |
| `split_modules.py` | splits the schema into `car/header.yaml`, `car/objects/<object>.yaml` and a root that imports them, and tags each class and field with its layer as a LinkML subset |

The generated schema is not committed: it would be one more copy of the 218
fields until it becomes the source.

## What it showed

- The schema is 2,412 lines and lints clean.
- `gen-json-schema`, `gen-pydantic`, `gen-golang` and `gen-sqltables` all run
  on it, as one file or split across folders, with the same output.
- `emit_es.py` (71 lines) reproduces the mappings of all 13 object templates
  exactly.

## What it does not settle

- **Types.** MITRE's model has none, so `convert.py` borrows them from the
  Elasticsearch mapping. Against 300 real engine events, 54 failed the typed
  JSON Schema: process IDs and ports arrive as strings, one boolean is mapped
  as a keyword, and `email.server_relay` is a list.
- **STIX.** The STIX homes are copied as prose from `SSOT/model/stix/objects.yml`.
  They need a structured form before anything can be generated from them.
- **Generator limits.** The Go output drops the per-object action enum, and
  the SQL output makes a table for the abstract `CarRow` class.
- **Scope.** Only the object layer. Relationships, identity, mappings,
  profiles and artefact classes are not covered.
