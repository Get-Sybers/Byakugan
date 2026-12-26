# `SSOT/model/` — the data model

The model is written here once, and everything that uses it is generated.
This folder holds only the model: every script that reads or writes it is
under [`SSOT/utils/`](../utils/README.md).

**The source is a [LinkML](https://linkml.io/) schema**: [`byakugan.yaml`](byakugan.yaml)
and the modules it imports. Today it holds every row the engine writes: the
row header ([`car/header.yaml`](car/header.yaml)), the 13 CAR objects
([`car/objects/`](car/objects/)), each with its fields and its actions, and
the relationship, inferred-node and content-node rows
([`relationships/rows.yaml`](relationships/rows.yaml)), with where each
column and field goes in Elasticsearch and in STIX. It also holds the row of the
relationship lookup index ([`relationships/lookup.yaml`](relationships/lookup.yaml)),
which the Elastic loader makes from the relationships, and the shape of a
`car.db` ([`car/car_db.yaml`](car/car_db.yaml)), the finished CAR Anamnesis
hands over; and how a value is written, whatever the source
([`car/types.yaml`](car/types.yaml)). A field, a closed set of values, the form of
a value, or where a field goes in Elasticsearch or in STIX, is written there and
nowhere else.

```sh
python -m SSOT.utils.generator.build            # write every file generated from the schema
python -m SSOT.utils.generator.build --check    # fail if one differs, or the schema breaks a rule
```

| generated file | who uses it |
| --- | --- |
| `go/internal/carmodel/car_model.json` | the Go engine embeds it: the header, each object's fields and actions, and the columns of the relationship, inferred-node and content-node rows. The Python tools read the same file. A Go program outside this repository has it from the package `github.com/Get-Sybers/Byakugan/go/carmodel`, at the version of the engine's module that it pins. Anamnesis does, instead of keeping a copy |
| `go/carmodel/types.go` | Go types in that package, for a program that handles rows: a struct for each class, and constants for each closed set (`ProcessActionCreate`). The fixtures go with it (`testdata/fixtures.json`), for the package's own test |
| `elastic/loader/car_models.py` | Python types: a [Pydantic](https://docs.pydantic.dev/) model for each class. Needs pydantic, which nothing that runs in the image does |
| `elastic/loader/car_rows.schema.json` | the Elastic loader checks every row against it: the columns of its class, each of its kind, and no other. A row that does not conform is loaded all the same, and counted in the load's report |
| `elastic/loader/car_projection.json` | the Elastic loader projects rows by it: the header, each object, the relationship, inferred-node and content-node rows, and the row of the lookup index |
| `stix/car_projection.json` | the STIX export makes a bundle by it: for the rows of each object, what they become, and the property that each column fills |
| `stix/schemas/` | whoever checks a STIX bundle: `wirecheck` does. What the model says of each object, and OASIS's own schemas for the rest |
| `elastic/elasticsearch/`, `elastic/kibana/` | the 34 templates of the streams and of the lookup index, and the Byakugan Kibana space, which `byakugan load --setup` applies |
| `go/internal/rules/*.json` | the Go engine embeds the two files of [relationship rules](#the-relationship-rules), as JSON |
| `go/internal/authoring/parsers.json` | the Go engine embeds which maps read a file, by its name, from the list of [parsers](#the-artefact-classes-and-the-parser-profiles) |
| `go/internal/authoring/identity.json`, `go/internal/ids/namespaces.go`, `go/internal/rules/accounts.json` | the Go engine embeds the [identity registry](#spindle--how-a-row-gets-its-guid) with its samples, the seeds of the namespaces, and the well-known accounts |

A generated file is never edited: `--check` runs in `make drift` and in CI,
and fails too on a file in `elastic/elasticsearch/`, `elastic/kibana/` or
`stix/schemas/` that nothing generates.

What a target needs that is not about a column or a field stays in one small
hand-written file for each: [`projection/elasticsearch.yml`](projection/README.md)
and [`stix/conventions.yml`](stix/README.md).

## The schema

One module per file. The root, `byakugan.yaml`, only imports them.

- **A class per object**, named in PascalCase (`UserSession`), extending
  `CarRow`, the header. Its `car_object` annotation is the object's name on a
  row and in file and stream names (`user_session`).
- **A field is an attribute** of its object, in snake_case, with a
  description. Its order in the file is its column order.
- **An object's actions are an enum** (`ProcessAction`), which its
  `car_action` is restricted to. Any other closed set of values is an enum
  too: `LinkConfidence`, for the header's `link_confidence`.
- **A row that is not an object's is a class too**: `Relationship`,
  `InferredNode` and `ContentNode`, in `relationships/rows.yaml`. Its
  `car_rows` annotation is the name in its file's name
  (`car_relationships.jsonl`), and its columns are in stored order. Each column
  states its home and its type; the class states its data stream, its dataset
  and how a document's id is made from its columns.
- **The row of the lookup index is a class too**: `RelationshipEnd`, in
  `relationships/lookup.yaml`, one end of a relationship. The engine writes no
  such row: the Elastic loader makes two from each edge. Its columns state
  their homes like any other row's, and the ones a `LOOKUP JOIN` matches on are
  marked `es_join_key`.
- **A `car.db` is a class too**: `CarDbRow`, the key and header each object's
  table starts with, and a class with a `car_db_table` annotation for a table
  that is not an object's. It is read, not loaded into Elasticsearch, so its
  columns state no home. The reader here and Anamnesis's store both take it
  from what is generated.
- **A header column states its home and its type** (`ecs_field`, `es_type`),
  on the column, in `car/header.yaml`. An object may add to a column's home
  for its own rows (`ecs_also`, `ecs_fallback`, `ecs_note`), on the column, in
  its own module: the process object does, for `guid` and `owning_guid`. It
  may not move the column.
- **A column holds one kind of value**, whatever the source wrote: its `range`.
  That is text where it states none, `integer` (a whole number that fits in 64
  bits, signed), `boolean`, or a list of texts (`multivalued`). One source writes
  a process id as `100`, another as `"100"` or `"0x64"`; a row holds `100`. The
  engine converts every value where it makes a row, by the range it finds here
  (`go/internal/kinds`). A value that is not of the kind however it is read
  leaves its column empty, and `native.unconverted` keeps it as it was.
- **A text may have one form**, whatever the source wrote. Its field names it as
  its `range`: a type or a closed set of [`car/types.yaml`](car/types.yaml), such
  as `md5`, `ip_address`, `registry_key` or `RegistryValueType`. A type says what
  a value is once it is written (its `pattern`, the case of its letters), and what
  a source may do to it besides. A closed set lists the words of other tools as
  `aliases` of its own. This is the only place that says it: the engine writes
  every value of the field that way, in the same step as its kind; the identity
  rules, the Elastic loader, the STIX export and the import of indicators read a
  value by it; and a bundle's schemas have its pattern. The build holds each
  example in the schema to its form, and asks OASIS's schemas about the example as
  the export writes it. [`fixtures/forms.yaml`](../fixtures/forms.yaml) has values
  as sources write them and what each becomes, and holds the engine and the Python
  tools to each other. A column has one form, whatever the object. Times, paths and
  the names of accounts have none: a time is in the ids of documents, and the names
  of the accounts every Windows has are in [`spindle/accounts.yml`](spindle/accounts.yml).
- **A field states the Elasticsearch type of its home** (`es_type`) when that is
  not what its range gives: a `keyword` for text, a `long` for an integer, a
  `boolean` for a truth value. So a `date` and an `ip` are stated. A copy of the
  value (`ecs_also`) has the same type. The build holds one path to one type,
  whichever fields go there, and a number or a boolean there to a field that
  holds one.
- **The type `ip_address`** is an IPv4 or an IPv6 address. Elasticsearch's `ip`
  follows from it, and which of the two address types it is in STIX.
- **Every column says where it goes in STIX** (`stix_path`), in the notation of
  STIX's own patterns: the type of an object, and its property, through whatever
  it refers to (`process:image_ref.hashes.MD5`). A column in brackets names
  another object of the observation than the one the row is about
  (`process[owning_guid]:pid`). One without a place there says so
  (`stix_native`), and is kept on the observation. The build looks each path up in
  OASIS's own schemas. [`stix/README.md`](stix/README.md#how-a-path-is-written)
  has the notation.
- **What a target needs to know is an annotation** with that target's prefix.
  This is the whole vocabulary, and the build fails on any other key:

| annotation | on | meaning |
| --- | --- | --- |
| `car_object` | class | the object's name on a row and in file and stream names |
| `car_rows` | class | for a row that is not an object's: its name in its file's name, `car_<name>.jsonl` |
| `car_db_table` | class | for a table of a `car.db` that is not an object's: its name |
| `es_data_stream` | class | the data stream its rows are loaded into |
| `es_dataset` | class | for a row that is not an object's: its dataset, `car.<short name>` |
| `es_lookup_index` | class | for the row of a lookup index: the index's name, before its namespace |
| `es_document_id`, `es_document_id_note` | class | how a document's id is made from the row's columns, and why. Every object's rows take the header class's, in which `<object>` is the object's name |
| `ecs_category` | class | its `event.category`: one value, or several separated by commas |
| `ecs_outcome_from_field` | class | the field whose value decides `event.outcome` |
| `ecs_field` | field | the ECS field the value goes to |
| `ecs_fallback` | field | `true`: the value goes there only when the field that owns it is empty |
| `ecs_also` | field | ECS fields the value is copied to as well, separated by commas |
| `es_also_type` | column | on a column of a row that is not an object's: the Elasticsearch type of its copy |
| `ecs_note` | field | what a reader of the projection has to know about the field |
| `es_native` | field | `true`: ECS has no home for it, so it is kept under `car.<object>.<field>` |
| `es_type` | field or column | the Elasticsearch type of the value where it goes. A field with an `ecs_field` states it when it is not what its range gives; a native field and a column always state it |
| `es_rationale` | field | why a native field has no ECS home |
| `es_join_key` | column | on a column of a lookup index's row, `true`: a `LOOKUP JOIN` matches on where it goes |
| `ecs_separator` | field | for a text that is a list in ECS: what stands between its parts |
| `ecs_derived_field` | field | an ECS field that is made of this one's word: of each word's `ecs_value` |
| `ecs_value` | action | what the word is in the `ecs_derived_field` of its column |
| `ecs_event_type` | action | the `event.type` of a row with this action |
| `ecs_event_outcome` | action | the `event.outcome` of a row with this action |
| `es_value` | value of an enum | the number the value is stored as in Elasticsearch, beside the word itself |
| `stix_type` | class | the type of STIX object that the thing a row is about becomes. The header class's is what every row becomes besides, the observation of it |
| `stix_relationship_end` | class | `observed-data`, for an object that is an event and not a thing: its relationships end on the observation |
| `stix_path` | field or column | where the value goes in STIX |
| `stix_also` | field or column | paths the value goes to as well, separated by commas, where no column of their own fills them |
| `stix_fallback` | field | `true`: the value goes there only when the column that owns the path is empty |
| `stix_else` | field | where the value goes when the object that `stix_path` leads to cannot be made |
| `stix_native` | field or column | `true`: STIX has no property for it, so it is kept on the observation, under `x_car_fields` |
| `stix_skip` | column | on a column of a row that is not an object's, `true`: it is not in a bundle as such |
| `stix_time` | action | the property of the row's own object that takes the time of a row with this action |
| `stix_value` | value of an enum | what the word is in STIX, where it is another word there, a number or a truth value |
| `stix_native` | value of an enum | `true`: STIX has no such word, so a value that is it is kept on the observation |
| `letters` | type | `lower` or `upper`: the case that the letters of a value are in |
| `around` | type | characters that a source may have around a value, which are taken off |
| `dash` | type | what stands in a value where a source has a dash |
| `read_as` | type | `address`: a value is an IP address, and is written in the short form of one |
| `starts_with` | type | the closed set that the first part of a value is a word of, where it is one of them |
| `es_type` | type | the Elasticsearch type of a field with this range, where it is not a keyword |
| `attack_elements` | class, or a kind of content node | the data elements of ATT&CK that are the same thing, by their names there, separated by commas. An object without one is not in ATT&CK |

The build's own rules, beyond LinkML's lint: a field has an `ecs_field` or is
`es_native`, never both; an `ecs_field` is a field ECS has; a home that two
fields of an object share is owned by one of them; a native field states its
type and its reason; a header column states its home and its type; an object
names its data stream and its category, and each of its actions its
`event.type`; a field holds one kind of value; a column has one form, and every
example is of it; one path in Elasticsearch has one type; a document id is made
from columns the row has; a column has a `stix_path` to a property the standard
has, of the kind the column holds, or says that it has none; and the standard takes
each example there.

[`SSOT/fixtures/`](../fixtures/README.md) holds rows the schema must accept
and rows it must reject, and `tests/test_schema.py` also holds every row the
engine builds in the tests to the schema.

### The relationship rules

What folds, what a row inherits, which rows are linked and what the link says
are data, not code. They are written by hand, in two files that the engine
embeds:

- [`relationships/relationships.yml`](relationships/relationships.yml): what a
  row takes from the process or the connection it is linked to, which rows are
  the same event, and the links that are worked out
  from an identity two rows share. The reasoning behind each rule is in
  [`docs/CAR-Relations.md`](../../docs/CAR-Relations.md).
- [`relationships/cascade_relationships.yml`](relationships/cascade_relationships.yml):
  the verb of each edge, and the facts an edge carries.

What a rule is made of is in the schema: `relationships/rules.yaml`. It is a
root of its own, not a module of `byakugan.yaml`, which describes rows. The
words the two share are in `relationships/vocabulary.yaml`, among them the list
of verbs (`RelationshipVerb`). Each verb is one of ATT&CK's. To use another,
add it there.

Seven edges have a name in the engine, such as `parent_process`. The schema
says of each which objects are at its ends (`edge_from`, `edge_to`), which rows
make it (`edge_on`), and what such a row has of the other end (`edge_by`), in
the enum `SpecialEdge` of `rules.yaml`.

The build holds both files to it with LinkML's own validator, and then checks
what a shape cannot say. A rule may only name an object, an action, a field or
an identity that exists. Every action of every object but the process has its
verb. A mistake reads like this:

```text
relationships.yml: rule auth_subject_target: target_id is not a field of authentication
```

Every relationship the rules give is on
[one page](../../docs/datamodel/Relationships.md), with its two ends, its verb,
the facts it carries, and whether ATT&CK has it: whether its data sources have
this verb between these two things, by the `attack_elements` of each. When they
do not, the verb is applied where Byakugan's evidence says more than ATT&CK's
data elements do. `python -m SSOT.utils.generator.relationship_pages` writes the
page. The gaps in the relationships, and why each is there, are in
[a register](../../docs/research/relationship-model-gaps.md).

### The artefact classes and the parser profiles

What goes in is the model's first three layers. The first two are lists, written
by hand:

- [`schema/classes.yml`](schema/classes.yml): the artefact classes. One entry says
  what a kind of evidence is, whichever parser reads it, which maps read it, and
  what it shows: each action, how surely, and why. How far that goes is in
  [`schema/evidence_rules.yml`](schema/evidence_rules.yml).
- [`schema/profiles.yml`](schema/profiles.yml): the parsers. One entry says all
  there is to say about a parser: its home and its versions, the files it writes and
  which maps read each, and what is in a record, down to each field for one of ours.
  The engine routes files by it, and every case says by it where its rows came from.

The third layer is the maps, which are logic and stay in Go
(`go/internal/authoring/`).

`schema/layers.yaml` says what an entry is made of: a root of its own, like that of
the relationship rules. The build holds the lists to it, and checks each name in
them: an action the object does not have, a map in two classes, or a definition
ForensicArtifacts does not have is an error. `python -m SSOT.utils.generator.layers`
then holds them to the maps, and writes a page for each layer:
[what evidence shows](../../docs/ingest-sources/Artefact-Classes.md),
[what the parsers write](../../docs/ingest-sources/Parser-Profiles.md) and
[what the maps make of it](../../docs/ingest-sources/Model-Mapping.md).

### Where MITRE comes in

The objects, their fields and their descriptions began as MITRE's CAR data
model, which is pinned under [`sources/car`](sources/car), with the actions
of the CAR and ATT&CK superset. The schema is now Byakugan's own copy: a
correction to a description is made in the schema. `tests/test_schema.py`
fails when the schema's objects, fields or actions differ from the pinned
files, which is what a bump of the pin looks like until the schema takes the
change.

All that the two have is on
[one page](../../docs/authoritative-sources/Superset.md): the 38 objects of CAR
and ATT&CK together, of which Byakugan's are 13, and the 243 relationships of
ATT&CK's data sources, whose verbs the relationship rules use.
[`build_data_model.py`](../utils/generator/build_data_model.py) reads both from
the pinned files each time.

| pinned file | commit |
| --- | --- |
| [`sources/car`](sources/car) (MITRE's CAR data model, a submodule) | `1b922fe1527d956e222a99473472e594f10f610b` |
| [`sources/attack-datasources/`](sources/attack-datasources/) (ATT&CK's data sources, a copy: upstream is archived) | `5d50f731de441eb09078623a2c29cc3420a01949` (in the header of the file) |

A refresh is a **bump of the pin** and then `make regen`, never a hand edit
([`docs/DataModel.md`](../../docs/DataModel.md)).

## Layout

```text
SSOT/model/
├── byakugan.yaml                    THE SOURCE: the schema's root, which imports its modules
├── car/
│   ├── header.yaml                  the row header (source)
│   ├── car_db.yaml                  the shape of a car.db, finished CAR from Anamnesis (source)
│   └── objects/<object>.yaml        one module per CAR object (13) (source)
├── relationships/
│   ├── rows.yaml                    the relationship, inferred-node and content-node rows (source)
│   ├── lookup.yaml                  the row of the relationship lookup index (source)
│   ├── relationships.yml,           the relationship rules (by hand)
│   │   cascade_relationships.yml
│   ├── rules.yaml                   the shape of the two, and the edges that have a name (LinkML)
│   └── vocabulary.yaml              the words the rules and the rows share, the verbs among them (LinkML)
├── spindle/
│   ├── spindle.yml                  the row-identity registry: which fields identify a row that
│   │                                comes without an id, each with a sample and its guid (by hand)
│   ├── namespaces.yml               the namespaces every id is made under (by hand)
│   ├── accounts.yml                 the accounts every Windows has, by SID (by hand)
│   └── registry.yaml                the shape of the three (LinkML)
└── schema/
    ├── classes.yml                  the artefact classes, and what each shows (by hand)
    ├── evidence_rules.yml           how far that goes (by hand)
    ├── profiles.yml                 the parsers, and what each writes (by hand)
    ├── layers.yaml                  the shape of the three (LinkML)
    ├── vendor/                      OASIS's schemas of STIX 2.1, copied unchanged
    └── extensions/                  the schema of what is ours in STIX, which is published (by hand)
```

### `spindle/` — how a row gets its guid

A disk-image row has no id of its own. The engine makes its guid from the
record's own fields:
`uuid5(SPINDLE_NS, canonical_json({"_obj": <object>, "_v": <version>, <name>: <value>, …}))`.
Which fields those are is written in [`spindle/spindle.yml`](spindle/spindle.yml),
once for each map, and a map only names its entry. The ids that a sensor or a tool
gave its own record are declared there too (`external`): the engine takes them as
they are.

What an entry is made of is in the schema, `spindle/registry.yaml`: a root of its
own, like that of the relationship rules. The build holds the registry to it and to
the model, makes every guid in it again, and writes what the engine embeds
(`go/internal/authoring/identity.json`). That the maps fit it is checked by
`python -m SSOT.utils.generator.spindle`, because the maps are in Go.

[`spindle/namespaces.yml`](spindle/namespaces.yml) has the namespaces that every id
is made under, of rows and of STIX objects. The engine and the tools take them
from there. **They never change:** every id that
was ever written depends on one.

[`spindle/accounts.yml`](spindle/accounts.yml) has the accounts every Windows has:
the one name a row's `user` has for each, whatever the source wrote. The maps, the
enrichment and Anamnesis take it from there.

How to change what identifies a row, and why its `version` has to rise with it:
[docs/Spindle-Identity.md](../../docs/Spindle-Identity.md#changing-an-entry-the-change-protocol).

### `stix/` — what a row becomes in STIX

Where each column goes is written on it, in the schema.
[`stix/README.md`](stix/README.md) has what a bundle holds, how its ids are made and
what the export does besides. `stix/conventions.yml` has the little that the build
needs to read a path, and the version of the contract.

### `projection/` — how a row lands in Elasticsearch

Where each column and field goes is written on it, in the schema.
[`projection/README.md`](projection/README.md) has the decisions behind those
homes and the rules the loader follows, and `projection/elasticsearch.yml` the
little that Elasticsearch needs besides: the constants on every document and the
settings of the templates. The build writes the rest, the repo-root
[`elastic/`](../../elastic/README.md) tree, which `byakugan load --setup` applies.

## Regenerating

`make regen` runs every generator in order. By hand, from the repo root, after
the submodules are checked out and the development dependencies installed:

```sh
git submodule update --init SSOT/model/sources/car   # attack-datasources is vendored (SSOT/model/sources/attack-datasources/)
pip install -e '.[dev]'
python -m SSOT.utils.generator.build                 # what the schema generates
python -m SSOT.utils.generator.relationship_pages    # the pages of the relationships and of MITRE's models
python -m SSOT.utils.generator.layers                # the pages of the first three layers
```

Each takes `--check`, which writes nothing and fails when a file differs. `make drift`
runs every such check.

## Inputs that feed the model

These **hand-authored** files drive the relationship and identity layers. They
are kept in this tree beside what is generated:

- [`relationships/relationships.yml`](relationships/relationships.yml) and
  [`cascade_relationships.yml`](relationships/cascade_relationships.yml), the
  [relationship rules](#the-relationship-rules).
- [`spindle/spindle.yml`](spindle/spindle.yml),
  [`namespaces.yml`](spindle/namespaces.yml) and
  [`accounts.yml`](spindle/accounts.yml), the
  [identity registry](#spindle--how-a-row-gets-its-guid) and what goes with it.
- [`schema/classes.yml`](schema/classes.yml),
  [`evidence_rules.yml`](schema/evidence_rules.yml) and
  [`profiles.yml`](schema/profiles.yml), the
  [artefact classes and the parser profiles](#the-artefact-classes-and-the-parser-profiles).
