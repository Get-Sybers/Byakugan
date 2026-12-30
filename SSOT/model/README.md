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
([`car/types.yaml`](car/types.yaml)); what the engine adds to a row's own record of
its source ([`car/native.yaml`](car/native.yaml)); and the table of the registry of
a case's evidence ([`spindle/l1_physical.yaml`](spindle/l1_physical.yaml)). A field, a
closed set of values, the form of a value, or where a field goes in Elasticsearch or
in STIX, is written there and nowhere else.

**The model has seven layers**, from what a kind of evidence is to what identifies a
row, and [`layers.yaml`](layers.yaml) names them. A module of the schema says which
one it is of (`in_subset`), and the build holds every file here to that, and to what
a layer may refer to. Five generated pages show the model to a reader:

| page | what it has |
| --- | --- |
| [Layers.md](../../docs/datamodel/Layers.md) | what each layer is for, what there is in it, and where it is written |
| [Objects.md](../../docs/datamodel/Objects.md) | every row, column by column: what it says, in which form, and where it goes in Elasticsearch and in STIX |
| [Relationships.md](../../docs/datamodel/Relationships.md) | every relationship the engine can write |
| [Evidence-Registry.md](../../docs/datamodel/Evidence-Registry.md) | the table of the registry of a case's evidence, column by column |
| [Annotations.md](../../docs/datamodel/Annotations.md) | every annotation the schema may carry |

```sh
python -m SSOT.utils.generator.build            # write every file generated from the schema
python -m SSOT.utils.generator.build --check    # fail if one differs, or the schema breaks a rule
```

| generated file | who uses it |
| --- | --- |
| `go/internal/carmodel/car_model.json` | the Go engine embeds it: the header, each object's fields and actions, and the columns of the relationship, inferred-node and content-node rows. The Python tools read the same file. A Go program outside this repository has it from the package `github.com/Get-Sybers/Byakugan/go/carmodel`, at the version of the engine's module that it pins. Anamnesis does, instead of keeping a copy |
| `go/carmodel/types.go` | Go types in that package, for a program that handles rows: a struct for each class, and constants for each closed set (`ProcessActionCreate`). The fixtures go with it (`testdata/fixtures.json`), for the package's own test |
| `elastic/loader/car_models.py` | Python types: a [Pydantic](https://docs.pydantic.dev/) model for each class. Needs pydantic, which nothing that runs in the image does |
| `elastic/loader/car_rows.schema.json` | the Elastic loader checks every row against it: the columns of its class, each of its kind, and no other, and in `native` each note of the engine of its kind. A row that does not conform is loaded all the same, and counted in the load's report |
| `elastic/loader/car_projection.json` | the Elastic loader projects rows by it: the header, each object, the relationship, inferred-node and content-node rows, and the row of the lookup index |
| `stix/car_projection.json` | the STIX export makes a bundle by it: for the rows of each object, what they become, and the property that each column fills |
| `stix/schemas/` | whoever checks a STIX bundle: `wirecheck` does. What the model says of each object, and OASIS's own schemas for the rest |
| `elastic/elasticsearch/`, `elastic/kibana/` | the 34 templates of the streams and of the lookup index, and the Byakugan Kibana space, which `byakugan load --setup` applies |
| `go/internal/rules/*.json` | the Go engine embeds the two files of [relationship rules](#the-relationship-rules), as JSON |
| `go/internal/authoring/parsers.json` | the Go engine embeds which maps read a file, by its name, from the list of [parsers](#the-artefact-classes-and-the-parser-profiles) |
| `go/internal/authoring/identity.json`, `go/internal/ids/namespaces.go`, `go/internal/rules/accounts.json` | the Go engine embeds the [identity registry](#spindle--how-a-row-gets-its-guid) with its samples, the seeds of the namespaces, and the well-known accounts |
| `go/internal/notes/notes.go` | the Go engine: the names of what it adds to a row's `native`. It writes and reads a note by its name there, and has no other |
| `go/l1physical/schema.sql`, `go/l1physical/spindle.go`, `go/internal/registry/registry.go` | the Go module that writes and reads the registry of a case's evidence: what makes its table, and a row as a Go type. And the engine: the names of the columns |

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
- **What the engine adds to `native` is a class too**: `NativeNotes`, in
  `car/native.yaml`. `native` is the source's own record, under the source's
  names. The engine writes there under names of its own what it worked out and
  no column holds: the row it linked this one to and how surely, the rows it
  folded into this one, what the row's guid was made from, and a value that its
  column could not hold. Each is a note, with its kind, and the class says which
  column the notes are in (`car_notes`). A note states no home, because it goes
  where `native` goes. `noted_on` names the objects whose rows can have it.
  [Objects.md](../../docs/datamodel/Objects.md#what-the-engine-adds-to-native)
  lists them. Every other key of `native` is the source's, and the schema says
  nothing of it.
- **The registry of a case's evidence is a class too**: `EvidenceSpindle`, in
  `spindle/l1_physical.yaml`, one asset of a case. Its rows are in a SQLite file
  of their own, and the class says which (`sqlite_file`, `sqlite_table`), with the
  version of the table and its index. Its key is in `unique_keys`. A column that
  the module fills by itself is `readonly`, and says how.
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
  [Annotations.md](../../docs/datamodel/Annotations.md) has the whole vocabulary, and
  the build fails on any other key.

The build's own rules, beyond LinkML's lint: a field has an `ecs_field` or is
`es_native`, never both; an `ecs_field` is a field ECS has; a home that two
fields of an object share is owned by one of them; a native field states its
type and its reason; a header column states its home and its type; an object
names its data stream and its category, and each of its actions its
`event.type`; a field holds one kind of value; a column has one form, and every
example is of it; one path in Elasticsearch has one type; a document id is made
from columns the row has; a column has a `stix_path` to a property the standard
has, of the kind the column holds, or says that it has none; the standard takes
each example there; a note of the engine has a kind and no home, and is the name of
no column; and what is in a layer refers to nothing that the layer's arrows
do not lead to.

[`SSOT/fixtures/`](../fixtures/README.md) holds rows the schema must accept
and rows it must reject, and `tests/test_schema.py` also holds every row the
engine builds in the tests to the schema.

### Versions

The schema has the version of the release: the one in `pyproject.toml`, and what is
generated names it. Nobody takes the schema, or anything made from it, from `main`:
whoever reads the rows, writes a query, reads a bundle or fills a `car.db` has a
release, and takes the next one when they choose. So its number says what to expect:

| what changed since the last release | the next version, before 1.0.0 | from 1.0.0 on |
| --- | --- | --- |
| Something is gone, or has another name. A field is required now, takes fewer values, or holds them written in another way. A value goes to another place in Elasticsearch or in STIX. | the next minor one | the next major one |
| A field, a class, a word of a closed set or a home is new. A field takes more values. | the next patch | the next minor one |
| Words for a reader | any | any |

`python -m SSOT.utils.generator.compat` compares the schema with the last release, lists
what changed, and fails when the version is too low for it. It runs in `make drift` and
in CI, so the pull request that breaks something raises the version, and says in
`CHANGELOG.md` what a reader has to do. What goes out to Elasticsearch and to STIX has a
version of its own besides (`contract` in
[`projection/elasticsearch.yml`](projection/elasticsearch.yml) and in
[`stix/conventions.yml`](stix/conventions.yml)): it goes up when a value goes to another
place there, and the check holds it to that. So does the table of the registry
(`sqlite_version` in [`spindle/l1_physical.yaml`](spindle/l1_physical.yaml)), because a
case's file keeps the table that it was made with.

A new word of a closed set is no breaking change, so a program that goes by the words
needs a branch for one that it does not know. The name of a field that was removed is
never used again for something else.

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
the enum `SpecialEdge` of `rules.yaml`. That is a column, or a note of the engine
in the row's `native` (`native.flow_guid`).

The build holds both files to it with LinkML's own validator, and then checks
what a shape cannot say. A rule may only name an object, an action, a field or
an identity that exists. What an edge with a name is made by, and the link that
a rule waits for (`unless_linked`), is a column or a
[note of the engine](../../docs/datamodel/Objects.md#what-the-engine-adds-to-native),
on a row that can have it. Any other key of `native` is the source's own, and no
name of it is known here. Every action of every object but the process has its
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

`schema/evidence.yaml` says what an entry is made of: a root of its own, like that of
the relationship rules. The build holds the lists to it, and checks each name in
them: an action the object does not have, a map in two classes, or a definition
ForensicArtifacts does not have is an error. `python -m SSOT.utils.generator.evidence_pages`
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

The files are pinned under [`sources/`](sources/), and
[the page of the layers](../../docs/datamodel/Layers.md#schema-envelope-7) has the
commit of each.

A refresh is a **bump of the pin** and then `make regen`, never a hand edit
([`docs/DataModel.md`](../../docs/DataModel.md)).

## `spindle/` — how a row gets its guid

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

[`spindle/l1_physical.yaml`](spindle/l1_physical.yaml) is another kind of identity,
that of the evidence: which disk, volume and image an asset of a case is, and which
machine it is of. It is the table of `L1-physical.db`
([what it is for](../../docs/L1-Physical-Registry.md)).

How to change what identifies a row, and why its `version` has to rise with it:
[docs/Spindle-Identity.md](../../docs/Spindle-Identity.md#changing-an-entry-the-change-protocol).

## `stix/` — what a row becomes in STIX

Where each column goes is written on it, in the schema.
[`stix/README.md`](stix/README.md) has what a bundle holds, how its ids are made and
what the export does besides. `stix/conventions.yml` has the little that the build
needs to read a path, and the version of the contract.

## `projection/` — how a row lands in Elasticsearch

Where each column and field goes is written on it, in the schema.
[`projection/README.md`](projection/README.md) has the decisions behind those
homes and the rules the loader follows, and `projection/elasticsearch.yml` the
little that Elasticsearch needs besides: the constants on every document and the
settings of the templates. The build writes the rest, the repo-root
[`elastic/`](../../elastic/README.md) tree, which `byakugan load --setup` applies.

## Regenerating

`make regen` runs every generator in order, after `make setup` (the CAR
submodule, and LinkML at its pinned version: another version writes the types
another way). The four that write from the schema and its lists can be run
alone, from the repo root:

```sh
python -m SSOT.utils.generator.build                 # what the schema generates
python -m SSOT.utils.generator.model_pages           # the pages of the layers, the rows, the annotations and the evidence registry
python -m SSOT.utils.generator.relationship_pages    # the pages of the relationships and of MITRE's models
python -m SSOT.utils.generator.evidence_pages        # the pages of the evidence, the parsers and the maps
```

Each takes `--check`, which writes nothing and fails when a file differs. `make drift`
runs every such check. The Go inputs, `ir.json`, the source manifests and the Sigma
field map are made by the other steps of `make regen`.
