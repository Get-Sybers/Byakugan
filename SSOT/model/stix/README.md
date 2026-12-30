# `SSOT/model/stix/` — CAR in STIX 2.1

How the rows the engine writes become a STIX 2.1 bundle. A bundle is made from a
built tree and from nothing else: the rows of the objects (`car_<object>.jsonl`),
the relationships (`car_relationships.jsonl`), the nodes no record shows
(`car_inferred.jsonl`), and what the engine works out from the same rows, which
is the content they share and the analytics they match. Exporting the same tree
again gives the same bundle, byte for byte. OpenCTI, or any other tool that reads
STIX, is somewhere to send a bundle. The tree stays the truth.

## Where each part is written

| part | where |
| --- | --- |
| where a column goes | on the column, in the schema: `stix_path` and the other `stix_` annotations. [Annotations.md](../../../docs/datamodel/Annotations.md) lists them |
| what a row becomes, and what its relationships end on | on the class, in the schema: `stix_type`, `stix_relationship_end` |
| what a reference leads to, the order of an observation's objects, and the version of the contract | [`conventions.yml`](conventions.yml) |
| the properties and types that are ours | the schema of the extension, [`dxdfir-evidence.schema.json`](../schema/extensions/dxdfir-evidence.schema.json) |
| how a value is written, in a row and in STIX | on its type or on the words of its closed set, in the schema: [`car/types.yaml`](../car/types.yaml) |
| the namespaces that ids are made under | [`spindle/namespaces.yml`](../spindle/namespaces.yml) |
| what each version of the contract changed, and why | [`changelog/`](changelog) |

`python -m SSOT.utils.generator.build` checks every path against OASIS's own
schemas, and writes what the two tools use into [`stix/`](../../../stix/README.md),
at the root of the repository: the projection that the exporter
(`SSOT/utils/stix_export/stix.py`) makes objects by, and the schemas that a
bundle is held to.

### How a path is written

The way the patterns of STIX name a property, with one addition of ours: a
column's name in brackets.

| path | the property |
| --- | --- |
| `process:command_line` | of the object that the row is about |
| `process:image_ref.hashes.MD5` | of an object that one refers to |
| `process[owning_guid]:pid` | of another object of the observation: the one that this column names |
| `process:creator_user_ref[uid].account_login` | of an object that the column in brackets names, and not the one the path is on |
| `network-traffic:protocols[0]` | in the first place of a list |
| `email-message:to_refs[*].value` | of an object for each value of the column |

The column in brackets is also what the observation says of that object
(`x_car_roles`). A value goes there as the standard has it, which may be another way
than the row's: a hive in full (`stix_value`). A value that the property cannot hold
is not put there, such as a word that is not in the standard's closed set, or an
address that is not one. It stays on the observation, under `x_car_fields`, as does
every column that is `stix_native`, and every value whose object the row does not say
enough to make. Nothing a row says is dropped.

## What a bundle holds

| STIX object | one for each |
| --- | --- |
| `process`, `file`, `directory`, `windows-registry-key`, `network-traffic`, `user-account`, `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr`, `email-message`, `x-car-thread` | thing that the rows are about or name. Several rows about one thing fill one object |
| `x-car-record` | row that does not say which object it is about, or not what the standard asks of that object: a connection of which no end is known, a key without a name |
| `file` with nothing but hashes, `user-account` with a real SID | content, or account, that is the same wherever it is seen |
| `observed-data` | row with an identity and a time |
| `relationship` | row of the relationship timeline, declared or derived |
| `x-car-inferred-node` | thing that no record shows, and that others refer to |
| `indicator`, and `relationship` (`indicates`) | runnable CAR analytic that matched, and technique it covers |
| `sighting` | match of an analytic |
| `identity` | producer, and host where an analytic matched |
| `extension-definition` | bundle: the extension's own |

The objects are in a fixed order: the producer, the extension, the hosts, the things
by type, the observations by time, the inferred nodes, the relationships by time, the
indicators, the sightings. An `attack-pattern` is never in a bundle: a
relationship names it by MITRE's own id, looked up in the pinned ATT&CK index, and
an id that MITRE has revoked is followed to its successor. Nor are the four TLP
markings.

Where the standard has an extension for something, that is its place: a request is
`network-traffic` with `http-request-ext`, a socket has `socket-ext`, and a service
is a `process` with `windows-service-ext`, because STIX has no object for one.

### An observation

- It refers to every object the row names, the content it shares with others, and
  each relationship whose two ends it has. So it is always one connected graph.
- An authentication and a logon session are events and not things: a relationship
  with one ends on its observation. With any other object, on the object.
- The columns of a row that say which process did something fill the object of that
  process only when the engine found its own row (`owning_guid`). Otherwise they
  stay on the observation, and the process is an inferred node.
- What two rows say of one object is added up. A property that is set is never
  overwritten, lists are joined, and a value that disagrees is kept under
  `x_car_conflicts`.
- A row whose time cannot be read has its objects and no observation: a time is
  never made up (`observations_skipped_no_timestamp`). A row without a guid has
  only the objects that something else identifies, because an id is never made from
  a row's place in a file (`observations_skipped_no_identity`).
- `x_car_native` is the row's `native` as it is, with what the engine noted there of
  the links it made. It says where something came from. No object and no
  relationship is made from it.

### Relationships

`relationship_type` is the verb of the edge, one of ATT&CK's, in small letters with
hyphens. Two labels say its class and its method (`car:declared`,
`car:native_guid`), and `confidence` how sure it is: 100 for `definitive`, 50 for
`heuristic`, 20 for `inferred`. The facts of the edge itself, such as the access of a
handle, are in `x_car_properties`. An end that no row backs, and an edge without a
verb, is counted and left out (`relationships_unresolved`,
`relationships_unmapped`). The verbs that say nothing (`related-to`,
`duplicate-of`, `derived-from`) are never used.
[This page](../../../docs/datamodel/Relationships.md) has every edge there can be.

An object also refers to others by the properties the standard has for it:
`parent_ref`, `image_ref`, `parent_directory_ref`, `src_ref` and so on. The guids in
`x_car_corroborated_by` and `x_car_event_id` say where something came from. They are
data, not references.

### What no record shows

A relationship may end on a thing that was not recorded, or whose record is gone. That
is an `x-car-inferred-node`: it says so (`x_car_inferred: true`,
`x_car_asserted: false`, `confidence: 20`), what type it would have been
(`x_car_would_be`), what the records that refer to it say about it, and which
observations those are. It is never made into the object it would have been, and no
observation refers to it.

### Matches of an analytic

The rows are read through the runnable analytics of MITRE CAR. Each one that matched
has an `indicator` (`pattern_type: car`, its pseudocode the pattern), an `indicates`
relationship to each technique it covers, and a `sighting` for each match: of the
indicator, on the host, with the row's observation when it has one. An analytic that
did not match is not in the bundle. An analytic that is retired is sent once more as
`revoked: true`, for one version of the contract.

## Ids

| object | its id is made from | the same |
| --- | --- | --- |
| `file` with nothing but hashes | one hash: the first there is of MD5, SHA-1, SHA-256, SHA-512 | everywhere, for everybody |
| `user-account` with a real SID | the SID (`S-1-5-21-…`, `S-1-12-1-…`). Its name is in `display_name`, because `account_login` would count in the id | everywhere, for everybody |
| `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `email-addr` | the value | everywhere, for everybody |
| `indicator`, `indicates` | the analytic, and the technique | in every bundle of Byakugan |
| `process` | host, guid of the process | in one case |
| `process` of a service | host, name of the service | in one case |
| `file` | host, and its path, or its name if it has no path. One known by its hashes alone: the guid of its row, or of the process it is the program of | in one case |
| `directory` | host, path | in one case |
| `windows-registry-key` | host, key | in one case |
| `user-account` | host, and its id, or its name if it has no id | in one case |
| `network-traffic`, `email-message`, `x-car-thread`, `x-car-record`, and a key or a service without a name | host, guid of the row, and the object where several have the type | in one case |
| `observed-data` | host, object, guid, action, time, `target_guid`, `access_level`: what makes two rows the same event | in one case |
| `relationship` | class, verb, both ends, time, method | in one case |
| `x-car-inferred-node` | host, `node_id` | in one case |
| `sighting` | analytic, guid, time, clause | in one case |
| `identity` of a host | host | in one case |
| `extension-definition` | its name | everywhere, for everybody |

All are UUIDv5. The first three rows are what the standard prescribes (section 2.9),
under its namespace and from its canonical JSON, so another tool makes the same id for
the same content. Such an object has nothing of ours on it, because an extension would
count in its id. Paths, names and signers are on the objects of the case, which refer to
it (`x_car_content_ref`).

A case has a namespace of its own, `uuid5(CAR_NS, "case|<case>")`. The case is named
with `--case`, or is the name of the tree's folder. Exporting it again gives the same
ids, and two cases never share one. The standard asks for something else here: a
random id for a process, an observation or a relationship, and one made from the
properties for a directory, a key, a connection or an e-mail. Those would make a new
object at each export, or one object of the same path on two hosts.

A row's own guid is not the id of a STIX object. It is in `x_car_event_id`.

`created` and `modified` are the time of the evidence. Where there is none, they are the
latest time in the tree, or what `--as-of` says, never the time of the export. An
indicator's `modified` is that of the pinned analytics or of the pinned ATT&CK index,
whichever is later.

## The two extensions

Everything that is not the standard's is declared by one of two extension definitions
(section 7.3):

- **`dxdfir-evidence`** is the export's, and in every bundle of a tree. Its schema has the
  closed list of the `x_car_` properties (47) and our three types: `x-car-thread` and
  `x-car-record`, which are things seen, and `x-car-inferred-node`, which is not. An object
  with such a property has an entry in its `extensions`.
- **`dxdfir`** is the exchange's, for detections: `detection_id`, `severity`, `case_id`
  and others, on indicators, sightings and relationships. Its schema is
  [`dxdfir-extension.schema.json`](../../utils/stix_export/exchange/extension/dxdfir-extension.schema.json),
  and [docs/STIX-Exchange.md](../../../docs/STIX-Exchange.md) describes it.

A bundle keeps the addresses in them for good, so each names a **release** that has the
file, never a branch, where files move ([v8](changelog/v8.md)). When a file changes, its
address names the next release. `tests/test_published_addresses.py` holds every address to
its file. The ids of the two never change.

## Markings

How far a bundle may be passed on is a property of the case, not of the evidence, so it is
a setting of the exchange: `tlp: white|green|amber|red|none`, `amber` unless set
(`BYAKUGAN_STIX_TLP`, `--tlp`). The marking is on observations, relationships and the
objects that are not things seen. It is a reference to one of the four TLP markings of the
standard. A marking of somebody else, on content that was merged in, is counted and never
refused.

## What an object is held to

The schemas in [`stix/schemas/`](../../../stix/README.md) are made from the model. An
object conforms to what the model says of it: where the model says how a value is
written, the property has that form, and the standard's own extensions hold what the
columns put in them and nothing else. For the rest it conforms to OASIS's schemas, as
they are published. The two never part: the build asks OASIS's schemas about each
property, its words and its examples before it writes ours. Where a file of OASIS's is
not what the text of the standard says, ours follows the text, and the change log names
the place ([v9](changelog/v9.md#what-an-object-is-held-to)).

`tests/test_schema_wire.py` holds the export to them: whole trees of the test sources,
and a row with each field on its own.

## Making and checking a bundle

```sh
byakugan build --in <src> --out <dir> --derive --stix          # with the build of a tree
python -m SSOT.utils.stix_export.stix export <car-dir> [--out FILE] [--case ID] [--as-of ISO]
python -m SSOT.utils.stix_validator.wirecheck <bundle> [--strict]
```

The check reports everything that is wrong, and drops nothing for being unknown.
`--strict` makes it fail when there is anything.

## Changing it

1. Change the annotation in the schema, and run `make regen`. A field that is added to an
   object needs a home, or `stix_native`: the build fails without one.
2. If an id is made from something else now, or something goes to another place, raise
   `contract.version`, the version of the extension's schema and
   `EVIDENCE_EXTENSION_MODIFIED`, and write `changelog/v<N>.md`. The schema's `$id` and
   `EVIDENCE_EXTENSION_DOC_URL` name the release that will have them, and that file.
   Consumers keep ids.
3. A property of ours that is new goes into the extension's schema first.
