# The layers of the model

<!-- Made by python -m SSOT.utils.generator.model_pages. Do not edit: the next run writes over it. -->

What each part of the model is for. A value goes through four layers on its way from the evidence to a row: a parser writes it, in a record of one class of evidence, and a map puts it in a column. Two more layers act on that, one is around them all, and the rows go out to Elasticsearch and to STIX.

```mermaid
flowchart LR
  subgraph schema_envelope["Schema envelope (7)"]
    direction LR
    artefact_class["Artefact class (1)"]
    parser_profile["Parser profile (2)"]
    model_mapping["Model mapping (3)"]
    object_model["Object model (4)"]
    identity_rules["Identity rules (5)"]
    enrichment_rules["Enrichment rules (6)"]
    projection["Projection"]
    artefact_class --> model_mapping
    parser_profile --> artefact_class
    model_mapping --> object_model
    identity_rules -.-> model_mapping
    identity_rules -.-> object_model
    enrichment_rules -.-> object_model
    object_model --> projection
  end
```

Every file of the model is in one layer, and [`SSOT/model/layers.yaml`](../../SSOT/model/layers.yaml) names the layers. What is in a layer refers to that layer, or to one that its arrows lead to, and the projection to the rows it is made from. The rows refer to nothing else: they know nothing of the parsers. The build holds the model to this.

## Artefact class (1)

What a kind of evidence is, whichever parser reads it, and what it shows. Prefetch is prefetch, whoever takes it apart.

| What it has | How many | What one is |
| --- | --- | --- |
| `PromotedObject` | 3 | An object of ATT&CK's that the model has no rows of. |
| `ArtefactClass` | 31 | One kind of evidence, whichever parser reads it. |
| `Citation` | 40 | A definition in ForensicArtifacts. |
| `Evidence` | 78 | One thing an artefact shows, by one mechanism. |
| `EvidenceRule` | 29 | What a class must show, may show, or what may not be read from it. |
| `Platform` | 37 | A system. A new one comes in with the first class that has a parser or is collected. |
| `TimeSemantics` | 2 | What the time of a row says about when the action happened. |

Written in [`SSOT/model/schema/classes.yml`](../../SSOT/model/schema/classes.yml), [`SSOT/model/schema/evidence.yaml`](../../SSOT/model/schema/evidence.yaml) and [`SSOT/model/schema/evidence_rules.yml`](../../SSOT/model/schema/evidence_rules.yml). More on it: [`docs/ingest-sources/Artefact-Classes.md`](../ingest-sources/Artefact-Classes.md).

## Parser profile (2)

What one parser writes, down to the fields of a record. Many parsers can read one class of evidence.

| What it has | How many | What one is |
| --- | --- | --- |
| `ParserProfile` | 21 | What one parser writes. |
| `RecordField` | 227 | A field of the record a parser writes. |
| `TypedField` | 47 | The kind of a field. |

Written in [`SSOT/model/schema/profiles.yml`](../../SSOT/model/schema/profiles.yml). More on it: [`docs/ingest-sources/Parser-Profiles.md`](../ingest-sources/Parser-Profiles.md).

## Model mapping (3)

What becomes of a record, which is a row and what goes into its columns. The maps are logic, so they are written in Go. The schema has which files each of them reads.

| What it has | How many | What one is |
| --- | --- | --- |
| `ParserMap` | 49 | What one map reads of a parser. |
| `UnreadFile` | 14 | A file that is known and that no map reads. |

Written in [`go/internal/authoring`](../../go/internal/authoring). More on it: [`docs/ingest-sources/Model-Mapping.md`](../ingest-sources/Model-Mapping.md).

## Object model (4)

The rows. An object is what happened to one thing, a relationship is what one thing did to another, and a node is a thing that no row of an object is about. Every value in them is written in one way.

The 13 objects, with 218 fields and 73 actions:

| Object | Fields | Actions | What it is |
| --- | --- | --- | --- |
| [authentication](Objects.md#authentication) | 19 | 3 | An authentication event occurs whenever a user or process attempts to access a privileged system resource. Examples include logging into a system, or elevating privilege. |
| [driver](Objects.md#driver) | 11 | 3 | A driver is software that runs in the operating system kernel. Drivers are generally used to allow a computer to communicate with hardware devices but have access to important kernel resources. |
| [email](Objects.md#email) | 21 | 5 | Email events are at the mail server level. |
| [file](Objects.md#file) | 26 | 10 | A resource for storing information available to a computer program. |
| [flow](Objects.md#flow) | 27 | 6 | A sequence of packets from a source computer to a destination, which may be another host, a multicast group, or a broadcast domain. This may be captured at network or host level. |
| [http](Objects.md#http) | 17 | 4 | HTTP events represents requests made over the network via the HTTP protocol. |
| [module](Objects.md#module) | 13 | 4 | Modules correspond to executable (and potentially non-executable) content, and are loaded as a contiguous region of memory into the address space of a process. Each process will have the main image loaded as a module and shared libraries (DLLs in Windows) and their dependencies. |
| [process](Objects.md#process) | 28 | 6 | A process is a running program on a computer. |
| [registry](Objects.md#registry) | 11 | 8 | The registry is a system-defined database in which applications and system components store and retrieve configuration data. The data stored in the registry varies according to the version of Microsoft Windows. Applications use the registry API to retrieve, modify, or delete registry data. |
| [service](Objects.md#service) | 10 | 9 | Services, or a service application, can be started automatically at system boot, by a user through the services control panel applet, or by an application that uses service functions. Services can execute even when no user is logged into the system. |
| [socket](Objects.md#socket) | 10 | 3 | Socket events are low-level events that may or may not result in a flow. Socket listenining events in particular can be helpful in detecting malicious activity. |
| [thread](Objects.md#thread) | 15 | 4 | A thread of execution is the smallest sequence of programmed instructions that can be managed independently by a scheduler, which is typically part of the operating system. A thread is typically a component of a process. Multiple threads can exist within the same process and share resources such as memory, while different processes do not share these resources. The threads of a process share executable code instructions and context, such as the values of variables at any given moment. |
| [user_session](Objects.md#user_session) | 10 | 8 | User sessions are the user activities undertaken on the computer in the course of conducting standard user actions. |

And what is not an object:

| Row | Columns | What it is |
| --- | --- | --- |
| `CarRow` | 11 | A CAR row: one event of one object. Every object's class extends this one. |
| `NativeNotes` | 29 | What the engine adds to the `native` of a row, beside the source's own fields. Each is a note of something it worked out and the model has no column for. |
| `CarDbRow` | 13 | The start of a row in an object's table of a car.db: its key, then its header, in stored order. |
| `CarDbImageContext` | 3 | What a plugin gave that has no place in the model, such as the image's version. The producer keeps it beside the events, and the engine does not read it. |
| `Relationship` | 14 | One edge of a source's relationship timeline: what one thing did to another, when, and how that is known. Each end is a row of an object, an inferred node or a content node, named by its guid. |
| `InferredNode` | 11 | A thing no record shows directly, but that other records refer to: a parent process whose creation was not logged, for example. It is never written as a row of an object. |
| `ContentNode` | 8 | The same content wherever it is seen: bytes known by their hash, an account known by its SID. It is not tied to one host. |

Written in [`SSOT/model/car/`](../../SSOT/model/car/), [`SSOT/model/relationships/rows.yaml`](../../SSOT/model/relationships/rows.yaml) and [`SSOT/model/relationships/vocabulary.yaml`](../../SSOT/model/relationships/vocabulary.yaml). More on it: [`docs/datamodel/Objects.md`](Objects.md) and [`docs/DataModel.md`](../DataModel.md).

## Identity rules (5)

What identifies a row that comes without an id, what every id is made under, the one name of each account that every Windows has, and what the disks and the machines of a case are known by.

| What it has | How many | What one is |
| --- | --- | --- |
| `RowIdentity` | 28 | What identifies the rows of one map. |
| `KeyField` | 72 | One value of a key. |
| `ExternalForm` | 29 | The form of an id that a sensor or a tool gave its own record. |
| `SampleValue` | 132 | One value of a sample. |
| `IdNamespace` | 5 | What ids of one kind are made under. |
| `WellKnownAccount` | 16 | One account or group every Windows has. |

And the rows of a file that each case has:

| Row | Columns | What it is |
| --- | --- | --- |
| `EvidenceSpindle` | 10 | One asset of a case, which is a disk, a volume, an image or a file. It says what the asset is by the ids that a disk and a machine have of their own, whatever a tool called them. |

Written in [`SSOT/model/spindle/`](../../SSOT/model/spindle/). More on it: [`docs/Spindle-Identity.md`](../Spindle-Identity.md) and [`docs/L1-Physical-Registry.md`](../L1-Physical-Registry.md).

## Enrichment rules (6)

What the engine adds to the rows of one source. Which of them are the same event, what a row takes from the process or the connection it belongs to, and which rows are linked, how and how surely.

| What it has | How many | What one is |
| --- | --- | --- |
| `FromParent` | 3 | One column of the parent, and the column of the child it fills. |
| `FromFlow` | 2 | One column of a request or a file, and the column of its connection that fills it. |
| `StrongIdentity` | 6 | A value that identifies one thing beyond doubt. |
| `AuthoritySource` | 11 | One place an identity can be read. |
| `ActorRule` | 3 | An edge from the account that acted to the row, or to the account it acted on. |
| `LinkRule` | 2 | An edge between two rows that share an identity. |
| `ReconstructRule` | 5 | An edge to a thing that a row refers to and no row is. The thing becomes an inferred node. |
| `NodeProperty` | 11 | One column of the inferred node, and where the row says it. |
| `SpokeVerbs` | 12 | The verbs of one object's rows. |
| `ActionVerb` | 67 | The verb of one action. |
| `EdgeVerb` | 7 | The verb of one of the edges the engine has a name for. |
| `EdgeFacts` | 9 | The facts one edge carries. |
| `EdgeFact` | 17 | One fact of an edge. |

Written in [`SSOT/model/relationships/cascade_relationships.yml`](../../SSOT/model/relationships/cascade_relationships.yml), [`SSOT/model/relationships/relationships.yml`](../../SSOT/model/relationships/relationships.yml) and [`SSOT/model/relationships/rules.yaml`](../../SSOT/model/relationships/rules.yaml). More on it: [`docs/datamodel/Relationships.md`](Relationships.md) and [`docs/CAR-Relations.md`](../CAR-Relations.md).

## Schema envelope (7)

Which version of the model this is, and which version of each source it was made from.

The schema is that of release 0.4.3. A generated file says in its first lines what made it, and from what.

The model was made from these, each at one commit:

| Source | Commit | Here as |
| --- | --- | --- |
| [mitre-attack/car](https://github.com/mitre-attack/car) | `1b922fe1527d956e222a99473472e594f10f610b` | [`SSOT/model/sources/car/`](../../SSOT/model/sources/car/) |
| [oasis-open/cti-stix2-json-schemas](https://github.com/oasis-open/cti-stix2-json-schemas) | `9af1db41b7b86c06324f899649ae83480134f66e` | [`SSOT/model/schema/vendor/oasis/`](../../SSOT/model/schema/vendor/oasis/) |
| [mitre-attack/attack-datasources](https://github.com/mitre-attack/attack-datasources) | `5d50f731de441eb09078623a2c29cc3420a01949` | [`SSOT/model/sources/attack-datasources/attack_data_sources_objects.yaml`](../../SSOT/model/sources/attack-datasources/attack_data_sources_objects.yaml) |
| [ForensicArtifacts/artifacts](https://github.com/ForensicArtifacts/artifacts) | `72726309f0cf8232d633c27e26dc1c0348709351` | [`SSOT/model/sources/forensicartifacts/`](../../SSOT/model/sources/forensicartifacts/) |
| [EricZimmerman/GuidMapping](https://github.com/EricZimmerman/GuidMapping) | `96ce8e635847532b405a4ddd6d669538e7890dc6` | [`SSOT/model/sources/wellknown_guid_nodes.json`](../../SSOT/model/sources/wellknown_guid_nodes.json) |
| [marlersoft/win32json](https://github.com/marlersoft/win32json) | `071df4995290b72320010ecfc2fca51946b5c6b4` | [`SSOT/model/sources/wellknown_guid_nodes.json`](../../SSOT/model/sources/wellknown_guid_nodes.json) |

Written in [`SSOT/model/byakugan.yaml`](../../SSOT/model/byakugan.yaml), [`SSOT/model/schema/vendor/`](../../SSOT/model/schema/vendor/) and [`SSOT/model/sources/`](../../SSOT/model/sources/). More on it: [`docs/authoritative-sources/Superset.md`](../authoritative-sources/Superset.md) and [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md).

## Projection

What a row becomes in Elasticsearch and in STIX. Where a value goes is written on its field, as an annotation with the target's prefix. Here is what a target needs besides, and the one class that is only for a target, the row of the lookup index.

What goes out has a version of its own, because others read it:

| To | Version | In the words of |
| --- | --- | --- |
| Elasticsearch | 4 | ECS 8.11.0 |
| STIX | 9 | STIX 2.1 |

Written in [`SSOT/model/projection/`](../../SSOT/model/projection/), [`SSOT/model/relationships/lookup.yaml`](../../SSOT/model/relationships/lookup.yaml), [`SSOT/model/schema/extensions/`](../../SSOT/model/schema/extensions/) and [`SSOT/model/stix/`](../../SSOT/model/stix/). More on it: [`SSOT/model/projection/README.md`](../../SSOT/model/projection/README.md) and [`SSOT/model/stix/README.md`](../../SSOT/model/stix/README.md).
