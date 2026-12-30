# The annotations

<!-- Made by python -m SSOT.utils.generator.model_pages. Do not edit: the next run writes over it. -->

What the schema says besides what LinkML has a word for is an annotation. One that is for a target has the target's prefix: `ecs_` and `es_` are for Elasticsearch, `stix_` for STIX. This is all of them, and the build fails on any other (`VOCABULARY` in `SSOT/utils/generator/build.py`).

## On a class

| Annotation | What it says |
| --- | --- |
| `car_object` | the object's name on a row (`car_object`) and in file and stream names |
| `car_rows` | for a row that is not an object's: its name in its file's name, `car_<name>.jsonl` |
| `es_data_stream` | the data stream its rows are loaded into |
| `es_dataset` | for a row that is not an object's: its dataset, `car.<short name>` |
| `es_lookup_index` | for the row of a lookup index: the index's name, before its namespace |
| `es_document_id` | how a document's id is made from the row's columns. Every object's rows take the header class's, in which `<object>` is the object's name |
| `es_document_id_note` | why the document id is made that way |
| `car_db_table` | for a table of a car.db that is not an object's: its name |
| `car_notes` | for what the engine adds to a source's own record: the column of the header that the record is in |
| `sqlite_file` | for the row of a SQLite file of its own: the file's name |
| `sqlite_table` | for such a row: the name of its table |
| `sqlite_version` | for such a row: the version of its table, which the file has as its `user_version`. It goes up when anything of the table changes |
| `sqlite_index` | for such a row: the index of its table, by its name, with its columns in brackets |
| `ecs_category` | its `event.category`: one value, or several separated by commas |
| `ecs_outcome_from_field` | the field whose value decides `event.outcome` |
| `ecs_note` | for an object: what decided the homes of its fields |
| `attack_elements` | the data elements of ATT&CK that are the same thing, by their names there, separated by commas. An object without one is not in ATT&CK |
| `stix_type` | the type of STIX object that the thing a row is about becomes. The header class's is what every row becomes besides, the observation of it |
| `stix_relationship_end` | `observed-data`, for an object that is an event and not a thing: its relationships end on the observation |

## On a field or a column

| Annotation | What it says |
| --- | --- |
| `ecs_field` | the ECS field the value goes to |
| `ecs_fallback` | `true`: the value goes to `ecs_field` only when the field that owns it is empty |
| `ecs_also` | ECS fields the value is copied to as well, separated by commas |
| `es_also_type` | on a column of a row that is not an object's: the Elasticsearch type of its copy |
| `ecs_note` | what a reader of the projection has to know about this field |
| `es_native` | `true`: ECS has no home for it, so it is kept under `car.<object>.<field>` |
| `es_type` | the Elasticsearch type of the value where it goes. A field with an `ecs_field` states it when it is not what its range gives: a keyword for text, a long for an integer, a boolean for a truth value. A native field and a column always state it |
| `es_rationale` | why a native field has no ECS home |
| `es_join_key` | `true`: on a column of a lookup index's row, a LOOKUP JOIN matches on where it goes |
| `ecs_separator` | for a text that is a list in ECS: what stands between its parts |
| `ecs_derived_field` | an ECS field that is made of this one's word: of each word's `ecs_value` |
| `stix_path` | where the value goes in STIX, as the object paths of its patterns are written: `process:image_ref.name`. A column in brackets names another object of the observation than the row's own: `process[owning_guid]:pid` |
| `stix_also` | paths the value goes to as well, separated by commas, where no column of their own fills them |
| `stix_fallback` | `true`: the value goes there only when the column that owns the path is empty |
| `stix_else` | where the value goes when the object that `stix_path` leads to cannot be made |
| `stix_native` | `true`: STIX has no property for it, so it is kept on the observation, under `x_car_fields` |
| `stix_skip` | `true`: on a column of a row that is not an object's: it is not in a bundle as such |
| `stamped` | `true`: on a column of the registry of a case's evidence: a record of the asset is given its value, where it has none of its own |
| `noted_on` | on a note of the engine: the objects whose rows can have it, separated by commas. Without it, a row of any object can |

## On an action, or another word of a closed set

| Annotation | What it says |
| --- | --- |
| `ecs_event_type` | the `event.type` of a row with this action: one value, or several separated by commas |
| `ecs_event_outcome` | the `event.outcome` of a row with this action |
| `ecs_value` | what the word is in the `ecs_derived_field` of its column |
| `es_value` | the number the value is stored as in Elasticsearch, beside the word itself |
| `stix_value` | what the word is in STIX, where it is another word there, a number or a truth value |
| `stix_time` | the property of the row's own object that takes the time of a row with this action |
| `attack_elements` | for a kind of content node: as for an object |
| `stix_native` | `true`: STIX has no such word, so a value that is it is kept on the observation |

## On a type

| Annotation | What it says |
| --- | --- |
| `around` | characters that a source may have around a value, which are taken off |
| `letters` | `lower` or `upper`: the case that the letters of a value are in |
| `dash` | what stands in a value where a source has a dash |
| `read_as` | `address`: a value is an IP address, and is written in the short form of one |
| `starts_with` | the closed set that the first part of a value is a word of, where it is one of them |
| `es_type` | the Elasticsearch type of a field with this range, where it is not a keyword |

## On a layer

| Annotation | What it says |
| --- | --- |
| `feeds` | the layer that a value goes to next |
| `acts_on` | the layers that its rules are about, separated by commas |
| `made_from` | for the projection: the layer it is made from |
| `around` | `true`: it is around all the others |
| `written_in` | what else of the layer is written by hand, and has no shape in the schema, separated by commas |
| `read_more` | the pages about it, separated by commas |
