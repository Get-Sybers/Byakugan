# The registry of a case's evidence

<!-- Made by python -m SSOT.utils.generator.model_pages. Do not edit: the next run writes over it. -->

Each case has one, `.L1-physical.db` in its folder. It is a SQLite file with the table `spindle`, and [L1-physical](../L1-Physical-Registry.md) says what it is for, and who writes and reads it.

One asset of a case, which is a disk, a volume, an image or a file. It says what the asset is by the ids that a disk and a machine have of their own, whatever a tool called them.

| Column | What it says | Where its value is from | Records of the asset have it |
| --- | --- | --- | --- |
| `case_id` | The case that the asset is of. Whoever writes the row says which one it is, and nobody works it out. | Whoever registers the asset gives it. | |
| `asset_id` | What the asset is called in the case, and the name of the file with its records. | It is the first of disk_serial, volume_guid, image_sha256 and name that says something. | |
| `host_id` | The id that the operating system gave its machine. It is the MachineGuid of Windows, the machine-id of Linux or the hardware UUID of macOS. | Whoever registers the asset gives it. | where they have none of their own |
| `host_label` | What the machine is called, by whoever wrote the row. One machine has many names, so this is never a key. | Whoever registers the asset gives it. | |
| `disk_serial` | The serial number of the disk. | Whoever registers the asset gives it. | where they have none of their own |
| `volume_guid` | The GUID of the volume. | Whoever registers the asset gives it. | where they have none of their own |
| `image_sha256` | The SHA-256 hash of the image that the disk was acquired as. | Whoever registers the asset gives it. | where they have none of their own |
| `name` | The name of the file that was parsed. It is what an asset without any of the three ids is known by. | Whoever registers the asset gives it. | |
| `registered_at` | When the asset was first registered, in UTC. | It is the time of the first writing, and stays. | |
| `updated_at` | When its row was last written, in UTC. | It is the time of the last writing. | |

Every value is a text. `case_id`, `asset_id`, `registered_at` and `updated_at` are always there, and the others where somebody knows them. A row is found by its `case_id` and `asset_id`. This is version 1 of the table, which the file has as its `user_version`.

The table is written in `SSOT/model/spindle/l1_physical.yaml`.
