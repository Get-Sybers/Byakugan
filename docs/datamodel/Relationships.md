# Relationships

<!-- Made by python -m SSOT.utils.generator.relationship_pages. Do not edit: the next run writes over it. -->

Every relationship that Byakugan can write. The rules are written in `SSOT/model/relationships/` (`cascade_relationships.yml` and `relationships.yml`), and the reasoning is in [CAR-Relations.md](../CAR-Relations.md).

- **In ATT&CK** says whether ATT&CK's data sources have this relationship between these two things. When they do not, the verb is still one of ATT&CK's, and the two ends say more than its data elements do.
- **Facts** are what the relationship carries that is a fact of neither end, with the column or the key of the native record it is read from.

## From a process to a row it owns

A row that says which process it belongs to has a relationship from that process. What the row says happened decides the verb.

| Object | Action | Verb | In ATT&CK | Facts |
| --- | --- | --- | --- | --- |
| authentication | success | requested | | |
| authentication | failure | requested | | |
| authentication | error | requested | | |
| driver | load | loaded | yes | `base_address` |
| driver | metadata | retrieved information about | | |
| driver | unload | unloaded | yes | |
| email | deliver | created | | |
| email | block | stopped | | |
| email | redirect | modified | | |
| email | quarantine | locked | | |
| email | delete | deleted | | |
| file | access | accessed | yes | `access_level` (`native.GrantedAccess`), `handle_value` (`native.HandleValue`) |
| file | acl_modify | modified | yes | `previous_acl` (`native.OldSd`), `new_acl` (`native.NewSd`) |
| file | content | retrieved information about | yes | |
| file | create | created | yes | |
| file | delete | deleted | yes | |
| file | metadata | retrieved information about | yes | |
| file | modify | modified | yes | |
| file | read | accessed | yes | |
| file | timestomp | modified | yes | `previous_creation_time` |
| file | write | modified | yes | |
| flow | content | connected to | yes | |
| flow | create | connected to | yes | |
| flow | end | connected to | yes | |
| flow | flow | connected to | yes | |
| flow | message | connected to | yes | |
| flow | start | connected to | yes | |
| http | get | created | | |
| http | post | created | | |
| http | put | created | | |
| http | tunnel | connected to | | |
| module | content | retrieved information about | yes | |
| module | load | loaded | yes | `base_address`, `tid` |
| module | metadata | retrieved information about | yes | |
| module | unload | unloaded | | |
| registry | access | accessed | yes | |
| registry | add | created | yes | |
| registry | create | created | yes | |
| registry | delete | deleted | yes | |
| registry | key_edit | modified | yes | `new_content` |
| registry | modify | modified | yes | |
| registry | remove | deleted | yes | |
| registry | value_edit | modified | yes | `new_content` |
| service | access | accessed | | |
| service | create | created | | |
| service | delete | deleted | | |
| service | enumerate | listed | yes | |
| service | metadata | retrieved information about | yes | |
| service | modify | modified | yes | |
| service | pause | modified | yes | |
| service | start | started | | |
| service | stop | stopped | | |
| socket | bind | bound to | yes | |
| socket | listen | listened on | yes | |
| socket | close | terminated | | |
| thread | create | created | yes | |
| thread | suspend | accessed | | |
| thread | terminate | terminated | | |
| thread | remote_create | created | yes | |
| user_session | create | created | | |
| user_session | lock | locked | | |
| user_session | login | created | | |
| user_session | logout | terminated | | |
| user_session | metadata | retrieved information about | | |
| user_session | reconnect | created | | |
| user_session | terminate | terminated | | |
| user_session | unlock | unlocked | | |

## Those that have a name

| Name | From | Verb | To | In ATT&CK | Made from | By | Facts |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `parent_process` | process | created | process | yes | process/create | `parent_guid` | |
| `process_access` | process | accessed | process | yes | process/access | `target_guid` | `access_level` (`access_level`, `native.GrantedAccess`), `call_trace` (`call_trace`, `native.CallTrace`), `target_address` |
| `thread_injection` | process | accessed | process | yes | thread | `native.target_process_guid` | `start_address` (`start_address`, `native.StartAddress`), `start_function` (`start_function`, `native.StartFunction`), `start_module` (`start_module`, `native.StartModule`), `new_thread_id` (`tgt_tid`, `native.NewThreadId`) |
| `file_executed` | process | executed | file | | file | `native.executed_as_process_guid` | |
| `auth_session` | authentication | created | user_session | | authentication | `native.target_session_guid`, `native.subject_session_guid` | |
| `flow_contains` | flow | contained | http | yes | http | `native.flow_guid` | |
| `flow_contains` | flow | contained | file | | file | `native.flow_guid` | |
| `process_modify` | process | modified | process | yes | process/modify | `native.modifier_process_guid` | |

Of the actions of a process, access, create and modify make one of these, and execute, metadata and terminate make none. The reasons are in [the register of gaps](../research/relationship-model-gaps.md): no record names what ended a process, for example.

## Between two rows that share an identity

| Rule | From | Verb | To | In ATT&CK | Identity | Found by | How sure | Tied by |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `process_image_content` | process | executed | file | | hash | `shared_hash` | definitive | of several, the one whose `file_path` is the `image_path` of the first |
| `http_file_transfer` | http | contained | file | | guid | `shared_fuid` | definitive | `native.resp_fuids` of the first has `guid` of the second |

## From an account

An account is known by its SID. It is a node of its own, the same in every case.

| Rule | Rows | Verb | To | In ATT&CK | The account is in | The other account is in | Found by | How sure |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `user_created_process` | process/create | created | process | yes | `sid`, `uid` | | `actor_sid` | definitive |
| `user_created_session` | user_session/login | created | user_session | yes | `uid` | | `actor_sid` | definitive |
| `auth_subject_target` | authentication | attempted to authenticate | user_account | | `uid` | `target_uid` | `actor_sid` | definitive |

## With something that no record shows

When a row refers to a thing that no record shows, Byakugan writes a node for it, and the relationship with it. How sure that is, is always `inferred`.

| Rule | Rows | From | Verb | To | In ATT&CK | Missing end | It is known by | Found by | Unless there is | What is known of it |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `owning_process` | any that a process owns | process | that of the row | the row | | from | the guid in `owning_guid_native` | `native_guid` | `owning_guid` | `pid` (`owning_pid`), `image_path` (`image_path`) |
| `owning_process_memory` | any that a process owns | process | that of the row | the row | | from | the offset in `owning_offset` | `memory_offset` | `owning_guid` | `pid` (`owning_pid`) |
| `parent_process` | process/create | process | created | process | yes | from | the guid in `native.ParentProcessGuid` | `native_guid` | `parent_guid` | `pid` (`ppid`), `image_path` (`parent_image_path`), `exe` (`parent_exe`), `command_line` (`parent_command_line`) |
| `injection_target` | thread | process | accessed | process | yes | to | the guid in `native.TargetProcessGuid` | `native_guid` | `native.target_process_guid` | `pid` (`tgt_pid`) |
| `auth_session_target` | authentication/success | authentication | created | user_session | | to | the luid in `native.TargetLogonId` | `luid` | `native.target_session_guid` | `login_id` (`native.TargetLogonId`), `user` (`target_user`), `uid` (`target_uid`) |

## The identities

What two rows have to share, or what a row says of the other end. One of an `instance` is of one thing on one host. One of `content` is the same wherever it is seen, and is a node of its own.

| Identity | Of | Read from | A value matches | Compared in | Written as | The node | And what is known of it |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `file_offset` | instance | | | | `file-{hex}` | | |
| `guid` | instance | | | | | | |
| `hash` | content | `sha256_hash`, `sha1_hash`, `md5_hash` | `^[0-9A-Fa-f]{64}$`, `^[0-9A-Fa-f]{40}$`, `^[0-9A-Fa-f]{32}$` | lower case | | `file_content` | `file_path`, `image_path`, `module_path`, `file_name`, `signer` |
| `luid` | instance | | `(?i)^0x(?!0$\|3e4$\|3e5$\|3e7$)[0-9a-f]+$` | lower case | `user_session-{value}` | | |
| `offset` | instance | | | | `proc-{hex}` | | |
| `sid` | content | `sid`, `uid`, `owner_uid`, `target_uid` | `^S-1-5-21-\d+-\d+-\d+-\d+$`, `^S-1-12-1-\d+-\d+-\d+-\d+$` | upper case | | `user_account` | `user`, `hostname` |

Who says so matters. A source is one of these:

- `issuer`: It mints or owns the value.
- `computed`: The value is worked out from the content itself.
- `recorded`: The system wrote the value when the event happened.
- `observed`: The value was read live from memory.
- `mapping`: A table that ties the value to another.

| Identity | Source | It is | What it has |
| --- | --- | --- | --- |
| `hash` | the bytes themselves | computed | hashes computed from content (disk image / zeek files.log) |
| `hash` | sensor at event time | recorded | Sysmon-computed hashes (EID 1/6/7/11/15/23) |
| `hash` | Amcache / PE metadata | recorded | recorded SHA-1 / header hashes — may lag the bytes |
| `luid` | LSA logon-session table | observed | the live LUIDs (memory windows.anamnesis.sessions) |
| `luid` | Security event log | recorded | TargetLogonId / SubjectLogonId (4624/4634/4647/4672) |
| `sid` | Active Directory (ntds.dit) | issuer | domain account SIDs |
| `sid` | SAM hive | issuer | local account SIDs (machine SID + RID) |
| `sid` | Security event log | recorded | Subject/Target SIDs (4624/4688/4907/4720-family) |
| `sid` | process token | observed | the token's user and group SIDs (memory) |
| `sid` | NTFS $Secure / owner | recorded | owner SIDs (file owner_uid) |
| `sid` | registry ProfileList | mapping | SID -> profile path (SOFTWARE hive) |
