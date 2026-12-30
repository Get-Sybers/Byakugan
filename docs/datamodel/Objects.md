# The rows

<!-- Made by python -m SSOT.utils.generator.model_pages. Do not edit: the next run writes over it. -->

Every row that Byakugan writes, column by column. The rows are written in the schema (`SSOT/model/car/` and `SSOT/model/relationships/rows.yaml`), and this page is made from it.

A place in STIX is written as in STIX's own patterns, and a column in brackets names another object than the one the row is about: [how a path is written](../../SSOT/model/stix/README.md#how-a-path-is-written). What STIX has no place for is kept on the observation of the row, under `x_car_fields`.

## Every row of an object

These columns come first, whatever the object.

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `timestamp` | When the event happened, in UTC. A source's own stamp stays in `native`. | text | `@timestamp` | `observed-data:first_observed`, and `observed-data:last_observed`, `observed-data:created`, `observed-data:modified`, `observed-data:x_car_timestamp` |
| `car_action` | What happened: one action of the object's own vocabulary. | text | `event.action` | `observed-data:x_car_action` |
| `guid` | The row's identity. A sensor's own id where it has one, an id the map renders, or one minted from the fields that identify the record. | text | `event.id` | `observed-data:x_car_event_id` |
| `owning_guid` | The guid of the process that owns this event: the definitive link from a row to its process. | text | `process.entity_id` | `observed-data:x_car_process_entity_id`, and `process[owning_guid]:x_car_entity_id` |
| `volume_guid` | The volume's own identity (`\\?\Volume{GUID}`), lifted from the record: a join key across sources of one disk. | [`volume_id`](#how-a-value-is-written) | `car.volume_guid` | kept on the observation |
| `mac_address` | A hardware MAC address, written in the record or recovered from a version-1 GUID: a join key across devices. | [`mac_address`](#how-a-value-is-written) | `car.mac_address` | kept on the observation |
| `device_serial` | A USB device's serial number, from its device-instance path: the key that ties the records of one physical device together. | [`serial_number`](#how-a-value-is-written) | `car.device_serial` | kept on the observation |
| `link_confidence` | How the row was linked to its owning process: by an identity the source states, or by a rule of thumb. | [`LinkConfidence`](#how-a-value-is-written) | `car.link_confidence`, and `labels.link_confidence` | `observed-data:x_car_link_confidence` |
| `source_artefact` | The map that made the row: which processor's output, of which artefact. | text | `event.provider` | `observed-data:x_car_source_artefact` |
| `source_host` | The host the evidence was taken from. | text | `host.name` | `observed-data:x_car_source_host` |
| `native` | The source record's own fields that the model has no column for, as the source names them. The engine adds its notes to them, under names of its own (`NativeNotes`). | as the source has it | `car.native` | `observed-data:x_car_native` |

## What the engine adds to `native`

`native` is the source's own record, under the names that the source gives its fields. The engine writes there too, under names of its own, what it worked out and no column holds. These are all of them. Every other key is the source's.

| Note | What it says | It is | A row of |
| --- | --- | --- | --- |
| `spindle_key` | What the guid of the row was made from, where the source gave the record no id. It has the object, the version of the identity, and each value by its name, as text. | a record | any object |
| `spindle_scope` | Whether the guid is made from what the record says of itself, or from where it is in its file. | [`IdentityScope`](#how-a-value-is-written) | any object |
| `spindle_ref` | Where the record is in the file it was read from. Every row with a guid that was made has it, whatever the guid was made from. | a record | any object |
| `unconverted` | The values that are not of the kind or the form of their column, by column, as the source wrote them. The column itself is empty. | a record | any object |
| `coalesced_sources` | The artefacts of the rows that were folded into this one because they are the same event, its own first. | a list of texts | any object |
| `coalesced_conflicts` | What a row that was folded into this one said otherwise, by column. Each entry has the value, and the artefact it is from. A key of `native` is under `native.<key>`. | a record | any object |
| `contributions` | How many rows were folded into this one, itself among them. | a whole number | any object |
| `contributed_by` | The rows that were folded into this one, itself among them. Each has its artefact, and its `spindle_ref` if it has one. No more than 64 are kept. | a list of records | any object |
| `target_session_guid` | On a logon that succeeded, the guid of the session it opened. | text | [authentication](#authentication) |
| `target_session_link` | How sure that is. A logon id that every Windows has makes it a rule of thumb. | [`LinkConfidence`](#how-a-value-is-written) | [authentication](#authentication) |
| `subject_session_guid` | On a logon, the guid of the session it was asked from. | text | [authentication](#authentication) |
| `subject_session_link` | How sure that is. A logon id that every Windows has makes it a rule of thumb. | [`LinkConfidence`](#how-a-value-is-written) | [authentication](#authentication) |
| `flow_guid` | On a request or a file that a sensor of the network saw, the guid of the connection it rode on. | text | [http](#http) and [file](#file) |
| `flow_link` | How sure that is. The sensor names the connection, so it is always definitive. | [`LinkConfidence`](#how-a-value-is-written) | [http](#http) and [file](#file) |
| `transfer_start_guid` | On the row that ends a BITS transfer, the guid of the row that started it. | text | any object |
| `transfer_stop_guid` | On the row that starts a BITS transfer, the guid of the row that ended it. | text | any object |
| `transfer_end` | On the row that starts a BITS transfer, when the transfer ended. | text | any object |
| `transfer_link` | How sure it is that the two rows are of one transfer. Both name the transfer, so it is always definitive. | [`LinkConfidence`](#how-a-value-is-written) | any object |
| `server_cert_subject` | On a TLS connection, the subject of the first certificate of its chain that a sensor saw. | text | [flow](#flow) |
| `executed_as_process_guid` | On a file, the guid of the process that ran exactly this path on the same machine. It is the first of them where there are several. | text | [file](#file) |
| `executed_as_process_link` | How sure that is. A path that is the same is a rule of thumb. | [`LinkConfidence`](#how-a-value-is-written) | [file](#file) |
| `executed_as_process_count` | How many processes ran this path, where there is more than one. | a whole number | [file](#file) |
| `session_login_guid` | On a logout or a disconnect, the guid of the login that it closes. | text | [user_session](#user_session) |
| `session_logout_guid` | On a login, the guid of the logout or the disconnect that closed it. | text | [user_session](#user_session) |
| `session_end` | On a login, when the session ended. The model has no column for the end of a session. | text | [user_session](#user_session) |
| `target_process_guid` | On a thread that one process started in another, the guid of that other process. | text | [thread](#thread) |
| `target_process_link` | How sure that is. The source names the process, so it is always definitive. | [`LinkConfidence`](#how-a-value-is-written) | [thread](#thread) |
| `modifier_process_guid` | On a process that was tampered with, the guid of the process that did it. The engine reads it, to make the edge between the two. Whoever makes such a row writes it, and no map does yet. | text | [process](#process) |
| `modifier_process_link` | How sure that is. | [`LinkConfidence`](#how-a-value-is-written) | [process](#process) |

A note goes where `native` goes: under `car.native` in Elasticsearch, and under `x_car_native` of the observation in STIX. The notes are written in `SSOT/model/car/native.yaml`. What an [edge that has a name](Relationships.md) is made by is a column or one of them, and so is the link that a relationship rule waits for.

## The objects

### authentication

An authentication event occurs whenever a user or process attempts to access a privileged system resource. Examples include logging into a system, or elevating privilege.

In Elasticsearch its rows are in `logs-car.authentication-*`, and their `event.category` is `authentication`. `user.*` is the account being authenticated: the Target of a Windows event, or the only account where a source has one. `source.user.*` is always the account that asked, the Subject of a Windows event. `related.user` has both.

In STIX it is an event: its relationships end on the observation, and the thing it names is a `user-account`. ATT&CK has no word for it.

| Action | `event.type` | `event.outcome` |
| --- | --- | --- |
| `success` | `start` | `success` |
| `failure` | `start` | `failure` |
| `error` | `error` | `unknown` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `app_name` | Name of the application that made the authentication request | text | `process.name` | kept on the observation |
| `method` | The authentication method that was used. | text | `car.authentication.method`, because ECS has no field for it | kept on the observation |
| `auth_service` | The name of the service that was utilized to accomplish authentication | text | `service.name` | kept on the observation |
| `auth_target` | machine for which authentication was requested; may be different than the host that the request is made from. | text | `destination.domain`, and `related.hosts` | kept on the observation |
| `target_ad_domain` | The Active Directory domain within which authentication was requested. | text | `user.domain` | kept on the observation |
| `decision_reason` | The justification for approving or denying an authentication request. | text | `event.reason` | kept on the observation |
| `response_time` | Duration of time it took for an authentication response to be received. | a whole number | `event.duration` | kept on the observation |
| `fqdn` | The fully qualified domain name for the host from which authentication was requested. | [`domain_name`](#how-a-value-is-written) | `source.domain`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | Hostname of the host from which authentication was requested. | text | `source.domain`, and `related.hosts` | kept on the observation |
| `ad_domain` | Active Directory domain from which the authentication request was generated; may differ from the target_ad_domain. | text | `user.domain`, and `source.user.domain`, when `target_ad_domain` is empty | kept on the observation |
| `uid` | User ID for the process that initiated the authentication request. | [`user_id`](#how-a-value-is-written) | `user.id`, and `source.user.id`, when `target_uid` is empty | `user-account[uid]:user_id` |
| `user_role` | IPAM access control role for the user that initiated the authentication request. | text | `user.roles`, and `source.user.roles`, when `target_user_role` is empty | kept on the observation |
| `user_type` | type of user that initiated the request. | text | `car.authentication.user_type`, because ECS has no field for it | kept on the observation |
| `user` | Name of the user that initiated the request. | text | `user.name`, and `source.user.name`, `related.user`, when `target_user` is empty | `user-account[uid]:account_login` |
| `user_agent` | The user agent through which the request was made. | text | `user_agent.original` | kept on the observation |
| `target_uid` | User ID for the user being authenticated. | [`user_id`](#how-a-value-is-written) | `user.id` | `user-account[target_uid]:user_id` |
| `target_user_role` | IPAM access control role for the user being authenticated; this only pertains to privilege escalation events where the current user is not necessarily the same as the target user. | text | `user.roles` | kept on the observation |
| `target_user_type` | type of user that was authenticated; this only pertains to privilege escalation events where the current user is not necessarily the same as the target user. | text | `car.authentication.target_user_type`, because ECS has no field for it | kept on the observation |
| `target_user` | Name of the user being authenticated; this only pertains to privilege escalation events where the current user is not necessarily the same as the target user. | text | `user.name`, and `related.user` | `user-account[target_uid]:account_login` |

### driver

A driver is software that runs in the operating system kernel. Drivers are generally used to allow a computer to communicate with hardware devices but have access to important kernel resources.

In Elasticsearch its rows are in `logs-car.driver-*`, and their `event.category` is `driver`. ECS has no driver. The image of one is a file (`file.*`), as in Elastic's own mapping of Sysmon's event 6.

In STIX it is a `file`. ATT&CK calls it driver.

| Action | `event.type` |
| --- | --- |
| `load` | `start` |
| `metadata` | `info` |
| `unload` | `end` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `fqdn` | The fully qualified domain name of the host in which the process ran. Contains the hostname appended with the domain. | [`domain_name`](#how-a-value-is-written) | `host.hostname`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `base_address` | A hex address indicating where the driver is loaded into the kernel. | text | `car.driver.base_address`, because ECS has no field for it | `file:x_car_base_address` |
| `image_path` | The file system location of the driver. | text | `file.path` | `file:x_car_path` |
| `md5_hash` | The MD5 hash of the contents of the file located at `image_path`. The field is in hex notation, without the 0x prefix. | [`md5`](#how-a-value-is-written) | `file.hash.md5`, and `related.hash` | `file:hashes.MD5` |
| `sha1_hash` | The SHA1 hash of the contents of the file located at `image_path`. | [`sha1`](#how-a-value-is-written) | `file.hash.sha1`, and `related.hash` | `file:hashes.SHA-1` |
| `sha256_hash` | The SHA256 hash of the contents of the file located at `image_path`. | [`sha256`](#how-a-value-is-written) | `file.hash.sha256`, and `related.hash` | `file:hashes.SHA-256` |
| `module_name` | The name of the driver or program. | text | `file.name` | `file:name` |
| `signer` | The name of the organization which signed the driver. | text | `file.code_signature.subject_name` | `file:x_car_signer` |
| `pid` | The Process ID that loaded or unloaded the driver | a whole number | `process.pid` | `process[owning_guid]:pid` |
| `signature_valid` | Boolean indicator of whether the driver is signed and whether the signature is current and not revoked | true or false | `file.code_signature.valid` | `file:x_car_signature_valid` |

### email

Email events are at the mail server level.

In Elasticsearch its rows are in `logs-car.email-*`, and their `event.category` is `email`. ECS tells the sender on the envelope (`email.sender`) from the one in the header (`email.from`), but has one list of recipients (`email.to`). The recipient on the envelope takes it, and the one in the header only when that is empty.

In STIX it is a `email-message`. ATT&CK has no word for it.

| Action | `event.type` |
| --- | --- |
| `deliver` | `info` |
| `block` | `denied` |
| `redirect` | `change` |
| `quarantine` | `denied` |
| `delete` | `deletion` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `action_reason` | The rationale given for blocking, redirecting, or quarantining an email. | text | `event.reason` | kept on the observation |
| `attachment_name` | Filename of any email attachment that may exist. | text | `email.attachments.file.name` | `email-message:x_car_attachment_ref.name` |
| `attachment_size` | Filesize of the attachment. | a whole number | `email.attachments.file.size` | `email-message:x_car_attachment_ref.size` |
| `attachment_mime_type` | The MIME type of the attachment. | text | `email.attachments.file.mime_type` | `email-message:x_car_attachment_ref.mime_type` |
| `dest_ip` | The destination IP address for the email. | [`ip_address`](#how-a-value-is-written) | `destination.ip`, and `related.ip` | `ipv4-addr[dest_ip]:value`, and `ipv6-addr[dest_ip]:value` |
| `dest_port` | The destination port for the email. | a whole number | `destination.port` | kept on the observation |
| `dest_address` | Recipient email address, taken from the SMTP "Recipient" field. | a list of texts | `email.to.address` | kept on the observation |
| `date` | SMTP date header, which is actually a date time group. | text | `email.origination_timestamp` | `email-message:date` |
| `server_relay` | The Received portion of the SMTP header, which provides the chain of hosts that the email passed through during delivery; each link usually contains an IP address, domain, and datetime group. | a list of texts | `car.email.server_relay`, because ECS has no field for it | kept on the observation |
| `from` | Displayed sender name from the Message Information header; can be easily forged. | text | `email.from.address` | `email-message:from_ref.value` |
| `smtp_uid` | Distinct ID used to distinguish emails. | text | `email.message_id` | kept on the observation |
| `message_links` | URLs extracted from the email body. | text | `car.email.message_links`, because ECS has no field for it | `email-message:x_car_link_refs[*].value` |
| `src_address` | Email address of the sender, taken from the "Sender" SMTP field. | text | `email.sender.address` | kept on the observation |
| `src_domain` | The domain portion of the src_address. | [`domain_name`](#how-a-value-is-written) | `car.email.src_domain`, because ECS has no field for it | kept on the observation |
| `return_address` | Email address to which replies should be sent, also known as Return-Path or Reply-To; may differ from the src_address. | text | `email.reply_to.address` | `email-message:sender_ref.value` |
| `message_body` | Content of the email, not including subject. | text | `car.email.message_body`, because ECS has no field for it | `email-message:body` |
| `subject` | Subject line of the email. | text | `email.subject` | `email-message:subject` |
| `src_ip` | Originating IP address. | [`ip_address`](#how-a-value-is-written) | `source.ip`, and `related.ip` | `ipv4-addr[src_ip]:value`, and `ipv6-addr[src_ip]:value` |
| `src_port` | Originating port. | a whole number | `source.port` | kept on the observation |
| `message_type` | Content protocol of the message body | text | `email.content_type` | kept on the observation |
| `to` | the content of the To field in the email header; does not necessarily match up with real recipients. | a list of texts | `email.to.address`, when `dest_address` is empty | `email-message:to_refs[*].value` |

### file

A resource for storing information available to a computer program.

In Elasticsearch its rows are in `logs-car.file-*`, and their `event.category` is `file`. The hash, the signature and the company are those of the file (`file.*`). MITRE's wording says they are of the process, but every source that is read gives the file's own. `process.*` is the process that acted.

In STIX it is a `file`. ATT&CK calls it file.

| Action | `event.type` |
| --- | --- |
| `access` | `access` |
| `acl_modify` | `change` |
| `content` | `info` |
| `create` | `creation` |
| `delete` | `deletion` |
| `metadata` | `info` |
| `modify` | `change` |
| `read` | `access` |
| `timestomp` | `change` |
| `write` | `change` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `creation_time` | The creation time of the file as described in UTC and including the date. | text | `file.created` | `file:ctime` |
| `file_name` | The name of the file. | text | `file.name` | `file:name` |
| `fqdn` | The fully qualified domain name of the host. Contains the hostname appended with the domain. | [`domain_name`](#how-a-value-is-written) | `host.hostname`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `image_path` | The file system location of the executable that is associated with the pid that generated this event. | text | `process.executable` | `process[owning_guid]:image_ref.x_car_path` |
| `md5_hash` | An MD5 hash of the contents of the file located at `image_path`. The field is in hex notation, without the 0x prefix. | [`md5`](#how-a-value-is-written) | `file.hash.md5`, and `related.hash` | `file:hashes.MD5` |
| `sha1_hash` | The SHA1 hash of the contents of the file located at `image_path`. | [`sha1`](#how-a-value-is-written) | `file.hash.sha1`, and `related.hash` | `file:hashes.SHA-1` |
| `sha256_hash` | The SHA256 hash of the contents of the file located at `image_path`. | [`sha256`](#how-a-value-is-written) | `file.hash.sha256`, and `related.hash` | `file:hashes.SHA-256` |
| `pid` | The process ID for the process that generated this file event, represented in decimal notation. | a whole number | `process.pid` | `process[owning_guid]:pid` |
| `ppid` | The process ID of the parent process of the process associated with this file event, represented in decimal notation. | a whole number | `process.parent.pid` | `process[owning_guid]:x_car_ppid` |
| `previous_creation_time` | The creation_time associated with the file before it was changed for this file event. | text | `car.file.previous_creation_time`, because ECS has no field for it | kept on the observation |
| `signer` | The company listed on the certificate of the program at `image_path` if that program is signed. | text | `file.code_signature.subject_name` | `file:x_car_signer` |
| `user` | The user context in which the thread that caused this event was running. May be a local, domain or SYSTEM user. Formatted as &lt;DOMAIN>\&lt;USER>. Because threads are allowed to impersonate users, this may be different than the user context of the process. | text | `user.name`, and `related.user` | `user-account[uid]:account_login` |
| `company` | The name of the organization listed in the file located at `image_path`. | text | `file.pe.company` | kept on the observation |
| `file_path` | The full path to the file on the file system. | text | `file.path` | `file:x_car_path` |
| `owner_uid` | The user ID of the owner of the file. | [`user_id`](#how-a-value-is-written) | `file.uid` | `user-account[owner_uid]:user_id` |
| `owner` | The username of the owner of the file. | text | `file.owner` | `user-account[owner_uid]:account_login` |
| `content` | The contents of the file. | text | `car.file.content`, because ECS has no field for it | kept on the observation |
| `extension` | The file extension of the file. | [`file_extension`](#how-a-value-is-written) | `file.extension` | kept on the observation |
| `gid` | The group ID of the file. | text | `file.gid` | kept on the observation |
| `group` | The group owner of the file. | text | `file.group` | kept on the observation |
| `link_target` | The target path of a symbolic link. | text | `file.target_path` | kept on the observation |
| `mime_type` | The MIME type of the file. | text | `file.mime_type` | `file:mime_type` |
| `mode` | The mode or permissions set of the file. | text | `file.mode` | kept on the observation |
| `signature_valid` | Boolean indicator of whether the signature is valid; empty if file is not signed. | true or false | `file.code_signature.valid` | `file:x_car_signature_valid` |
| `uid` | The user ID or SID for the acting entity. | [`user_id`](#how-a-value-is-written) | `user.id` | `user-account[uid]:user_id` |

### flow

A sequence of packets from a source computer to a destination, which may be another host, a multicast group, or a broadcast domain. This may be captured at network or host level.

In Elasticsearch its rows are in `logs-car.flow-*`, and their `event.category` is `network`. The source is the end that began the connection, and the destination the one that answered. `process.*` is the process on this host that opened it.

In STIX it is a `network-traffic`. ATT&CK calls it network traffic, network traffic flow, ip, port and host.

| Action | `event.type` |
| --- | --- |
| `content` | `connection`, `info` |
| `create` | `connection`, `start` |
| `end` | `connection`, `end` |
| `flow` | `connection` |
| `message` | `connection`, `info` |
| `start` | `connection`, `start` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `fqdn` | The fully qualified domain name of the host. Contains the hostname appended with the domain. | [`domain_name`](#how-a-value-is-written) | `host.hostname`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `content` | The ASCII printable characters of the flow. This corresponds to content from PCAP data or similar formats. | text | `car.flow.content`, because ECS has no field for it | kept on the observation |
| `dest_ip` | The destination IP address of the flow. | [`ip_address`](#how-a-value-is-written) | `destination.ip`, and `related.ip` | `network-traffic:dst_ref.value` |
| `dest_port` | The destination port of the flow. | a whole number | `destination.port` | `network-traffic:dst_port` |
| `src_ip` | The source IP address of the flow. | [`ip_address`](#how-a-value-is-written) | `source.ip`, and `related.ip` | `network-traffic:src_ref.value` |
| `src_port` | The source port of the flow. | a whole number | `source.port` | `network-traffic:src_port` |
| `start_time` | The starting time date stamp, in UTC, of the flow data. | text | `event.start` | `network-traffic:start` |
| `end_time` | The datetime stamp, in UTC, when the flow ended. | text | `event.end` | `network-traffic:end` |
| `exe` | The basename of the `image_path`. This will need to be collected from the host. | text | `process.name` | `process[owning_guid]:image_ref.name` |
| `image_path` | The file system path of the process that opened the flow. This will need to be collected from the host. | text | `process.executable` | `process[owning_guid]:image_ref.x_car_path` |
| `packet_count` | The total packet count seen at time of logging. | a whole number | `network.packets` | kept on the observation |
| `pid` | The total packet count seen at time of logging. | a whole number | `process.pid` | `process[owning_guid]:pid` |
| `ppid` | The process ID for the process’s parent that owns the socket responsible for the flow, represented in decimal notation. This will need to be collected from the host. | a whole number | `process.parent.pid` | `process[owning_guid]:x_car_ppid` |
| `proto_info` | A text decoded version of traffic in the flow specific to the protocol. The application layer information from the flow parsed according to the protocol in question. For instance, SMB information or HTTP headers and content. | text | `car.flow.proto_info`, because ECS has no field for it | kept on the observation |
| `user` | The user that ran the process. | text | `user.name`, and `related.user` | kept on the observation |
| `src_fqdn` | The fully qualified domain name that corresponds to `src_ip`. | [`domain_name`](#how-a-value-is-written) | `source.domain`, and `related.hosts` | `network-traffic:src_ref.value`, when no other column gives it |
| `src_hostname` | The hostname that corresponds to `src_ip`. | text | `source.domain`, and `related.hosts`, when `src_fqdn` is empty | kept on the observation |
| `dest_fqdn` | The fully qualified domain name that corresponds to `dest_ip`. | [`domain_name`](#how-a-value-is-written) | `destination.domain`, and `related.hosts` | `network-traffic:dst_ref.value`, when no other column gives it |
| `dest_hostname` | The hostname that corresponds to `dest_ip`. | text | `destination.domain`, and `related.hosts`, when `dest_fqdn` is empty | kept on the observation |
| `application_protocol` | Name of the layer 7 protocol contained within the flow. | [`protocol`](#how-a-value-is-written) | `network.protocol` | `network-traffic:protocols[1]` |
| `in_bytes` | Integer value of total number of bytes received. | a whole number | `destination.bytes` | `network-traffic:dst_byte_count` |
| `out_bytes` | Integer value of total number of bytes sent. | a whole number | `source.bytes` | `network-traffic:src_byte_count` |
| `network_direction` | Direction of the original of the flow initiator, relative to network perimiter. | [`NetworkDirection`](#how-a-value-is-written) | `network.direction` | kept on the observation |
| `tcp_flags` | flags turned on in the TCP header. | text | `car.flow.tcp_flags`, because ECS has no field for it | kept on the observation |
| `transport_protocol` | Layer 4 protocol contained within the flow. | [`protocol`](#how-a-value-is-written) | `network.transport` | `network-traffic:protocols[0]` |
| `uid` | User ID or SID of the flow-handling entity. | [`user_id`](#how-a-value-is-written) | `user.id` | kept on the observation |

### http

HTTP events represents requests made over the network via the HTTP protocol.

In Elasticsearch its rows are in `logs-car.http-*`, and their `event.category` is `network`, `web`.

In STIX it is a `network-traffic`. ATT&CK calls it web traffic.

| Action | `event.type` |
| --- | --- |
| `get` | `access` |
| `post` | `access` |
| `put` | `access` |
| `tunnel` | `connection` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `hostname` | hostname on which the request was seen. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `request_body_bytes` | Integer value corresponding to the total number of bytes in the request. | a whole number | `http.request.body.bytes` | `network-traffic:extensions.http-request-ext.message_body_length` |
| `http_version` | HTTP version that is specified in the header. | text | `http.version` | `network-traffic:extensions.http-request-ext.request_version` |
| `request_body_content` | Body of the HTTP request; usually specifies the exact content being requested. | text | `http.request.body.content` | kept on the observation |
| `request_referrer` | The URL from which the request was referred, if applicable. | text | `http.request.referrer` | `network-traffic:extensions.http-request-ext.request_header.Referer` |
| `requester_ip_address` | IP address from which the request was made. | [`ip_address`](#how-a-value-is-written) | `source.ip`, and `related.ip` | `network-traffic:src_ref.value` |
| `response_body_bytes` | Integer value corresponding to the total number of bytes in the response. | a whole number | `http.response.body.bytes` | `network-traffic:x_car_response_body_bytes` |
| `response_body_content` | Content of the response (does not include header). | text | `http.response.body.content` | kept on the observation |
| `response_status_code` | HTTP protocol status code in response header | a whole number | `http.response.status_code` | `network-traffic:x_car_response_status_code` |
| `url_full` | URL to which the HTTP request was sent | text | `url.full` | `network-traffic:x_car_url_ref.value`, and `network-traffic:extensions.http-request-ext.request_value` |
| `url_domain` | Domain portion of the URL. | [`domain_name`](#how-a-value-is-written) | `url.domain`, and `related.hosts` | `network-traffic:dst_ref.value`, and `network-traffic:extensions.http-request-ext.request_header.Host` |
| `url_remainder` | the path after the root domain | text | `url.path` | `network-traffic:extensions.http-request-ext.request_value` |
| `url_scheme` | type of user that initiated the request. | [`protocol`](#how-a-value-is-written) | `url.scheme` | `network-traffic:protocols[1]` |
| `user_agent_full` | User agent string associated with the request | text | `user_agent.original` | `network-traffic:extensions.http-request-ext.request_header.User-Agent` |
| `user_agent_name` | The user agent through which the request was made. | text | `user_agent.name` | kept on the observation |
| `user_agent_device` | Device type from which request was made, identified by user_agent substring | text | `user_agent.device.name` | kept on the observation |
| `user_agent_version` | User Agent Version. Note that some User Agent strings may not label versions in the same way. | text | `user_agent.version` | kept on the observation |

### module

Modules correspond to executable (and potentially non-executable) content, and are loaded as a contiguous region of memory into the address space of a process. Each process will have the main image loaded as a module and shared libraries (DLLs in Windows) and their dependencies.

In Elasticsearch its rows are in `logs-car.module-*`, and their `event.category` is `library`. `dll.*` is the library that was loaded. `file.*` has a copy, as in Elastic's own mapping of Sysmon's event 7, because Elastic's rules ask for either. `process.*` is the process that loaded it.

In STIX it is a `file`. ATT&CK calls it module and kernel module.

| Action | `event.type` |
| --- | --- |
| `content` | `info` |
| `load` | `start` |
| `metadata` | `info` |
| `unload` | `end` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `fqdn` | The fully qualified domain name of the host. Contains the hostname appended with the domain. | [`domain_name`](#how-a-value-is-written) | `host.hostname`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `base_address` | A hex address indicating where the module is loaded into the process’s virtual address space. | text | `car.module.base_address`, because ECS has no field for it | `file:x_car_base_address` |
| `image_path` | The file system location of the process image. | text | `process.executable` | `process[owning_guid]:image_ref.x_car_path` |
| `md5_hash` | The MD5 hash of the contents of the file located at `module_path`. The field is in hex notation, without the 0x prefix. | [`md5`](#how-a-value-is-written) | `dll.hash.md5`, and `file.hash.md5`, `related.hash` | `file:hashes.MD5` |
| `sha1_hash` | The SHA1 hash of the contents of the file located at `image_path`. | [`sha1`](#how-a-value-is-written) | `dll.hash.sha1`, and `file.hash.sha1`, `related.hash` | `file:hashes.SHA-1` |
| `sha256_hash` | The SHA256 hash of the contents of the file located at `image_path`. | [`sha256`](#how-a-value-is-written) | `dll.hash.sha256`, and `file.hash.sha256`, `related.hash` | `file:hashes.SHA-256` |
| `module_path` | The full file system path to the module loaded into the memory space of the process. | text | `dll.path`, and `file.path` | `file:x_car_path` |
| `module_name` | The name of the file where the module is loaded on disk. This is also the string that is used internally by the program to lookup information about the module. | text | `dll.name`, and `file.name` | `file:name` |
| `pid` | Process ID of the process in which the module is loaded (or unloaded). | a whole number | `process.pid` | `process[owning_guid]:pid` |
| `signer` | The name of the organization which signed the module. | text | `dll.code_signature.subject_name`, and `file.code_signature.subject_name` | `file:x_car_signer` |
| `tid` | The thread ID of the thread responsible for the load or unload event. | a whole number | `process.thread.id` | kept on the observation |
| `signature_valid` | Boolean indicator of whether the signature is current and not revoked | true or false | `dll.code_signature.valid`, and `file.code_signature.valid` | `file:x_car_signature_valid` |

### process

A process is a running program on a computer.

In Elasticsearch its rows are in `logs-car.process-*`, and their `event.category` is `process`. `process.*` is the process the row is about. Of an access it is the process that acted. ECS has no place for the one that was opened, so its columns are under `car.process.*`.

In STIX it is a `process`. ATT&CK calls it process. Its `guid` goes to `process.entity_id`, `process:x_car_entity_id` and `observed-data:x_car_process_entity_id` too. Its `owning_guid` goes to `process:x_car_entity_id` too.

| Action | `event.type` |
| --- | --- |
| `access` | `access` |
| `create` | `start` |
| `execute` | `start` |
| `metadata` | `info` |
| `modify` | `change` |
| `terminate` | `end` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `fqdn` | The fully qualified domain name of the host in which the process ran. Contains the hostname appended with the domain. | [`domain_name`](#how-a-value-is-written) | `host.hostname`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `command_line` | The command line string contains all arguments passed to the process upon execution. | text | `process.command_line` | `process:command_line` |
| `exe` | The basename of the `image_path`. | text | `process.name` | `process:image_ref.name` |
| `image_path` | The file path of the executable associated with this process. This may act as a pivot to [file:file_path](https://car.mitre.org/wiki/Data_Model/file#file_path). | text | `process.executable` | `process:image_ref.x_car_path` |
| `md5_hash` | The MD5 hash of the contents of the file located at `image_path`. The field is in hex notation, without the 0x prefix. | [`md5`](#how-a-value-is-written) | `process.hash.md5`, and `related.hash` | `process:image_ref.hashes.MD5` |
| `sha1_hash` | The SHA1 hash of the contents of the file located at `image_path`. | [`sha1`](#how-a-value-is-written) | `process.hash.sha1`, and `related.hash` | `process:image_ref.hashes.SHA-1` |
| `sha256_hash` | The SHA256 hash of the contents of the file located at `image_path`. | [`sha256`](#how-a-value-is-written) | `process.hash.sha256`, and `related.hash` | `process:image_ref.hashes.SHA-256` |
| `parent_exe` | The `exe` field of the parent process. This is a substring of `parent_image_path`. | text | `process.parent.name` | `process:parent_ref.image_ref.name` |
| `parent_image_path` | The `image_path` field of the parent process. | text | `process.parent.executable` | `process:parent_ref.image_ref.x_car_path` |
| `pid` | The process ID for the process, represented in decimal notation. | a whole number | `process.pid` | `process:pid` |
| `ppid` | The process ID for the process's parent, represented in decimal notation. In the parent process, this will be the `pid` field. | a whole number | `process.parent.pid` | `process:parent_ref.pid` |
| `sid` | The Windows security identifier of the `user` token that the process is running under. | [`sid`](#how-a-value-is-written) | `user.id` | `process:creator_user_ref.user_id` |
| `signer` | The name of the company that signed the file. | text | `process.code_signature.subject_name` | `process:image_ref.x_car_signer` |
| `user` | The user token that process was created with. May be a local, domain or SYSTEM user. Formatted with "&lt;DOMAIN>\&lt;USER>". Individual threads in the process may gain more privilege or change tokens, so the active token in any thread is not necessarily the one the process was created under. | text | `user.name`, and `related.user` | `process:creator_user_ref.account_login` |
| `integrity_level` | The Windows integrity level associated with the process. | [`IntegrityLevel`](#how-a-value-is-written) | `car.process.integrity_level`, because ECS has no field for it | `process:extensions.windows-process-ext.integrity_level` |
| `parent_command_line` | All of the arguments passed to the parent process upon execution. | text | `process.parent.command_line` | `process:parent_ref.command_line` |
| `current_working_directory` | The absolute path to the current working directory of the process. | text | `process.working_directory` | `process:cwd` |
| `env_vars` | The environment variables within a process's memory space, as a string. | text | `process.env_vars` | kept on the observation |
| `access_level` | Permissions level at which the target process is accessed. | text | `car.process.access_level`, because ECS has no field for it | kept on the observation |
| `call_trace` | Stack trace showing context of process open/access call. | text | `car.process.call_trace`, because ECS has no field for it | kept on the observation |
| `parent_guid` | Global unique identifier of the parent of the initiating process. | text | `process.parent.entity_id` | `process:parent_ref.x_car_entity_id` |
| `signature_valid` | Boolean indicator of whether signature is current and not revoked. | true or false | `process.code_signature.valid` | `process:image_ref.x_car_signature_valid` |
| `target_guid` | Global Unique Identifier for the target process (only for process access events). | text | `car.process.target_guid`, because ECS has no field for it | `process[target_guid]:x_car_entity_id` |
| `target_pid` | ID of the target process (only for process access events). | a whole number | `car.process.target_pid`, because ECS has no field for it | `process[target_guid]:pid` |
| `target_address` | Specific address range which is accessed by another process. | text | `car.process.target_address`, because ECS has no field for it | kept on the observation |
| `target_name` | Name of the process that is accessed. | text | `car.process.target_name`, because ECS has no field for it | `process[target_guid]:image_ref.x_car_path` |
| `uid` | User ID under which original process is running. | [`user_id`](#how-a-value-is-written) | `user.id`, when `sid` is empty | `process:creator_user_ref[sid].user_id`, when no other column gives it |

### registry

The registry is a system-defined database in which applications and system components store and retrieve configuration data. The data stored in the registry varies according to the version of Microsoft Windows. Applications use the registry API to retrieve, modify, or delete registry data.

In Elasticsearch its rows are in `logs-car.registry-*`, and their `event.category` is `registry`. `process.*` is the process that acted.

In STIX it is a `windows-registry-key`. ATT&CK calls it windows registry key and windows registry key value.

| Action | `event.type` |
| --- | --- |
| `access` | `access` |
| `add` | `creation` |
| `create` | `creation` |
| `delete` | `deletion` |
| `key_edit` | `change` |
| `modify` | `change` |
| `remove` | `deletion` |
| `value_edit` | `change` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `fqdn` | The fully qualified domain name for the host on which the registry access took place. | [`domain_name`](#how-a-value-is-written) | `host.hostname`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `key` | The registry key of the event. Similar to a folder in a traditional file system. | [`registry_key`](#how-a-value-is-written) | `registry.key` | `windows-registry-key:key` |
| `value` | The descriptive name for the data being stored. | text | `registry.value` | `windows-registry-key:values[0].name` |
| `data` | The content of `value`, typically a text string. | text | `registry.data.strings` | `windows-registry-key:values[0].data` |
| `type` | The type of data being stored in `value`. Types include binary data, 32 bit numbers, strings, etc. | [`RegistryValueType`](#how-a-value-is-written) | `registry.data.type` | `windows-registry-key:values[0].data_type` |
| `hive` | The logical group of keys, subkeys, and values in the registry. | [`registry_hive`](#how-a-value-is-written) | `registry.hive` | kept on the observation |
| `image_path` | Inherited from the [process](https://car.mitre.org/data_model/process) that made the registry access. | text | `process.executable` | `process[owning_guid]:image_ref.x_car_path` |
| `pid` | Inherited from the [process](https://car.mitre.org/data_model/process) that made the registry access. | a whole number | `process.pid` | `process[owning_guid]:pid` |
| `user` | The user in the context of the process that performed the action on the registry key. | text | `user.name`, and `related.user` | `windows-registry-key:creator_user_ref.account_login` |
| `new_content` | The data within the new value, or the new name of a key, after an edit event. | text | `car.registry.new_content`, because ECS has no field for it | kept on the observation |

### service

Services, or a service application, can be started automatically at system boot, by a user through the services control panel applet, or by an application that uses service functions. Services can execute even when no user is logged into the system.

In Elasticsearch its rows are in `logs-car.service-*`, and their `event.category` is `configuration`. ECS has no category for a service. `configuration` is the closest, and Elastic has it for the events that install one. `process.*` is the process of the service. What the model has no column for, such as how it starts, is in `car.native`.

In STIX it is a `process`. ATT&CK calls it service.

| Action | `event.type` |
| --- | --- |
| `access` | `access` |
| `create` | `creation` |
| `delete` | `deletion` |
| `enumerate` | `info` |
| `metadata` | `info` |
| `modify` | `change` |
| `pause` | `end` |
| `start` | `start` |
| `stop` | `end` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `fqdn` | The fully qualified domain name of the host. Contains the hostname appended with the domain. | [`domain_name`](#how-a-value-is-written) | `host.hostname`, and `related.hosts`, when `hostname` is empty | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `user` | The user token that service was created with. | text | `user.name`, and `related.user` | `process:creator_user_ref[uid].account_login` |
| `command_line` | The command line that service is started with. | text | `process.command_line` | `process:command_line` |
| `exe` | The executable for the service. | text | `process.name` | `process:image_ref.name` |
| `image_path` | Where in the file system the service executable is located. | text | `process.executable` | `process:image_ref.x_car_path` |
| `name` | The name of the service. | text | `service.name` | `process:extensions.windows-service-ext.service_name` |
| `pid` | The process ID for the process of the service, represented in decimal notation. | a whole number | `process.pid` | `process:pid` |
| `ppid` | The process ID of the process’s parent or the service, represented in decimal notation. In the parent process, this will be the pid field. | a whole number | `process.parent.pid` | kept on the observation |
| `uid` | The ID of SID of the user who acted on the service | [`user_id`](#how-a-value-is-written) | `user.id` | `process:creator_user_ref.user_id` |

### socket

Socket events are low-level events that may or may not result in a flow. Socket listenining events in particular can be helpful in detecting malicious activity.

In Elasticsearch its rows are in `logs-car.socket-*`, and their `event.category` is `network`. Their `event.outcome` comes from `success`. The source is the end on this host and the destination the far end, as in Sysmon's event 3. So a socket that only listens has a source and no destination.

In STIX it is a `network-traffic`. ATT&CK calls it port.

| Action | `event.type` |
| --- | --- |
| `bind` | `info` |
| `listen` | `start` |
| `close` | `end` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `pid` | ID of the process that acted on the socket | a whole number | `process.pid` | `process[owning_guid]:pid` |
| `image_path` | Path to the executable that initiated the socket event. | text | `process.executable` | `process[owning_guid]:image_ref.x_car_path` |
| `success` | Boolean indicator of whether the socket event was successful (e.g. the socket was created as requested) | true or false | `event.outcome` | kept on the observation |
| `family` | The type of socket in question | [`address_family`](#how-a-value-is-written) | `network.type` | `network-traffic:extensions.socket-ext.address_family` |
| `protocol` | The type of connection that was attempted on the socket | [`protocol`](#how-a-value-is-written) | `network.transport` | `network-traffic:protocols[0]` |
| `local_address` | IP address on which the socket will accept connections; does not include the port number. | [`ip_address`](#how-a-value-is-written) | `source.ip`, and `related.ip` | `network-traffic:src_ref.value` |
| `local_port` | Port number on which the socket is bound at the local end. This pertains to TCP and UDP sockets but not IP sockets. | a whole number | `source.port` | `network-traffic:src_port` |
| `remote_port` | Port number on which the socket is bound at the remote end. | a whole number | `destination.port` | `network-traffic:dst_port` |
| `remote_address` | IP address with which the socket is communicating on the remote end. | [`ip_address`](#how-a-value-is-written) | `destination.ip`, and `related.ip` | `network-traffic:dst_ref.value` |
| `local_path` | In the case that a socket is used for local interprocess communication, the socket binds to a local filepath, and will usually be visible in the filesystem. This is the case with AF_UNIX type sockets. | text | `file.path` | kept on the observation |

### thread

A thread of execution is the smallest sequence of programmed instructions that can be managed independently by a scheduler, which is typically part of the operating system. A thread is typically a component of a process. Multiple threads can exist within the same process and share resources such as memory, while different processes do not share these resources. The threads of a process share executable code instructions and context, such as the values of variables at any given moment.

In Elasticsearch its rows are in `logs-car.thread-*`, and their `event.category` is `process`. ECS has no object for a thread. `process.*` is the process, and the thread, that acted, as in Elastic's own mapping of Sysmon's event 8. The ones it acted on, and every address, are under `car.thread.*`. The guid of the process it acted on is `car.native.target_process_guid`.

In STIX it is a `x-car-thread`. ATT&CK calls it thread.

| Action | `event.type` |
| --- | --- |
| `create` | `start` |
| `suspend` | `change` |
| `terminate` | `end` |
| `remote_create` | `start` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `hostname` | The hostname of the active host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `src_pid` | The process ID of the process that created the thread. | a whole number | `process.pid` | `x-car-thread:src_pid`, and `process[owning_guid]:pid` |
| `src_tid` | The thread ID of the thread that created the event. | a whole number | `process.thread.id` | `x-car-thread:src_tid` |
| `tgt_pid` | The process ID of the process in which the new thread runs. | a whole number | `car.thread.tgt_pid`, because ECS has no field for it | `x-car-thread:tgt_pid` |
| `tgt_tid` | The thread ID of the new thread that was created. | a whole number | `car.thread.tgt_tid`, because ECS has no field for it | `x-car-thread:tgt_tid` |
| `stack_base` | The base address of the thread's stack. | text | `car.thread.stack_base`, because ECS has no field for it | `x-car-thread:stack_base` |
| `stack_limit` | The limit of the thread's stack. | text | `car.thread.stack_limit`, because ECS has no field for it | `x-car-thread:stack_limit` |
| `start_address` | The memory address at which the thread's execution starts. | text | `car.thread.start_address`, because ECS has no field for it | `x-car-thread:start_address` |
| `user` | The user context in which the source thread was running. May be a local, domain or SYSTEM user. Formatted as &lt;DOMAIN>\&lt;USER>. Because threads are allowed to impersonate users, this may be different than the user context of the process. | text | `user.name`, and `related.user` | `x-car-thread:creator_user_ref[uid].account_login` |
| `user_stack_base` | The base address of the thread's stack. | text | `car.thread.user_stack_base`, because ECS has no field for it | `x-car-thread:user_stack_base` |
| `user_stack_limit` | The limit of the thread's stack. | text | `car.thread.user_stack_limit`, because ECS has no field for it | `x-car-thread:user_stack_limit` |
| `start_function` | The function at `start_address`. | text | `car.thread.start_function`, because ECS has no field for it | `x-car-thread:start_function` |
| `start_module` | The module in which `start_address` resides. | text | `dll.path` | `x-car-thread:start_module_ref.x_car_path` |
| `start_module_name` | The short name of the `start_module`. | text | `dll.name` | `x-car-thread:start_module_name` |
| `uid` | The ID of SID of the user who directly or indirectly acted on the thread | [`user_id`](#how-a-value-is-written) | `user.id` | `x-car-thread:creator_user_ref.user_id` |

### user_session

User sessions are the user activities undertaken on the computer in the course of conducting standard user actions.

In Elasticsearch its rows are in `logs-car.user_session-*`, and their `event.category` is `session`. Their `event.outcome` comes from `login_successful`. ECS has no fields for a session. The id and the kind of a logon are under `car.user_session.*`, and the id is what ties a session to its authentication.

In STIX it is an event: its relationships end on the observation, and the thing it names is a `user-account`. ATT&CK calls it logon session.

| Action | `event.type` |
| --- | --- |
| `create` | `start` |
| `lock` | `end` |
| `login` | `start` |
| `logout` | `end` |
| `metadata` | `info` |
| `reconnect` | `start` |
| `terminate` | `end` |
| `unlock` | `start` |

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `dest_ip` | The destination IP address of the user session. Only applicable to remote or RDP sessions. | [`ip_address`](#how-a-value-is-written) | `destination.ip`, and `related.ip` | `ipv4-addr[dest_ip]:value`, and `ipv6-addr[dest_ip]:value` |
| `dest_port` | The destination port of the user session. Only applicable to remote or RDP sessions. | a whole number | `destination.port` | kept on the observation |
| `hostname` | The hostname of the host, without the domain. | text | `host.hostname`, and `related.hosts` | kept on the observation |
| `login_id` | A hex value corresponding to the session. The logon id will persist until logout occurs. | [`logon_id`](#how-a-value-is-written) | `car.user_session.login_id`, because ECS has no field for it | kept on the observation |
| `src_ip` | The source IP address of the user session. Only applicable to remote or RDP sessions. | [`ip_address`](#how-a-value-is-written) | `source.ip`, and `related.ip` | `ipv4-addr[src_ip]:value`, and `ipv6-addr[src_ip]:value` |
| `src_port` | The source port of the user session. Only applicable to remote or RDP sessions. | a whole number | `source.port` | kept on the observation |
| `user` | The user affiliated with the session. May be a local, domain or SYSTEM user. | text | `user.name`, and `related.user` | `user-account[uid]:account_login` |
| `login_type` | The type of login that was accomplished or attempted | text | `car.user_session.login_type`, because ECS has no field for it | kept on the observation |
| `uid` | ID or SID of the user for which a session event occurred | [`user_id`](#how-a-value-is-written) | `user.id` | `user-account[uid]:user_id` |
| `login_successful` | Boolean indicator of whether a login attempt was successful | true or false | `event.outcome` | kept on the observation |

## The other rows

### Relationship

One edge of a source's relationship timeline: what one thing did to another, when, and how that is known. Each end is a row of an object, an inferred node or a content node, named by its guid.

In Elasticsearch: `logs-car.rel-*`. In STIX: `relationship`.

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `timestamp` | When the edge happened, in UTC: the time of the record that shows it. | text | `@timestamp`, and `car.rel.timestamp` | `relationship:start_time`, and `relationship:created`, `relationship:modified` |
| `source_host` | The host the evidence was taken from. | text | `host.name` | `relationship:x_car_source_host` |
| `relationship` | What the source did to the target: a verb of the ATT&CK relationship vocabulary, such as created, loaded or accessed. | [`RelationshipVerb`](Relationships.md) | `car.rel.relationship` | `relationship:relationship_type` |
| `source_object` | The kind of thing at the source end: a CAR object's name, or user_account. | text | `car.rel.source.object` | not as such |
| `source_guid` | The guid of the row at the source end, or the node_id of the node there. | text | `car.rel.source.guid` | `relationship:source_ref` |
| `target_object` | The kind of thing at the target end: a CAR object's name, or user_account. | text | `car.rel.target.object` | not as such |
| `target_guid` | The guid of the row at the target end, or the node_id of the node there. | text | `car.rel.target.guid` | `relationship:target_ref` |
| `confidence` | How sure the edge is, as a word. | [`RelationshipConfidence`](#how-a-value-is-written) | `car.rel.confidence` | `relationship:x_car_confidence`, and `relationship:confidence` |
| `method` | How the edge was found: the kind of identity that ties the two ends, such as native_guid, pid_window or luid, or a derived rule's name for it. | text | `car.rel.method` | `relationship:x_car_method` |
| `class` | Whether the edge was read off a link the records state, or worked out from an identity two rows share. | [`RelationshipClass`](#how-a-value-is-written) | `car.rel.class` | `relationship:x_car_class` |
| `identity_key` | For a derived edge, the field whose shared value ties the two ends. Empty on a declared edge. | text | `car.rel.identity_key` | `relationship:x_car_identity_key` |
| `inferred_end` | Which end, if either, is a node that no record shows. | [`InferredEnd`](#how-a-value-is-written) | `car.rel.inferred_end` | `relationship:x_car_inferred_end` |
| `corroborated_by` | For a derived edge, the guids of the rows that support it. | a list of texts | `car.rel.corroborated_by` | `relationship:x_car_corroborated_by` |
| `properties` | Facts of the edge itself, not of either end: the access level of a handle, for example. | as the source has it | `car.rel.properties` | `relationship:x_car_properties` |

### InferredNode

A thing no record shows directly, but that other records refer to: a parent process whose creation was not logged, for example. It is never written as a row of an object.

In Elasticsearch: `logs-car.inferred-*`. In STIX: `x-car-inferred-node`.

| Column | What it says | It is | In Elasticsearch | In STIX |
| --- | --- | --- | --- | --- |
| `node_id` | The node's identity: the guid the records refer to, or the form of it the artefact's map would have given it. | text | `car.inferred.node_id` | `x-car-inferred-node:x_car_node_id` |
| `source_host` | The host the evidence was taken from. | text | `host.name` | `x-car-inferred-node:x_car_source_host` |
| `object` | The CAR object the node would have been a row of, had a source recorded it. | text | `car.inferred.object` | `x-car-inferred-node:x_car_object` |
| `identity_key` | The field through which the records refer to the node. | text | `car.inferred.identity_key` | `x-car-inferred-node:x_car_identity_key` |
| `identity_value` | The value of that field: the node's own identity. | text | `car.inferred.identity_value` | `x-car-inferred-node:x_car_identity_value` |
| `reason` | Why the node exists, as a sentence: which rule made it, and from how many records. | text | `car.inferred.reason` | `x-car-inferred-node:x_car_reason` |
| `method` | How the node was reconstructed: the rule's name for it. | text | `car.inferred.method` | `x-car-inferred-node:x_car_method` |
| `corroborated_by` | The guids of the records that refer to the node. | a list of texts | `car.inferred.corroborated_by` | `x-car-inferred-node:x_car_corroborated_by` |
| `properties` | What the records that refer to the node say about it. | as the source has it | `car.inferred.properties` | `x-car-inferred-node:x_car_properties` |
| `first_seen` | The time of the earliest record that refers to the node, in UTC. | text | `@timestamp`, and `car.inferred.first_seen` | `x-car-inferred-node:x_car_first_seen`, and `x-car-inferred-node:created` |
| `last_seen` | The time of the latest record that refers to the node, in UTC. | text | `car.inferred.last_seen` | `x-car-inferred-node:x_car_last_seen`, and `x-car-inferred-node:modified` |

### ContentNode

The same content wherever it is seen: bytes known by their hash, an account known by its SID. It is not tied to one host.

In Elasticsearch: `logs-car.content-*`. In STIX: not as such.

| Column | What it says | It is | In Elasticsearch |
| --- | --- | --- | --- |
| `node_id` | The node's identity: its kind and its value, such as sha256:&lt;hex> or sid:&lt;SID>. The same content has the same node_id in every source. | text | `car.content.node_id` |
| `kind` | What the node is: file_content for bytes known by their hash, user_account for an account known by its SID. | [`ContentKind`](#how-a-value-is-written) | `car.content.kind` |
| `identity_key` | The field the node was made from, such as sha256_hash or sid. | text | `car.content.identity_key` |
| `identity_value` | The value that identifies the content, normalised: a hash in lower case, a SID in upper case. | text | `car.content.identity_value` |
| `ref_count` | How many records of this build carry the identity. | a whole number | `car.content.ref_count` |
| `properties` | What the records that carry the content say about it: the paths and signers of a file, the names and hosts of an account. | as the source has it | `car.content.properties` |
| `first_seen` | The time of the earliest record that carries the content, in UTC. | text | `@timestamp`, and `car.content.first_seen` |
| `last_seen` | The time of the latest record that carries the content, in UTC. | text | `car.content.last_seen` |

### RelationshipEnd

One end of a relationship, with what is at the other end. An edge gives two of these, so a join from either end finds it.

In Elasticsearch: `car-relationships-*`. In STIX: not as such.

| Column | What it says | It is | In Elasticsearch |
| --- | --- | --- | --- |
| `local_guid` | The guid of the row at this end: the source's on the `out` row, the target's on the `in` row. | text | `event.id` |
| `process_guid` | The same guid, when the row at this end is a process. Empty for any other object. | text | `process.entity_id` |
| `relationship` | What the source did to the target, as the edge has it. | [`RelationshipVerb`](Relationships.md) | `car.related.relationship` |
| `direction` | Whether this end is the source of the edge or its target. | [`RelationshipDirection`](#how-a-value-is-written) | `car.related.direction` |
| `related_object` | The kind of thing at the other end: a CAR object's name, or user_account. | text | `car.related.object` |
| `related_guid` | The guid of the row at the other end, or the node_id of the node there. Empty when that end has none. | text | `car.related.guid` |
| `local_object` | The kind of thing at this end: a CAR object's name, or user_account. | text | `car.related.endpoint_object` |
| `class` | Whether the edge was read off a link the records state, or worked out from an identity two rows share. | [`RelationshipClass`](#how-a-value-is-written) | `car.related.class` |
| `confidence` | How sure the edge is, as the edge has it. | text | `car.related.confidence` |
| `method` | How the edge was found, as the edge has it. | text | `car.related.method` |
| `identity_key` | For a derived edge, the field whose shared value ties the two ends. Empty on a declared edge. | text | `car.related.identity_key` |
| `related_inferred` | Whether the thing at the other end is a node that no record shows. | true or false | `car.related.inferred` |
| `timestamp` | When the edge happened, as the edge has it. | text | `car.related.timestamp` |

## How a value is written

Whatever the source wrote, a row has it in one way. These are texts of one form:

| Form | What it is | It matches |
| --- | --- | --- |
| `ip_address` | An IPv4 or IPv6 address. IPv6 is in the short form of RFC 5952, without the number of an interface, and an IPv4 address that is written as an IPv6 one is written as IPv4. | `^[0-9a-f.:]+$` |
| `md5` | An MD5 hash, in hex. | `^[0-9a-f]{32}$` |
| `sha1` | A SHA-1 hash, in hex. | `^[0-9a-f]{40}$` |
| `sha256` | A SHA-256 hash, in hex. | `^[0-9a-f]{64}$` |
| `sid` | A Windows security identifier. | `^S-1-[0-9]+(-[0-9]+)*$` |
| `user_id` | What a system knows an account by: a Windows security identifier, or the number of a POSIX account. | `^(S-1-[0-9]+(-[0-9]+)*\|[0-9]+)$` |
| `logon_id` | What Windows knows a logon session by until the next start (an LUID), in hex, or the number of another system's session. | `^(0x[0-9a-f]+\|[0-9]+)$` |
| `mac_address` | The address of a network card, six pairs of hex with colons between them. | `^([0-9a-f]{2}:){5}[0-9a-f]{2}$` |
| `volume_id` | The GUID that Windows gives a volume, without braces. | `^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$` |
| `serial_number` | The serial number of a USB device, as in the path of its instance. | `^[0-9A-Z]{4,}$` |
| `protocol` | The name of a network protocol. Zeek may name several, with commas between them. | `^[a-z0-9][a-z0-9._+/,-]*$` |
| `address_family` | The family of a socket's addresses, by the name of its constant. | `^AF_[A-Z0-9_]+$` |
| `domain_name` | A name in the DNS, or an address where a source has that in its place. Capital and small letters are the same there, and the dot of the root is left out. | |
| `file_extension` | The extension of a file's name, without its dot. | `^[^.\\/]+$` |
| `registry_key` | The path of a registry key. It starts with the short name of its hive, where the source names one. | |
| `registry_hive` | The hive a registry key is in, by its short name, or, for a key that was read from a file, what the source calls that file. | |

And these are one word of a list:

| List | What it says | Its words |
| --- | --- | --- |
| `RegistryHive` | The hives of a registry, by the short names that most tools write. | `HKLM`, `HKU`, `HKCU`, `HKCR`, `HKCC` |
| `RegistryValueType` | The type of a registry value, by the name of its constant. The aliases are RECmd's. | `REG_NONE`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_DWORD_BIG_ENDIAN`, `REG_LINK`, `REG_MULTI_SZ`, `REG_RESOURCE_LIST`, `REG_FULL_RESOURCE_DESCRIPTOR`, `REG_RESOURCE_REQUIREMENTS_LIST`, `REG_QWORD` |
| `IntegrityLevel` | How far Windows trusts a process. The aliases are the SIDs of its mandatory label. | `untrusted`, `low`, `medium`, `high`, `system` |
| `NetworkDirection` | Which way a flow goes, as ECS has it, seen from a host or from the edge of a network. | `ingress`, `egress`, `inbound`, `outbound`, `internal`, `external`, `unknown` |
| `LinkConfidence` | How a row was tied to its owning process. | `definitive`, `heuristic` |
| `IdentityScope` | What the guid of a row is made from, where the source gave the record no id. | `intrinsic`, `positional` |
| `RelationshipClass` | How a relationship is known. | `declared`, `derived` |
| `RelationshipConfidence` | How sure a relationship is. | `definitive`, `heuristic`, `inferred` |
| `ContentKind` | What a content node is. | `file_content`, `user_account` |
| `InferredEnd` | The end of a relationship that is an inferred node. | `source`, `target` |
| `RelationshipDirection` | Which end of an edge a row of the lookup index is. | `out`, `in` |
