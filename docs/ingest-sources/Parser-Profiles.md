# Parser profiles

<!-- Made by python -m SSOT.utils.generator.layers. Do not edit: the next run writes over it. -->

What each parser writes, for each class of evidence it reads. This is the model's second layer: the parsers are written in `SSOT/model/schema/profiles.yml`. For one of ours, every field of its record is listed. For any other, the fields are those that the maps read.

- `identity`: it goes into the guid of a row.
- `column`: it goes into a column of a row.
- `kept`: it is only kept, in the row's native record.
- `unread`: no map reads it.

## log2timeline / Plaso

Versions `>=20230717`, JSON Lines. Its home is <https://github.com/log2timeline/plaso>.

### plaso--amcache

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `company_name` | string | column |
| `data_type` | string | kept |
| `display_name` | string | kept |
| `file_identifier` | string | identity |
| `file_reference` | string | kept |
| `full_path` | string | identity |
| `image_hostname` | string | column |
| `key_path` | string | kept |
| `program_identifier` | string | kept |
| `sha256_hash` | string | kept |
| `timestamp_desc` | string | kept |
| `username` | string | column |

### plaso--browser-history

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | identity |
| `data_size` | string | kept |
| `data_type` | string | kept |
| `display_name` | string | identity |
| `fetch_count` | string | kept |
| `from_visit` | string | column |
| `full_path` | string | kept |
| `idx_version` | string | kept |
| `image_hostname` | string | column |
| `ip_address` | string | kept |
| `number_of_hits` | string | kept |
| `received_bytes` | string | column |
| `response_code` | string | column |
| `title` | string | kept |
| `total_bytes` | string | kept |
| `typed` | string | kept |
| `url` | string | identity |
| `visit_count` | string | kept |
| `visit_type` | string | kept |

### plaso--cron-persistence

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `command` | string | identity |
| `data_type` | string | kept |
| `display_name` | string | kept |
| `hostname` | string | column |
| `image_hostname` | string | column |
| `message_body` | string | kept |
| `pid` | string | identity |
| `reporter` | string | kept |
| `sha256_hash` | string | kept |
| `timestamp_desc` | string | kept |
| `username` | string | column |

### plaso--filestat

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `display_name` | string | identity |
| `file_entry_type` | string | kept |
| `file_size` | string | kept |
| `file_system_type` | string | kept |
| `filename` | string | identity |
| `group_identifier` | string | column |
| `image_hostname` | string | column |
| `inode` | string | kept |
| `is_allocated` | string | kept |
| `md5_hash` | string | column |
| `mode` | string | column |
| `number_of_links` | string | kept |
| `owner_identifier` | string | column |
| `sha1_hash` | string | column |
| `sha256_hash` | string | column |
| `timestamp_desc` | string | kept |
| `username` | string | column |
| `volume_id` | string | kept |
| `volume_offset` | string | kept |

### plaso--fseventsd

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | column |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `event_identifier` | string | identity |
| `flags` | string | kept |
| `image_hostname` | string | column |
| `node_identifier` | string | kept |
| `path` | string | identity |
| `sha256_hash` | string | kept |
| `timestamp_desc` | string | kept |
| `volume_id` | string | kept |

### plaso--lnk-jumplists

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | identity |
| `birth_droid_file_identifier` | string | kept |
| `birth_droid_volume_identifier` | string | kept |
| `command_line_arguments` | string | kept |
| `data_type` | string | kept |
| `description` | string | kept |
| `display_name` | string | identity |
| `drive_serial_number` | string | kept |
| `drive_type` | string | kept |
| `droid_file_identifier` | string | kept |
| `droid_volume_identifier` | string | kept |
| `env_var_location` | string | kept |
| `file_attribute_flags` | string | kept |
| `file_size` | string | kept |
| `icon_location` | string | kept |
| `image_hostname` | string | column |
| `link_target` | string | identity |
| `local_path` | string | identity |
| `network_path` | string | identity |
| `relative_path` | string | kept |
| `username` | string | column |
| `volume_label` | string | kept |
| `working_directory` | string | kept |

### plaso--mft

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `display_name` | string | kept |
| `file_attribute_flags` | string | kept |
| `file_reference` | string | identity |
| `filename` | string | column |
| `image_hostname` | string | column |
| `is_allocated` | string | kept |
| `name` | string | column |
| `parent_file_reference` | string | kept |
| `path_hints` | string | kept |
| `timestamp_desc` | string | kept |
| `username` | string | column |
| `volume_id` | string | kept |
| `volume_offset` | string | kept |

### plaso--olecf

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | identity |
| `application` | string | kept |
| `author` | string | column |
| `codepage` | string | kept |
| `comments` | string | kept |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `display_name` | string | identity |
| `image_hostname` | string | column |
| `keywords` | string | kept |
| `last_saved_by` | string | kept |
| `number_of_characters` | string | kept |
| `number_of_pages` | string | kept |
| `number_of_words` | string | kept |
| `revision_number` | string | kept |
| `security` | string | kept |
| `sha256_hash` | string | column |
| `subject` | string | kept |
| `template` | string | kept |
| `timestamp_desc` | string | kept |
| `title` | string | kept |
| `volume_id` | string | kept |
| `volume_offset` | string | kept |

### plaso--pecoff

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | kept |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `display_name` | string | identity |
| `export_dll_name` | string | kept |
| `image_hostname` | string | column |
| `imphash` | string | kept |
| `pe_type` | string | kept |
| `section_names` | string | kept |
| `sha256_hash` | string | identity |
| `timestamp_desc` | string | kept |
| `volume_id` | string | kept |
| `volume_offset` | string | kept |

### plaso--prefetch

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `display_name` | string | kept |
| `executable` | string | identity |
| `image_hostname` | string | column |
| `mapped_files` | string | kept |
| `number_of_volumes` | string | kept |
| `path_hints` | string | kept |
| `prefetch_hash` | string | identity |
| `run_count` | string | kept |
| `sha256_hash` | string | kept |
| `timestamp_desc` | string | kept |
| `username` | string | column |
| `version` | string | kept |
| `volume_device_paths` | string | kept |
| `volume_serial_numbers` | string | kept |

### plaso--recyclebin

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `display_name` | string | identity |
| `drive_number` | string | kept |
| `file_size` | string | kept |
| `image_hostname` | string | column |
| `original_filename` | string | identity |
| `record_index` | string | kept |
| `sha256_hash` | string | kept |
| `username` | string | column |
| `volume_id` | string | kept |
| `volume_offset` | string | kept |

### plaso--registry-hives

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `account_rid` | string | kept |
| `application` | string | kept |
| `build_number` | string | kept |
| `command` | string | kept |
| `comments` | string | kept |
| `configuration` | string | kept |
| `data_type` | string | kept |
| `device_display_name` | string | kept |
| `device_type` | string | kept |
| `display_name` | string | identity |
| `drive_letter` | string | kept |
| `entries` | string | kept |
| `error_control` | string | kept |
| `fullname` | string | kept |
| `handler` | string | kept |
| `image_hostname` | string | column |
| `image_path` | string | column |
| `key_path` | string | identity |
| `login_count` | string | kept |
| `name` | string | column |
| `object_name` | string | column |
| `owner` | string | kept |
| `path` | string | identity |
| `product` | string | kept |
| `product_name` | string | kept |
| `revision` | string | kept |
| `serial` | string | kept |
| `server_name` | string | kept |
| `service_dll` | string | kept |
| `service_pack` | string | kept |
| `service_type` | string | kept |
| `settings` | string | kept |
| `sha256_hash` | string | kept |
| `share_name` | string | kept |
| `source_type` | string | kept |
| `start_type` | string | kept |
| `subkey_name` | string | kept |
| `timestamp_desc` | string | kept |
| `trigger` | string | kept |
| `user_identifier` | string | column |
| `username` | string | column |
| `values` | string | kept |
| `vendor` | string | kept |
| `version` | string | kept |

### plaso--shellbags

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `display_name` | string | column |
| `image_hostname` | string | column |
| `localized_name` | string | kept |
| `long_name` | string | identity |
| `name` | string | identity |
| `origin` | string | identity |
| `sha256_hash` | string | kept |
| `shell_item_path` | string | identity |
| `volume_id` | string | kept |
| `volume_offset` | string | kept |

### plaso--shimcache

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `control_set` | string | kept |
| `data_type` | string | kept |
| `display_name` | string | kept |
| `entry_index` | string | kept |
| `image_hostname` | string | column |
| `key_path` | string | kept |
| `path` | string | identity |
| `sha256_hash` | string | kept |
| `timestamp_desc` | string | kept |
| `username` | string | column |

### plaso--srum

| Field | Kind | Use |
| --- | --- | --- |
| `Timestamp` | timestamp | identity |
| `application` | string | identity |
| `bytes_received` | string | column |
| `bytes_sent` | string | column |
| `data_type` | string | kept |
| `face_time` | string | kept |
| `foreground_bytes_read` | string | kept |
| `foreground_bytes_written` | string | kept |
| `foreground_cycle_time` | string | kept |
| `identifier` | string | kept |
| `interface_luid` | string | identity |
| `user_identifier` | string | identity |

### plaso--syslog-auth

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `authentication_method` | string | kept |
| `data_type` | string | kept |
| `hostname` | string | kept |
| `image_hostname` | string | column |
| `ip_address` | string | column |
| `pid` | string | identity |
| `port` | int | column |
| `protocol` | string | kept |
| `reporter` | string | kept |
| `username` | string | identity |

### plaso--userassist

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `display_name` | string | column |
| `image_hostname` | string | column |
| `key_path` | string | identity |
| `number_of_executions` | string | kept |
| `sha256_hash` | string | kept |
| `timestamp_desc` | string | kept |
| `username` | string | column |
| `value_name` | string | identity |

### plaso--usnjrnl

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | column |
| `data_type` | string | kept |
| `disk_id` | string | kept |
| `display_name` | string | column |
| `file_attribute_flags` | string | kept |
| `file_reference` | string | identity |
| `filename` | string | column |
| `image_hostname` | string | column |
| `offset` | int | kept |
| `parent_file_reference` | string | kept |
| `timestamp_desc` | string | kept |
| `update_reason_flags` | string | kept |
| `update_sequence_number` | string | identity |
| `update_source_flags` | string | kept |
| `username` | string | column |
| `volume_id` | string | kept |
| `volume_offset` | string | kept |

### plaso--utmpx

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `exit_status` | string | kept |
| `hostname` | string | kept |
| `image_hostname` | string | column |
| `ip_address` | string | column |
| `login_type` | string | kept |
| `pid` | string | identity |
| `terminal` | string | identity |
| `terminal_identifier` | string | kept |
| `username` | string | column |

### plaso--wtmp

| Field | Kind | Use |
| --- | --- | --- |
| `Parser` | string | kept |
| `SourceImage` | string | kept |
| `Timestamp` | timestamp | identity |
| `data_type` | string | kept |
| `exit_status` | string | kept |
| `hostname` | string | kept |
| `image_hostname` | string | column |
| `ip_address` | string | column |
| `login_type` | string | kept |
| `pid` | string | identity |
| `terminal` | string | identity |
| `terminal_identifier` | string | kept |
| `username` | string | column |

## EvtxECmd

Versions `>=1.5`, JSON Lines. Its home is <https://github.com/EricZimmerman/evtx>.

### evtxecmd--evtx

| Field | Kind | Use |
| --- | --- | --- |
| `AccountName` | string | column |
| `AddServiceStatus` | string | kept |
| `Address` | string | column |
| `AuthenticationPackageName` | string | column |
| `CallTrace` | string | column |
| `CertIssuerName` | string | kept |
| `CertSerialNumber` | string | kept |
| `CertThumbprint` | string | kept |
| `Channel` | string | identity |
| `ClientAddress` | string | column |
| `ClientName` | string | kept |
| `Code` | string | kept |
| `CommandLine` | string | column |
| `Company` | string | kept |
| `Computer` | string | identity |
| `CreationUtcTime` | string | column |
| `CurrentDirectory` | string | column |
| `Description` | string | kept |
| `DestinationHostname` | string | column |
| `DestinationIp` | string | column |
| `DestinationPort` | string | column |
| `Details` | string | column |
| `DeviceInstanceID` | string | kept |
| `DriverFileName` | string | column |
| `EventId` | int | kept |
| `EventRecordId` | string | identity |
| `EventType` | string | kept |
| `ExecutableInfo` | string | kept |
| `FailureReason` | string | column |
| `FileVersion` | string | kept |
| `GrantedAccess` | string | column |
| `HandleId` | string | kept |
| `Hashes` | string | column |
| `Host` | string | kept |
| `HostProcess` | string | column |
| `Image` | string | column |
| `ImageLoaded` | string | column |
| `ImagePath` | string | column |
| `Initiated` | string | column |
| `IntegrityLevel` | string | column |
| `IpAddress` | string | column |
| `IpPort` | string | column |
| `LocalAddress` | string | kept |
| `LogonGuid` | string | kept |
| `LogonID` | string | column |
| `LogonId` | string | kept |
| `LogonProcessName` | string | column |
| `LogonType` | string | column |
| `MandatoryLabel` | string | column |
| `MapDescription` | string | kept |
| `NewName` | string | kept |
| `NewProcessId` | string | column |
| `NewProcessName` | string | column |
| `NewSd` | string | kept |
| `NewThreadId` | string | column |
| `ObjectName` | string | column |
| `ObjectServer` | string | kept |
| `OldSd` | string | kept |
| `Origin` | string | kept |
| `OriginalFileName` | string | kept |
| `PackageName` | string | column |
| `ParentCommandLine` | string | column |
| `ParentImage` | string | column |
| `ParentProcessGuid` | string | kept |
| `ParentProcessId` | string | column |
| `ParentProcessName` | string | column |
| `ParentUser` | string | kept |
| `Payload` | string | kept |
| `PreAuthType` | string | kept |
| `PrimaryService` | string | kept |
| `PrivilegeList` | string | kept |
| `ProcessGuid` | string | identity |
| `ProcessID` | string | column |
| `ProcessId` | int | column |
| `ProcessName` | string | column |
| `Product` | string | kept |
| `Protocol` | string | column |
| `Provider` | string | kept |
| `ProviderName` | string | kept |
| `ProviderPath` | string | column |
| `Reason` | string | kept |
| `RemoteAddress` | string | kept |
| `RemoteHost` | string | kept |
| `ServerName` | string | column |
| `ServiceAccount` | string | column |
| `ServiceFileName` | string | column |
| `ServiceName` | string | column |
| `ServiceSid` | string | kept |
| `ServiceStartType` | string | kept |
| `ServiceType` | string | kept |
| `SessionID` | string | kept |
| `SessionId` | string | kept |
| `SessionName` | string | kept |
| `Signature` | string | column |
| `SignatureStatus` | string | column |
| `Signed` | string | kept |
| `SourceFile` | string | kept |
| `SourceHostname` | string | column |
| `SourceImage` | string | column |
| `SourceIp` | string | column |
| `SourcePort` | string | column |
| `SourceProcessGUID` | string | column |
| `SourceProcessGuid` | string | column |
| `SourceProcessId` | string | column |
| `SourceUser` | string | column |
| `StartAddress` | string | column |
| `StartFunction` | string | column |
| `StartModule` | string | column |
| `StartType` | string | kept |
| `Status` | string | column |
| `SubStatus` | string | column |
| `SubjectDomainName` | string | column |
| `SubjectLogonId` | string | kept |
| `SubjectUserName` | string | column |
| `SubjectUserSid` | string | column |
| `TSId` | string | kept |
| `TargetDomainName` | string | column |
| `TargetFilename` | string | column |
| `TargetImage` | string | column |
| `TargetLogonId` | string | column |
| `TargetObject` | string | column |
| `TargetProcessGUID` | string | column |
| `TargetProcessGuid` | string | kept |
| `TargetProcessId` | string | column |
| `TargetSid` | string | column |
| `TargetUserName` | string | column |
| `TargetUserSid` | string | column |
| `TicketEncryptionType` | string | kept |
| `TicketOptions` | string | kept |
| `TimeCreated` | timestamp | column |
| `TokenElevationType` | string | kept |
| `TransmittedServices` | string | kept |
| `User` | string | column |
| `UserId` | string | kept |
| `UserName` | string | column |
| `UserSid` | string | column |
| `UtcTime` | string | kept |
| `Workstation` | string | column |
| `WorkstationName` | string | column |
| `bytesTotal` | string | kept |
| `bytesTransferred` | string | column |
| `fileTime` | string | kept |
| `name` | string | kept |
| `param1` | string | column |
| `param2` | string | kept |
| `param3` | string | kept |
| `param4` | string | column |
| `peer` | string | kept |
| `transferId` | string | kept |
| `url` | string | column |

## Zeek

Versions `>=5.0`, JSON Lines. Its home is <https://zeek.org>.

### zeek--zeek-logs

| Field | Kind | Use |
| --- | --- | --- |
| `_zc_end_time` | string | column |
| `_zc_packet_count` | string | column |
| `analyzers` | string | kept |
| `answers` | string | kept |
| `basic_constraints.ca` | string | kept |
| `cert_chain_fps` | string | kept |
| `cert_chain_fuids` | string | kept |
| `certificate.issuer` | string | kept |
| `certificate.key_alg` | string | kept |
| `certificate.key_length` | int | kept |
| `certificate.key_type` | string | kept |
| `certificate.not_valid_after` | timestamp | kept |
| `certificate.not_valid_before` | timestamp | kept |
| `certificate.serial` | string | kept |
| `certificate.sig_alg` | string | kept |
| `certificate.subject` | string | kept |
| `certificate.version` | string | kept |
| `cipher` | string | kept |
| `client_cert` | string | kept |
| `client_cert_chain_fps` | string | kept |
| `conn_state` | string | kept |
| `curve` | string | kept |
| `date` | string | column |
| `established` | bool | kept |
| `filename` | string | column |
| `fingerprint` | string | identity |
| `from` | string | column |
| `fuid` | string | identity |
| `fuids` | string | kept |
| `helo` | string | kept |
| `history` | string | column |
| `host` | string | column |
| `host_cert` | string | kept |
| `id.orig_h` | string | column |
| `id.orig_p` | int | column |
| `id.resp_h` | string | column |
| `id.resp_p` | int | column |
| `is_orig` | bool | kept |
| `ja3` | string | kept |
| `ja3s` | string | kept |
| `last_reply` | string | kept |
| `mailfrom` | string | column |
| `md5` | string | column |
| `method` | string | kept |
| `mime_type` | string | column |
| `missed_bytes` | string | kept |
| `next_protocol` | string | kept |
| `orig_bytes` | int | column |
| `orig_fuids` | string | kept |
| `orig_mime_types` | string | kept |
| `origin` | string | kept |
| `path` | string | column |
| `proto` | string | column |
| `qtype_name` | string | kept |
| `query` | string | column |
| `rcode_name` | string | kept |
| `rcptto` | string | column |
| `referrer` | string | column |
| `reply_to` | string | column |
| `request_body_len` | int | column |
| `resp_bytes` | int | column |
| `resp_filenames` | string | kept |
| `resp_fuids` | string | kept |
| `resp_mime_types` | string | kept |
| `response_body_len` | int | column |
| `resumed` | bool | kept |
| `san.dns` | string | kept |
| `seen_bytes` | int | kept |
| `server_name` | string | column |
| `service` | string | column |
| `sha1` | string | column |
| `sha256` | string | column |
| `sni_matches_cert` | string | kept |
| `source` | string | kept |
| `ssl_history` | string | kept |
| `status_code` | int | column |
| `status_msg` | string | kept |
| `subject` | string | column |
| `tags` | string | kept |
| `tls` | string | kept |
| `to` | string | column |
| `total_bytes` | int | kept |
| `trans_depth` | int | identity |
| `trans_id` | string | identity |
| `ts` | timestamp | column |
| `uid` | string | identity |
| `uri` | string | column |
| `user_agent` | string | column |
| `username` | string | kept |
| `validation_status` | string | kept |
| `version` | string | column |

## RECmd

Versions `>=2.0`, CSV. Its home is <https://github.com/EricZimmerman/RECmd>.

### recmd--registry-hives

| Field | Kind | Use |
| --- | --- | --- |
| `Category` | string | kept |
| `Comment` | string | kept |
| `Deleted` | string | kept |
| `Description` | string | kept |
| `HivePath` | string | identity |
| `HiveType` | string | column |
| `Host` | string | kept |
| `KeyPath` | string | identity |
| `LastWriteTimestamp` | string | column |
| `Origin` | string | kept |
| `Recursive` | string | kept |
| `ValueData` | string | column |
| `ValueData2` | string | column |
| `ValueData3` | string | column |
| `ValueName` | string | identity |
| `ValueType` | string | column |

## JLECmd

Versions `>=1.5`, CSV. Its home is <https://github.com/EricZimmerman/JLECmd>.

### jlecmd--lnk-jumplists

| Field | Kind | Use |
| --- | --- | --- |
| `AppDescription` | string | kept |
| `AppId` | string | kept |
| `CreatedOn` | string | kept |
| `EntryNumber` | string | identity |
| `Hostname` | string | column |
| `InteractionCount` | string | kept |
| `LastModified` | string | column |
| `MRUPosition` | string | kept |
| `MacAddress` | string | kept |
| `Path` | string | column |
| `Pinned` | string | kept |
| `SourceFile` | string | identity |
| `VolumeDroid` | string | kept |

## prefetch_dump

Versions `==0.2.0`, JSON Lines. Its home is <https://github.com/Get-Sybers/gowindowlicker>.

### prefetch-dump--prefetch

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `SourceFilename` | string | kept | gowindowlicker prefetch/tool.go:52 |
| `SourceModified` | timestamp | kept | gowindowlicker prefetch/tool.go:53 |
| `Executable` | string | identity | gowindowlicker prefetch/tool.go:54 |
| `Path` | string | column | gowindowlicker prefetch/tool.go:55 |
| `Hash` | string | identity | gowindowlicker prefetch/tool.go:56 |
| `Version` | string | kept | gowindowlicker prefetch/tool.go:57 |
| `FileSize` | int | kept | gowindowlicker prefetch/tool.go:58 |
| `RunCount` | int | kept | gowindowlicker prefetch/tool.go:59 |
| `LastRun` | timestamp | column | gowindowlicker prefetch/tool.go:60 |
| `PreviousRuns` | array | kept | gowindowlicker prefetch/tool.go:61 |
| `FilesAccessed` | array | kept | gowindowlicker prefetch/tool.go:62 |

## ese_dump

Versions `==0.2.0`, JSON Lines. Its home is <https://github.com/Get-Sybers/gowindowlicker>.

It writes more than its fields: the columns of the ESE table, as go-ese decoded them. They differ from table to table.

### ese-dump--srum

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `SourceDb` | string | unread | gowindowlicker ese/tool.go:304 |
| `Table` | string | kept | gowindowlicker ese/tool.go:307 |
| `TableAlias` | string | kept | gowindowlicker ese/tool.go:308 |
| `AppIdName` | string | column | gowindowlicker ese/tool.go:230 |
| `UserIdName` | string | column | gowindowlicker ese/tool.go:230 |

## anamnesis (MemProcFS)

Versions `==2.0.0`, JSON. Its home is <https://github.com/Get-Sybers/Anamnesis>.

It has no class yet: it reads memory, and no class is of that domain. Byakugan takes the rows of its car.db as they are (go/anamnesis), without a map.

### anamnesis--unrouted

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `car_object` | string | unread | anamnesis internal/normalize/normalize.go:296 |
| `car_action` | string | unread | anamnesis internal/normalize/normalize.go:297 |
| `timestamp` | timestamp | unread | anamnesis internal/normalize/normalize.go:298 |
| `guid` | string | unread | anamnesis internal/normalize/normalize.go:299 |
| `owning_pid` | int | unread | anamnesis internal/normalize/normalize.go:300 |
| `owning_offset` | int | unread | anamnesis internal/normalize/normalize.go:301 |
| `parent_pid` | int | unread | anamnesis internal/normalize/normalize.go:302 |
| `owning_guid` | string | unread | anamnesis internal/normalize/normalize.go:303 |
| `parent_guid` | string | unread | anamnesis internal/normalize/normalize.go:304 |
| `link_confidence` | string | unread | anamnesis internal/normalize/normalize.go:305 |
| `source_plugin` | string | unread | anamnesis internal/normalize/normalize.go:306 |
| `source_image` | string | unread | anamnesis internal/pipeline/pipeline.go:78 |
| `native` | object | unread | anamnesis internal/store/store.go:134 |

## godaemonhunter

Versions `==0.2.0`, JSON Lines. Its home is <https://github.com/Get-Sybers/godaemonhunter>.

It has no class yet: the class journal is held, because no map reads the binary journal.

### godaemonhunter--unrouted

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `MachineID` | string | unread | godaemonhunter journal/tool.go:45 |
| `BootID` | string | unread | godaemonhunter journal/tool.go:46 |
| `Seqnum` | int | unread | godaemonhunter journal/tool.go:47 |
| `MonotonicUS` | int | unread | godaemonhunter journal/tool.go:48 |
| `Message` | string | unread | godaemonhunter journal/tool.go:49 |
| `Priority` | string | unread | godaemonhunter journal/tool.go:50 |
| `Facility` | string | unread | godaemonhunter journal/tool.go:51 |
| `Identifier` | string | unread | godaemonhunter journal/tool.go:52 |
| `PID` | string | unread | godaemonhunter journal/tool.go:53 |
| `UID` | string | unread | godaemonhunter journal/tool.go:54 |
| `UIDName` | string | unread | godaemonhunter journal/tool.go:55 |
| `GID` | string | unread | godaemonhunter journal/tool.go:56 |
| `GIDName` | string | unread | godaemonhunter journal/tool.go:57 |
| `Comm` | string | unread | godaemonhunter journal/tool.go:58 |
| `Exe` | string | unread | godaemonhunter journal/tool.go:59 |
| `Cmdline` | string | unread | godaemonhunter journal/tool.go:60 |
| `SystemdUnit` | string | unread | godaemonhunter journal/tool.go:61 |
| `UserUnit` | string | unread | godaemonhunter journal/tool.go:62 |
| `Hostname` | string | unread | godaemonhunter journal/tool.go:63 |
| `Transport` | string | unread | godaemonhunter journal/tool.go:64 |
| `AuditSession` | string | unread | godaemonhunter journal/tool.go:65 |
| `Fields` | object | unread | godaemonhunter journal/tool.go:72 |
| `Truncated` | bool | unread | godaemonhunter journal/tool.go:73 |

## gopinfo

Versions `==0.2.0`, JSON Lines. Its home is <https://github.com/Get-Sybers/gopinfo>.

It has no class yet: it is no parser. It is the head that every record of godaemonhunter starts with.

### gopinfo--unrouted

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `Tool` | string | unread | gopinfo record/record.go:75 |
| `ToolVersion` | string | unread | gopinfo record/record.go:76 |
| `RecordType` | string | unread | gopinfo record/record.go:77 |
| `SourceFilename` | string | unread | gopinfo record/record.go:78 |
| `SourceModified` | timestamp | unread | gopinfo record/record.go:79 |
| `EventTime` | timestamp | unread | gopinfo record/record.go:80 |
| `TimeKind` | string | unread | gopinfo record/record.go:81 |
| `Origin.Image` | string | unread | gopinfo record/record.go:32 |
| `Origin.Volume` | string | unread | gopinfo record/record.go:33 |
| `Origin.FSUUID` | string | unread | gopinfo record/record.go:36 |
| `Origin.Label` | string | unread | gopinfo record/record.go:37 |
| `Origin.Path` | string | unread | gopinfo record/record.go:38 |
| `Origin.Inode` | int | unread | gopinfo record/record.go:39 |
| `Snapshot.Backend` | string | unread | gopinfo record/record.go:45 |
| `Snapshot.ID` | string | unread | gopinfo record/record.go:46 |
| `Snapshot.Name` | string | unread | gopinfo record/record.go:47 |
| `Snapshot.Time` | timestamp | unread | gopinfo record/record.go:48 |
| `Residue.Kind` | string | unread | gopinfo record/record.go:54 |
| `Residue.Detail` | string | unread | gopinfo record/record.go:55 |
| `Host.Hostname` | string | unread | gopinfo record/record.go:63 |
| `Host.MachineID` | string | unread | gopinfo record/record.go:64 |
| `Host.OS` | string | unread | gopinfo record/record.go:65 |
| `Host.Timezone` | string | unread | gopinfo record/record.go:66 |

## gowindowlicker_evtx

Versions `==0.2.0`, JSON Lines. Its home is <https://github.com/Get-Sybers/gowindowlicker>.

It can take the place of EvtxECmd; no map reads it yet.

### goevtx--evtx

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `EventId` | int | unread | gowindowlicker evtx/tool.go:58 |
| `Level` | int | unread | gowindowlicker evtx/tool.go:59 |
| `Provider` | string | unread | gowindowlicker evtx/tool.go:60 |
| `Channel` | string | unread | gowindowlicker evtx/tool.go:61 |
| `Computer` | string | unread | gowindowlicker evtx/tool.go:62 |
| `EventRecordId` | int | unread | gowindowlicker evtx/tool.go:63 |
| `TimeCreated` | timestamp | unread | gowindowlicker evtx/tool.go:64 |
| `UserId` | string | unread | gowindowlicker evtx/tool.go:65 |
| `MapDescription` | string | unread | gowindowlicker evtx/tool.go:66 |
| `SourceFile` | string | unread | gowindowlicker evtx/tool.go:67 |
| `Payload` | string | unread | gowindowlicker evtx/tool.go:68 |

## gowindowlicker_mft

Versions `==0.2.0`, JSON Lines. Its home is <https://github.com/Get-Sybers/gowindowlicker>.

It can take the place of log2timeline / Plaso; no map reads it yet.

### gomft--mft

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `EntryNumber` | int | unread | gowindowlicker mft/tool.go:62 |
| `SequenceNumber` | int | unread | gowindowlicker mft/tool.go:63 |
| `InUse` | bool | unread | gowindowlicker mft/tool.go:64 |
| `ParentEntryNumber` | int | unread | gowindowlicker mft/tool.go:65 |
| `ParentSequenceNumber` | int | unread | gowindowlicker mft/tool.go:66 |
| `ParentPath` | string | unread | gowindowlicker mft/tool.go:67 |
| `FileName` | string | unread | gowindowlicker mft/tool.go:68 |
| `Extension` | string | unread | gowindowlicker mft/tool.go:69 |
| `FileSize` | int | unread | gowindowlicker mft/tool.go:70 |
| `ReferenceCount` | int | unread | gowindowlicker mft/tool.go:71 |
| `IsDirectory` | bool | unread | gowindowlicker mft/tool.go:72 |
| `HasAds` | bool | unread | gowindowlicker mft/tool.go:73 |
| `NameType` | string | unread | gowindowlicker mft/tool.go:74 |
| `SiFlags` | string | unread | gowindowlicker mft/tool.go:75 |
| `SI<FN` | bool | unread | gowindowlicker mft/tool.go:76 |
| `uSecZeros` | bool | unread | gowindowlicker mft/tool.go:77 |
| `LogfileSequenceNumber` | int | unread | gowindowlicker mft/tool.go:78 |
| `Created0x10` | timestamp | unread | gowindowlicker mft/tool.go:79 |
| `Created0x30` | timestamp | unread | gowindowlicker mft/tool.go:80 |
| `LastModified0x10` | timestamp | unread | gowindowlicker mft/tool.go:81 |
| `LastModified0x30` | timestamp | unread | gowindowlicker mft/tool.go:82 |
| `LastRecordChange0x10` | timestamp | unread | gowindowlicker mft/tool.go:83 |
| `LastRecordChange0x30` | timestamp | unread | gowindowlicker mft/tool.go:84 |
| `LastAccess0x10` | timestamp | unread | gowindowlicker mft/tool.go:85 |
| `LastAccess0x30` | timestamp | unread | gowindowlicker mft/tool.go:86 |
