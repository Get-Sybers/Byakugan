# Parser profiles

<!-- Made by python -m SSOT.utils.generator.evidence_pages. Do not edit: the next run writes over it. -->

What each parser writes, for each class of evidence it reads, and which maps read its files. This is the model's second layer: the parsers are written in `SSOT/model/schema/profiles.yml`. For one of ours, every field of its record is listed. For any other, the fields are those that the maps read.

- `identity`: it goes into the guid of a row.
- `column`: it goes into a column of a row.
- `kept`: it is only kept, in the row's native record.
- `unread`: no map reads it.
- `as it is`: it is finished CAR, and goes in without a map.

## log2timeline / Plaso

log2timeline / Plaso project, <https://github.com/log2timeline/plaso>, versions `>=20230717`. It writes JSON Lines.

The adapter `l2t_winevt` turns some of its files into the record of EvtxECmd.

| In the name of a file | Read by |
| --- | --- |
| `.L2tCron` | `plaso_exec_cron` |
| `.L2tEsedb` | `l2t_srum` |
| `.L2tFilestat` | `l2t_filestat` |
| `.L2tFirefoxCache` | `l2t_firefox_cache` |
| `.L2tFseventsd` | `plaso_fseventsd` |
| `.L2tJavaIdx` | `l2t_javaidx` |
| `.L2tLnk` | `l2t_lnk`, `plaso_shellitem` |
| `.L2tMft` | `l2t_mft` |
| `.L2tMsiecf` | `l2t_msiecf` |
| `.L2tOlecf` | `plaso_olecf` |
| `.L2tPe` | `plaso_pecoff` |
| `.L2tPrefetch` | `plaso_exec_prefetch` |
| `.L2tRecycleBin` | `l2t_recyclebin` |
| `.L2tRecycleBinInfo2` | `l2t_recyclebin` |
| `.L2tRplog` | no map: restore-point information, and no CAR object |
| `.L2tSqlite` | `l2t_firefox_places` |
| `.L2tSyslog` | `plaso_exec_cron`, `l2t_text` |
| `.L2tText` | `l2t_text` |
| `.L2tUsnjrnl` | `l2t_usnjrnl` |
| `.L2tUtmp` | `l2t_utmp` |
| `.L2tUtmpx` | `l2t_utmpx` |
| `.L2tWinevt` | `l2t_winevt` |
| `.L2tWinevtx` | `l2t_winevt` |
| `.L2tWinreg` | `plaso_exec_winreg`, `plaso_registry`, `plaso_shellitem`, `plaso_services`, `plaso_service_drivers` |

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

Eric Zimmerman (EZ Tools), <https://github.com/EricZimmerman/evtx>, versions `>=1.5`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `_EvtxECmd_Output` | `evtx_security`, `evtx_security_sessions`, `evtx_process`, `evtx_services`, `evtx_sysmon`, `evtx_bits`, `evtx_rdp`, `evtx_more`, `evtx_kerberos_ntlm` |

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

## RECmd

Eric Zimmerman (EZ Tools), <https://github.com/EricZimmerman/RECmd>, versions `>=2.0`. It writes CSV.

| In the name of a file | Read by |
| --- | --- |
| `_RECmd_Batch_` | `recmd_batch` |
| `recmd_batch.json` | `recmd_batch` |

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

Eric Zimmerman (EZ Tools), <https://github.com/EricZimmerman/JLECmd>, versions `>=1.5`. It writes CSV.

| In the name of a file | Read by |
| --- | --- |
| `jlecmd_AutomaticDestinations` | `jlecmd_dest` |
| `jlecmd_CustomDestinations` | no map: pinned items, with no time of use |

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

## LECmd

Eric Zimmerman (EZ Tools), <https://github.com/EricZimmerman/LECmd>. It writes CSV.

| In the name of a file | Read by |
| --- | --- |
| `_LECmd_Output` | no map: Plaso's map reads the same shortcuts |

## Zeek

The Zeek Project, <https://zeek.org>, versions `>=5.0`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `conn.json` | `zeek_conn` |
| `dhcp.json` | no map: a detail of a flow, and no CAR object of its own |
| `dns.json` | `zeek_dns` |
| `files.json` | `zeek_files` |
| `http.json` | `zeek_http` |
| `ntp.json` | no map: a detail of a flow, and no CAR object of its own |
| `ocsp.json` | no map: a detail of a flow, and no CAR object of its own |
| `packet_filter.json` | no map: a detail of a flow, and no CAR object of its own |
| `pe.json` | no map: a detail of a flow, and no CAR object of its own |
| `smtp.json` | `zeek_smtp` |
| `snmp.json` | no map: a detail of a flow, and no CAR object of its own |
| `ssl.json` | `zeek_ssl` |
| `weird.json` | no map: a detail of a flow, and no CAR object of its own |
| `x509.json` | `zeek_x509` |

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

## goprefetch

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `PrefetchDump_Output` | `prefetch_dump` |
| `goprefetch.jsonl` | `prefetch_dump` |

### goprefetch--prefetch

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `SourceFilename` | string | kept | gowindowlicker prefetch/tool.go:53 |
| `SourceModified` | timestamp | kept | gowindowlicker prefetch/tool.go:54 |
| `Executable` | string | identity | gowindowlicker prefetch/tool.go:55 |
| `Path` | string | column | gowindowlicker prefetch/tool.go:56 |
| `Hash` | string | identity | gowindowlicker prefetch/tool.go:57 |
| `Version` | string | kept | gowindowlicker prefetch/tool.go:58 |
| `FileSize` | int | kept | gowindowlicker prefetch/tool.go:59 |
| `RunCount` | int | kept | gowindowlicker prefetch/tool.go:60 |
| `LastRun` | timestamp | column | gowindowlicker prefetch/tool.go:61 |
| `PreviousRuns` | array | kept | gowindowlicker prefetch/tool.go:62 |
| `FilesAccessed` | array | kept | gowindowlicker prefetch/tool.go:63 |
| `Origin` | object | kept | gowindowlicker origin/origin.go:53 |
| `Host` | object | kept | gowindowlicker origin/origin.go:54 |

## goese

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

It writes more than its fields: the columns of the ESE table, as go-ese decoded them. They differ from table to table.

| In the name of a file | Read by |
| --- | --- |
| `ApplicationResourceUsage` | `esedump_srum` |
| `NetworkDataUsage` | `esedump_srum` |
| `goese.jsonl` | no map: the index of the tables it wrote |

### goese--srum

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `SourceDb` | string | unread | gowindowlicker ese/tool.go:306 |
| `Table` | string | kept | gowindowlicker ese/tool.go:308 |
| `TableAlias` | string | kept | gowindowlicker ese/tool.go:310 |
| `AppIdName` | string | column | gowindowlicker ese/tool.go:225 |
| `UserIdName` | string | column | gowindowlicker ese/tool.go:225 |
| `Origin` | object | kept | gowindowlicker ese/tool.go:325 |
| `Host` | object | kept | gowindowlicker ese/tool.go:328 |

## gorb

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `gorb.jsonl` | `gorb` |

### gorb--recyclebin

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `SourceName` | string | identity | gowindowlicker rb/tool.go:65 |
| `FileType` | string | kept | gowindowlicker rb/tool.go:66 |
| `FileName` | string | column | gowindowlicker rb/tool.go:67 |
| `FileSize` | int | kept | gowindowlicker rb/tool.go:68 |
| `DeletedOn` | timestamp | column | gowindowlicker rb/tool.go:69 |
| `Origin` | object | kept | gowindowlicker origin/origin.go:53 |
| `Host` | object | kept | gowindowlicker origin/origin.go:54 |

## goamcache

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `goamcache.jsonl` | `goamcache` |

### goamcache--amcache

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `FileKeyLastWriteTimestamp` | timestamp | identity | gowindowlicker amcache/tool.go:55 |
| `ProgramId` | string | kept | gowindowlicker amcache/tool.go:56 |
| `SHA1` | string | column | gowindowlicker amcache/tool.go:57 |
| `FullPath` | string | identity | gowindowlicker amcache/tool.go:58 |
| `Name` | string | kept | gowindowlicker amcache/tool.go:59 |
| `FileExtension` | string | kept | gowindowlicker amcache/tool.go:60 |
| `Publisher` | string | kept | gowindowlicker amcache/tool.go:61 |
| `ProductName` | string | kept | gowindowlicker amcache/tool.go:62 |
| `Version` | string | kept | gowindowlicker amcache/tool.go:63 |
| `ProductVersion` | string | kept | gowindowlicker amcache/tool.go:64 |
| `BinFileVersion` | string | kept | gowindowlicker amcache/tool.go:65 |
| `BinaryType` | string | kept | gowindowlicker amcache/tool.go:66 |
| `LinkDate` | string | kept | gowindowlicker amcache/tool.go:67 |
| `Size` | int | kept | gowindowlicker amcache/tool.go:68 |
| `Origin` | object | kept | gowindowlicker origin/origin.go:53 |
| `Host` | object | kept | gowindowlicker origin/origin.go:54 |

## goappcompat

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `goappcompat.jsonl` | `goappcompat` |

### goappcompat--shimcache

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `ControlSet` | int | identity | gowindowlicker appcompat/tool.go:62 |
| `CacheEntryPosition` | int | identity | gowindowlicker appcompat/tool.go:63 |
| `Path` | string | column | gowindowlicker appcompat/tool.go:64 |
| `LastModifiedTimeUTC` | timestamp | column | gowindowlicker appcompat/tool.go:65 |
| `SourceFile` | string | identity | gowindowlicker appcompat/tool.go:66 |
| `Origin` | object | kept | gowindowlicker origin/origin.go:53 |
| `Host` | object | kept | gowindowlicker origin/origin.go:54 |

## gole

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `gole.jsonl` | `gole_create`, `gole_modify`, `gole_read` |

### gole--lnk-jumplists

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `SourceFile` | string | identity | gowindowlicker le/tool.go:56 |
| `SourceModified` | timestamp | kept | gowindowlicker le/tool.go:62 |
| `SourceAccessed` | timestamp | kept | gowindowlicker le/tool.go:63 |
| `TargetCreated` | timestamp | column | gowindowlicker le/tool.go:64 |
| `TargetModified` | timestamp | column | gowindowlicker le/tool.go:65 |
| `TargetAccessed` | timestamp | column | gowindowlicker le/tool.go:66 |
| `FileSize` | int | kept | gowindowlicker le/tool.go:67 |
| `Name` | string | kept | gowindowlicker le/tool.go:68 |
| `RelativePath` | string | kept | gowindowlicker le/tool.go:69 |
| `WorkingDirectory` | string | kept | gowindowlicker le/tool.go:70 |
| `Arguments` | string | kept | gowindowlicker le/tool.go:71 |
| `IconLocation` | string | kept | gowindowlicker le/tool.go:72 |
| `LocalPath` | string | column | gowindowlicker le/tool.go:73 |
| `CommonPath` | string | kept | gowindowlicker le/tool.go:74 |
| `TargetIDAbsolutePath` | string | column | gowindowlicker le/tool.go:75 |
| `HeaderFlags` | string | kept | gowindowlicker le/tool.go:76 |
| `FileAttributes` | string | kept | gowindowlicker le/tool.go:77 |
| `Origin` | object | kept | gowindowlicker origin/origin.go:53 |
| `Host` | object | kept | gowindowlicker origin/origin.go:54 |

## goevtx

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

Its record is that of EvtxECmd, whose maps read it.

| In the name of a file | Read by |
| --- | --- |
| `goevtx.jsonl` | `evtx_security`, `evtx_security_sessions`, `evtx_process`, `evtx_services`, `evtx_sysmon`, `evtx_bits`, `evtx_rdp`, `evtx_more`, `evtx_kerberos_ntlm` |

### goevtx--evtx

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `EventId` | int | kept | gowindowlicker evtx/tool.go:59 |
| `Level` | int | unread | gowindowlicker evtx/tool.go:60 |
| `Provider` | string | kept | gowindowlicker evtx/tool.go:61 |
| `Channel` | string | identity | gowindowlicker evtx/tool.go:62 |
| `Computer` | string | identity | gowindowlicker evtx/tool.go:63 |
| `EventRecordId` | int | identity | gowindowlicker evtx/tool.go:64 |
| `TimeCreated` | timestamp | column | gowindowlicker evtx/tool.go:65 |
| `UserId` | string | kept | gowindowlicker evtx/tool.go:66 |
| `MapDescription` | string | kept | gowindowlicker evtx/tool.go:67 |
| `SourceFile` | string | kept | gowindowlicker evtx/tool.go:68 |
| `Payload` | string | identity | gowindowlicker evtx/tool.go:69 |
| `Origin` | object | kept | gowindowlicker origin/origin.go:53 |
| `Host` | object | kept | gowindowlicker origin/origin.go:54 |

## gore

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

Its record is that of RECmd, whose maps read it.

| In the name of a file | Read by |
| --- | --- |
| `gore.jsonl` | `recmd_batch` |

### gore--registry-hives

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `HivePath` | string | identity | gowindowlicker re/tool.go:72 |
| `HiveType` | string | column | gowindowlicker re/tool.go:73 |
| `Category` | string | kept | gowindowlicker re/tool.go:74 |
| `Description` | string | kept | gowindowlicker re/tool.go:75 |
| `Comment` | string | kept | gowindowlicker re/tool.go:76 |
| `KeyPath` | string | identity | gowindowlicker re/tool.go:77 |
| `ValueName` | string | identity | gowindowlicker re/tool.go:78 |
| `ValueType` | string | column | gowindowlicker re/tool.go:79 |
| `ValueData` | string | column | gowindowlicker re/tool.go:80 |
| `LastWriteTimestamp` | timestamp | column | gowindowlicker re/tool.go:81 |
| `Recursive` | bool | kept | gowindowlicker re/tool.go:82 |
| `Deleted` | bool | kept | gowindowlicker re/tool.go:83 |
| `Origin` | object | kept | gowindowlicker origin/origin.go:53 |
| `Host` | object | kept | gowindowlicker origin/origin.go:54 |

## gojle

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

Its record is that of JLECmd, whose maps read it.

| In the name of a file | Read by |
| --- | --- |
| `gojle.jsonl` | `jlecmd_dest` |

### gojle--lnk-jumplists

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `AppId.AppId` | string | kept | gowindowlicker jle/tool.go:77 |
| `AppId.Description` | string | kept | gowindowlicker jle/tool.go:78 |
| `SourceFile` | string | identity | gowindowlicker jle/tool.go:83 |
| `DestListEntries.Path` | string | column | gowindowlicker jle/tool.go:64 |
| `DestListEntries.EntryNumber` | int | identity | gowindowlicker jle/tool.go:65 |
| `DestListEntries.CreatedOn` | timestamp | kept | gowindowlicker jle/tool.go:66 |
| `DestListEntries.LastModified` | timestamp | column | gowindowlicker jle/tool.go:67 |
| `DestListEntries.Hostname` | string | column | gowindowlicker jle/tool.go:68 |
| `DestListEntries.InteractionCount` | float | kept | gowindowlicker jle/tool.go:69 |
| `DestListEntries.MRUPosition` | int | kept | gowindowlicker jle/tool.go:70 |
| `DestListEntries.Pinned` | bool | kept | gowindowlicker jle/tool.go:71 |
| `DestListEntries.MacAddress` | string | kept | gowindowlicker jle/tool.go:72 |
| `DestListEntries.VolumeDroid` | string | kept | gowindowlicker jle/tool.go:73 |
| `Origin` | object | unread | gowindowlicker origin/origin.go:53 |
| `Host` | object | unread | gowindowlicker origin/origin.go:54 |

## gomft

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `gomft.jsonl` | no map: an entry of a raw $MFT has no map yet |

### gomft--mft

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `EntryNumber` | int | unread | gowindowlicker mft/tool.go:63 |
| `SequenceNumber` | int | unread | gowindowlicker mft/tool.go:64 |
| `InUse` | bool | unread | gowindowlicker mft/tool.go:65 |
| `ParentEntryNumber` | int | unread | gowindowlicker mft/tool.go:66 |
| `ParentSequenceNumber` | int | unread | gowindowlicker mft/tool.go:67 |
| `ParentPath` | string | unread | gowindowlicker mft/tool.go:68 |
| `FileName` | string | unread | gowindowlicker mft/tool.go:69 |
| `Extension` | string | unread | gowindowlicker mft/tool.go:70 |
| `FileSize` | int | unread | gowindowlicker mft/tool.go:71 |
| `ReferenceCount` | int | unread | gowindowlicker mft/tool.go:72 |
| `IsDirectory` | bool | unread | gowindowlicker mft/tool.go:73 |
| `HasAds` | bool | unread | gowindowlicker mft/tool.go:74 |
| `NameType` | string | unread | gowindowlicker mft/tool.go:75 |
| `SiFlags` | string | unread | gowindowlicker mft/tool.go:76 |
| `SI<FN` | bool | unread | gowindowlicker mft/tool.go:77 |
| `uSecZeros` | bool | unread | gowindowlicker mft/tool.go:78 |
| `LogfileSequenceNumber` | int | unread | gowindowlicker mft/tool.go:79 |
| `Created0x10` | timestamp | unread | gowindowlicker mft/tool.go:80 |
| `Created0x30` | timestamp | unread | gowindowlicker mft/tool.go:81 |
| `LastModified0x10` | timestamp | unread | gowindowlicker mft/tool.go:82 |
| `LastModified0x30` | timestamp | unread | gowindowlicker mft/tool.go:83 |
| `LastRecordChange0x10` | timestamp | unread | gowindowlicker mft/tool.go:84 |
| `LastRecordChange0x30` | timestamp | unread | gowindowlicker mft/tool.go:85 |
| `LastAccess0x10` | timestamp | unread | gowindowlicker mft/tool.go:86 |
| `LastAccess0x30` | timestamp | unread | gowindowlicker mft/tool.go:87 |
| `Origin` | object | unread | gowindowlicker origin/origin.go:53 |
| `Host` | object | unread | gowindowlicker origin/origin.go:54 |

## gosbe

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `gosbe.jsonl` | no map: a shellbag has no map yet |

### gosbe--shellbags

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `HivePath` | string | unread | gowindowlicker sbe/tool.go:50 |
| `BagPath` | string | unread | gowindowlicker sbe/tool.go:51 |
| `Slot` | int | unread | gowindowlicker sbe/tool.go:52 |
| `NodeSlot` | int | unread | gowindowlicker sbe/tool.go:53 |
| `MRUPosition` | int | unread | gowindowlicker sbe/tool.go:54 |
| `ShellType` | string | unread | gowindowlicker sbe/tool.go:55 |
| `Value` | string | unread | gowindowlicker sbe/tool.go:56 |
| `AbsolutePath` | string | unread | gowindowlicker sbe/tool.go:57 |
| `LastWriteTime` | timestamp | unread | gowindowlicker sbe/tool.go:58 |
| `Origin` | object | unread | gowindowlicker origin/origin.go:53 |
| `Host` | object | unread | gowindowlicker origin/origin.go:54 |

## gowxt

Get-Sybers, <https://github.com/Get-Sybers/gowindowlicker>, versions `==0.3.3`. It writes JSON Lines.

| In the name of a file | Read by |
| --- | --- |
| `gowxt.jsonl` | no map: an activity of the Timeline has no map yet |

### gowxt--activities-timeline

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `SourceFile` | string | unread | gowindowlicker wxt/tool.go:54 |
| `Id` | string | unread | gowindowlicker wxt/tool.go:55 |
| `Executable` | string | unread | gowindowlicker wxt/tool.go:56 |
| `DisplayText` | string | unread | gowindowlicker wxt/tool.go:57 |
| `ContentInfo` | string | unread | gowindowlicker wxt/tool.go:58 |
| `ActivityType` | int | unread | gowindowlicker wxt/tool.go:59 |
| `StartTime` | timestamp | unread | gowindowlicker wxt/tool.go:60 |
| `EndTime` | timestamp | unread | gowindowlicker wxt/tool.go:61 |
| `Duration` | string | unread | gowindowlicker wxt/tool.go:62 |
| `LastModifiedTime` | timestamp | unread | gowindowlicker wxt/tool.go:63 |
| `ExpirationTime` | timestamp | unread | gowindowlicker wxt/tool.go:64 |
| `IsLocalOnly` | int | unread | gowindowlicker wxt/tool.go:65 |
| `PlatformDeviceId` | string | unread | gowindowlicker wxt/tool.go:66 |
| `PackageIdHash` | string | unread | gowindowlicker wxt/tool.go:67 |
| `ETag` | int | unread | gowindowlicker wxt/tool.go:68 |
| `Payload` | string | unread | gowindowlicker wxt/tool.go:69 |
| `ClipboardPayload` | string | unread | gowindowlicker wxt/tool.go:70 |
| `Origin` | object | unread | gowindowlicker origin/origin.go:53 |
| `Host` | object | unread | gowindowlicker origin/origin.go:54 |

## anamnesis (MemProcFS)

Get-Sybers, <https://github.com/Get-Sybers/Anamnesis>, versions `==0.5.0`. It writes JSON.

It has no class: it reads memory, and no class is of that domain.

Its `car.db` is finished CAR, which goes in without a map.

### anamnesis--unrouted

| Field | Kind | Use | Written by |
| --- | --- | --- | --- |
| `car_object` | string | as it is | anamnesis internal/normalize/normalize.go:296 |
| `car_action` | string | as it is | anamnesis internal/normalize/normalize.go:297 |
| `timestamp` | timestamp | as it is | anamnesis internal/normalize/normalize.go:298 |
| `guid` | string | as it is | anamnesis internal/normalize/normalize.go:299 |
| `owning_pid` | int | as it is | anamnesis internal/normalize/normalize.go:300 |
| `owning_offset` | int | as it is | anamnesis internal/normalize/normalize.go:301 |
| `parent_pid` | int | as it is | anamnesis internal/normalize/normalize.go:302 |
| `owning_guid` | string | as it is | anamnesis internal/normalize/normalize.go:303 |
| `parent_guid` | string | as it is | anamnesis internal/normalize/normalize.go:304 |
| `link_confidence` | string | as it is | anamnesis internal/normalize/normalize.go:305 |
| `source_plugin` | string | as it is | anamnesis internal/normalize/normalize.go:306 |
| `source_image` | string | as it is | anamnesis internal/pipeline/pipeline.go:78 |
| `native` | object | as it is | anamnesis internal/store/store.go:143 |

## godaemonhunter

Get-Sybers, <https://github.com/Get-Sybers/godaemonhunter>, versions `==0.2.0`. It writes JSON Lines.

It has no class: the class journal is held, because no map reads the binary journal.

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

Get-Sybers, <https://github.com/Get-Sybers/gopinfo>, versions `==0.2.0`. It writes JSON Lines.

It has no class: it is no parser. It is the head that every record of godaemonhunter starts with.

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
