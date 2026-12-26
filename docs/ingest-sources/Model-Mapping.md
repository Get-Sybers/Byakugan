# Model mapping

<!-- Made by python -m SSOT.utils.generator.layers. Do not edit: the next run writes over it. -->

What the maps make of each record a parser writes. This is the model's third layer. The maps are written in Go (`go/internal/authoring/`), and the engine embeds them as `go/internal/ir/ir.json`.

## Which maps read a file

The first pattern that a file's name has in it decides. A `.jsonl` file whose name has none goes by its folder's. A file with no map is known, and skipped.

| File | Maps |
| --- | --- |
| `_EvtxECmd_Output` | `evtx_security`, `evtx_security_sessions`, `evtx_process`, `evtx_services`, `evtx_sysmon`, `evtx_bits`, `evtx_rdp`, `evtx_more`, `evtx_kerberos_ntlm` |
| `goevtx.jsonl` | `evtx_security`, `evtx_security_sessions`, `evtx_process`, `evtx_services`, `evtx_sysmon`, `evtx_bits`, `evtx_rdp`, `evtx_more`, `evtx_kerberos_ntlm` |
| `conn.json` | `zeek_conn` |
| `dns.json` | `zeek_dns` |
| `http.json` | `zeek_http` |
| `smtp.json` | `zeek_smtp` |
| `files.json` | `zeek_files` |
| `ssl.json` | `zeek_ssl` |
| `x509.json` | `zeek_x509` |
| `dhcp.json` | none |
| `ntp.json` | none |
| `snmp.json` | none |
| `ocsp.json` | none |
| `weird.json` | none |
| `pe.json` | none |
| `packet_filter.json` | none |
| `.L2tPrefetch` | `plaso_exec_prefetch` |
| `.L2tWinreg` | `plaso_exec_winreg`, `plaso_registry`, `plaso_shellitem`, `plaso_services`, `plaso_service_drivers` |
| `.L2tSyslog` | `plaso_exec_cron`, `l2t_text` |
| `.L2tCron` | `plaso_exec_cron` |
| `.L2tFilestat` | `l2t_filestat` |
| `.L2tMft` | `l2t_mft` |
| `.L2tUsnjrnl` | `l2t_usnjrnl` |
| `.L2tWinevt` | `l2t_winevt` |
| `.L2tWinevtx` | `l2t_winevt` |
| `.L2tMsiecf` | `l2t_msiecf` |
| `.L2tFirefoxCache` | `l2t_firefox_cache` |
| `.L2tSqlite` | `l2t_firefox_places` |
| `.L2tJavaIdx` | `l2t_javaidx` |
| `.L2tLnk` | `l2t_lnk`, `plaso_shellitem` |
| `.L2tRecycleBinInfo2` | `l2t_recyclebin` |
| `.L2tRecycleBin` | `l2t_recyclebin` |
| `.L2tPe` | `plaso_pecoff` |
| `.L2tOlecf` | `plaso_olecf` |
| `.L2tRplog` | none |
| `.L2tFseventsd` | `plaso_fseventsd` |
| `.L2tEsedb` | `l2t_srum` |
| `_RECmd_Batch_` | `recmd_batch` |
| `jlecmd_AutomaticDestinations` | `jlecmd_dest` |
| `jlecmd_CustomDestinations` | none |
| `_LECmd_Output` | none |
| `recmd_batch.json` | `recmd_batch` |
| `NetworkDataUsage` | `esedump_srum` |
| `ApplicationResourceUsage` | `esedump_srum` |
| `PrefetchDump_Output` | `prefetch_dump` |
| `gore.jsonl` | `recmd_batch` |
| `goprefetch.jsonl` | `prefetch_dump` |
| `gojle.jsonl` | `jlecmd_dest` |
| `goese.jsonl` | none |
| `gole.jsonl` | `gole_create`, `gole_modify`, `gole_read` |
| `gorb.jsonl` | `gorb` |
| `goamcache.jsonl` | `goamcache` |
| `goappcompat.jsonl` | `goappcompat` |
| `gomft.jsonl` | none |
| `gosbe.jsonl` | none |
| `gowxt.jsonl` | none |
| `.L2tUtmp` | `l2t_utmp` |
| `.L2tUtmpx` | `l2t_utmpx` |
| `.L2tText` | `l2t_text` |

Some files are taken apart first, and what comes out goes to the maps:

| In the table above | Maps |
| --- | --- |
| `jlecmd_dest` | `jlecmd_dest` |
| `l2t_winevt` | `evtx_security`, `evtx_security_sessions`, `evtx_process`, `evtx_services`, `evtx_sysmon`, `evtx_bits`, `evtx_rdp`, `evtx_more`, `evtx_kerberos_ntlm` |

## The maps

A record gets the first row whose condition it meets, and no row when it meets none. The conditions are functions of the engine (`go/internal/predicates/`). **Identity** is the entry of the identity registry that the row's guid is made by, for a source that gives its records none.

### esedump_srum

It reads `srum`, as ese_dump writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `esedump_srum_is_network_usage` | flow | message | | exe, image_path, in_bytes, out_bytes, uid |
| `esedump_srum_is_application_usage` | process | create | | exe, image_path, sid |

### evtx_bits

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `evtxx_is_bits_transfer` | http | get | | url_full, url_domain, url_scheme, url_remainder, response_body_bytes, hostname |

### evtx_kerberos_ntlm

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `is_sec_4768_ok` | authentication | success | | target_user, method, target_uid, target_ad_domain |
| `is_sec_4768_fail` | authentication | failure | | target_user, method, target_uid, target_ad_domain, decision_reason |
| `is_sec_4769_ok` | authentication | success | | target_user, method, target_ad_domain, auth_target |
| `is_sec_4769_fail` | authentication | failure | | target_user, method, target_ad_domain, auth_target, decision_reason |
| `is_sec_4771` | authentication | failure | | target_user, method, target_uid, target_ad_domain, decision_reason |
| `is_sec_4776_ok` | authentication | success | | target_user, hostname, method, auth_service |
| `is_sec_4776_fail` | authentication | failure | | target_user, hostname, method, auth_service, decision_reason |

### evtx_more

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `em_is_4907_file` | file | acl_modify | | file_path, file_name, extension, image_path, pid, user, uid, hostname, fqdn |
| `em_is_wmi_5857` | module | load | | module_path, module_name, image_path, pid, hostname, fqdn |
| `em_is_pnp_20003` | service | create | | name, image_path, exe, hostname, fqdn |
| `em_is_smb_30803` | flow | start | | dest_fqdn, start_time, hostname, fqdn |
| `em_is_winlogon_7001` | user_session | login | | uid, login_successful, hostname |
| `em_is_winlogon_7002` | user_session | logout | | uid, hostname |
| `em_is_scm_7034` | service | stop | | name, hostname, fqdn |
| `em_is_scm_7040` | service | modify | | name, hostname, fqdn |

### evtx_process

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `evtxwin_is_sec_4688` | process | create | | pid, ppid, image_path, exe, parent_image_path, parent_exe, command_line, user, sid, integrity_level, hostname |

### evtx_rdp

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `evtxx_is_ts_session` | user_session | login, logout, reconnect | | user, src_ip, hostname |

### evtx_security

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `is_sec_4624` | authentication | success | | target_user, target_uid, target_ad_domain, user, uid, ad_domain, hostname, auth_target, method, auth_service, app_name |
| `is_sec_4625` | authentication | failure | | target_user, target_uid, target_ad_domain, user, uid, ad_domain, hostname, auth_target, method, auth_service, app_name, decision_reason |
| `is_sec_4672` | authentication | success | | user, uid, ad_domain, auth_target, user_role |

### evtx_security_sessions

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `evtxwin_is_sec_4624` | user_session | login, unlock | | user, uid, login_id, login_type, hostname, src_ip, src_port, login_successful |
| `evtxwin_is_sec_logoff` | user_session | logout | | user, uid, login_id, login_type, hostname, src_ip, src_port |
| `evtxwin_is_sec_4778` | user_session | reconnect | | user, uid, login_id, login_type, hostname, src_ip, src_port |
| `evtxwin_is_sec_4800` | user_session | lock | | user, uid, login_id, login_type, hostname, src_ip, src_port |
| `evtxwin_is_sec_4801` | user_session | unlock | | user, uid, login_id, login_type, hostname, src_ip, src_port |

### evtx_services

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `evtxwin_is_sys_7045` | service | create | | name, image_path, exe, command_line, user, hostname, fqdn |
| `evtxwin_is_sec_4697` | service | create | | name, image_path, exe, command_line, user, hostname, fqdn |

### evtx_sysmon

It reads `evtx`, as EvtxECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `sysmon_proc_create` | process | create | | exe, image_path, parent_exe, parent_image_path, command_line, parent_command_line, current_working_directory, integrity_level, pid, ppid, user, md5_hash, sha1_hash, sha256_hash, hostname, fqdn |
| `sysmon_proc_terminate` | process | terminate | | exe, image_path, pid, user, hostname, fqdn |
| `sysmon_flow_start` | flow | start | | src_ip, src_port, src_hostname, dest_ip, dest_port, dest_hostname, transport_protocol, network_direction, exe, image_path, pid, user, start_time, hostname, fqdn |
| `sysmon_file_create` | file | create | | file_path, file_name, extension, image_path, pid, user, hostname, fqdn, creation_time |
| `sysmon_file_delete` | file | delete | | file_path, file_name, extension, image_path, pid, user, hostname, fqdn, md5_hash, sha1_hash, sha256_hash |
| `sysmon_reg_add` | registry | add | | key, image_path, pid, user, hostname, fqdn |
| `sysmon_reg_remove` | registry | remove | | key, image_path, pid, user, hostname, fqdn |
| `sysmon_reg_value_set` | registry | value_edit | | key, image_path, pid, user, hostname, fqdn, value, data, new_content |
| `sysmon_reg_rename` | registry | key_edit | | key, image_path, pid, user, hostname, fqdn |
| `sysmon_module_load` | module | load | | module_path, module_name, image_path, pid, md5_hash, sha1_hash, sha256_hash, signer, signature_valid, hostname, fqdn |
| `sysmon_proc_access` | process | access | | pid, image_path, exe, target_pid, target_guid, target_name, access_level, call_trace, user, hostname, fqdn |
| `sysmon_driver_load` | driver | load | | module_name, image_path, md5_hash, sha1_hash, sha256_hash, signer, signature_valid, hostname, fqdn |
| `sysmon_thread_remote` | thread | remote_create | | src_pid, tgt_pid, tgt_tid, start_address, start_module, start_module_name, start_function, hostname |

### goamcache

It reads `amcache`, as goamcache writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `goamcache_is_file_entry` | process | create | | exe, image_path, sha1_hash |

### goappcompat

It reads `shimcache`, as goappcompat writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `goappcompat_is_entry` | process | create | | exe, image_path |

### gole_create

It reads `lnk-jumplists`, as gole writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `gole_has_created` | file | create | | file_path, file_name, extension, user |

### gole_modify

It reads `lnk-jumplists`, as gole writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `gole_has_modified` | file | modify | | file_path, file_name, extension, user |

### gole_read

It reads `lnk-jumplists`, as gole writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `gole_has_accessed` | file | read | | file_path, file_name, extension, user |

### gorb

It reads `recyclebin`, as gorb writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `gorb_is_deletion` | file | delete | | file_path, file_name, extension, user, uid |

### jlecmd_dest

It reads `lnk-jumplists`, as JLECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `jl_is_dest_entry` | file | read | | file_path, file_name, extension, hostname |

### l2t_filestat

It reads `filestat`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `l2t_td_create` | file | create | `l2t_filestat` | file_path, extension, file_name, hostname, user, md5_hash, sha1_hash, sha256_hash, mode, owner_uid, gid, creation_time |
| `l2t_td_modify` | file | modify | `l2t_filestat` | file_path, extension, file_name, hostname, user, md5_hash, sha1_hash, sha256_hash, mode, owner_uid, gid |
| `l2t_td_read` | file | read | `l2t_filestat` | file_path, extension, file_name, hostname, user, md5_hash, sha1_hash, sha256_hash, mode, owner_uid, gid |
| `l2t_td_delete` | file | delete | `l2t_filestat` | file_path, extension, file_name, hostname, user, md5_hash, sha1_hash, sha256_hash, mode, owner_uid, gid |

### l2t_firefox_cache

It reads `browser-history`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasoweb_is_ff_cache` | http | get, post, put | `l2t_firefox_cache` | url_full, url_scheme, url_domain, url_remainder, hostname, response_status_code |

### l2t_firefox_places

It reads `browser-history`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasoweb_is_ff_visit` | http | get | `l2t_firefox_places` | url_full, url_scheme, url_domain, url_remainder, hostname, request_referrer, response_body_bytes |

### l2t_javaidx

It reads `browser-history`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasoweb_is_javaidx` | http | get | `l2t_javaidx` | url_full, url_scheme, url_domain, url_remainder, hostname |

### l2t_lnk

It reads `lnk-jumplists`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasoart_lnk_create` | file | create | `l2t_lnk` | file_path, file_name, extension, link_target, hostname, user |
| `plasoart_lnk_modify` | file | modify | `l2t_lnk` | file_path, file_name, extension, link_target, hostname, user |
| `plasoart_lnk_read` | file | read | `l2t_lnk` | file_path, file_name, extension, link_target, hostname, user |

### l2t_mft

It reads `mft`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `l2t_td_create` | file | create | `l2t_mft` | file_path, extension, file_name, hostname, user, creation_time |
| `l2t_td_modify` | file | modify | `l2t_mft` | file_path, extension, file_name, hostname, user |
| `l2t_td_read` | file | read | `l2t_mft` | file_path, extension, file_name, hostname, user |
| `l2t_td_delete` | file | delete | `l2t_mft` | file_path, extension, file_name, hostname, user |

### l2t_msiecf

It reads `browser-history`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasoweb_is_ie_visit` | http | get | `l2t_msiecf` | url_full, url_scheme, url_domain, url_remainder, hostname |

### l2t_recyclebin

It reads `recyclebin`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasoart_recycle_delete` | file | delete | `l2t_recyclebin` | file_path, file_name, extension, hostname, user, uid |

### l2t_srum

It reads `srum`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `srum_is_network_usage` | flow | message | `l2t_srum/network_usage` | exe, image_path, in_bytes, out_bytes, uid |
| `srum_is_application_usage` | process | create | `l2t_srum/application_usage` | exe, image_path, sid |

### l2t_text

It reads `syslog-auth`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `l2t_text_ssh_login` | user_session | login | `l2t_text` | user, hostname, src_ip, src_port |

### l2t_usnjrnl

It reads `usnjrnl`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `l2t_usn_create` | file | create | `l2t_usnjrnl` | file_path, extension, file_name, hostname, user, creation_time |
| `l2t_usn_delete` | file | delete | `l2t_usnjrnl` | file_path, extension, file_name, hostname, user |
| any other | file | modify | `l2t_usnjrnl` | file_path, extension, file_name, hostname, user |

### l2t_utmp

It reads `wtmp`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `l2t_utmp_login` | user_session | login | `l2t_utmp` | user, hostname, src_ip |
| `l2t_utmp_logout` | user_session | logout | `l2t_utmp` | user, hostname, src_ip |

### l2t_utmpx

It reads `utmpx`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `l2t_utmp_login` | user_session | login | `l2t_utmpx` | user, hostname, src_ip |
| `l2t_utmp_logout` | user_session | logout | `l2t_utmpx` | user, hostname, src_ip |

### plaso_exec_cron

It reads `cron-persistence`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plaso_is_cron_task_run` | process | create | `plaso_exec_cron` | exe, image_path, command_line, pid, user, hostname |

### plaso_exec_prefetch

It reads `prefetch`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plaso_is_prefetch_execution` | process | create | `plaso_exec_prefetch` | exe, user, hostname |

### plaso_exec_winreg

It reads `amcache`, `registry-hives`, `shimcache`, `userassist`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plaso_is_amcache_link_time` | file | create | `plaso_exec_winreg/amcache_link_time` | file_path, file_name, extension, sha1_hash, company, hostname |
| `plaso_is_amcache` | process | create | `plaso_exec_winreg/amcache` | exe, image_path, user, hostname, sha1_hash |
| `plaso_is_userassist_run` | process | create | `plaso_exec_winreg/userassist` | exe, image_path, user, hostname |
| `plaso_is_bam` | process | create | `plaso_exec_winreg/bam` | exe, image_path, user, hostname, sid |
| `plaso_is_appcompatcache` | process | create | `plaso_exec_winreg/appcompatcache` | exe, image_path, user, hostname |

### plaso_fseventsd

It reads `fseventsd`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `fse_is_record` | file | modify | `plaso_fseventsd` | file_path, file_name, extension, hostname |

### plaso_olecf

It reads `olecf`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `ole_is_create` | file | create | `plaso_olecf` | file_path, file_name, extension, sha256_hash, owner, hostname |
| `ole_is_modify` | file | modify | `plaso_olecf` | file_path, file_name, extension, sha256_hash, owner, hostname |

### plaso_pecoff

It reads `pecoff`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `pe_is_compile_stamp` | file | create | `plaso_pecoff` | file_path, file_name, extension, sha256_hash, hostname |
| `pe_is_table_stamp` | file | create | `plaso_pecoff` | file_path, file_name, extension, sha256_hash, hostname |
| `pe_is_file` | file | create | `plaso_pecoff` | file_path, file_name, extension, sha256_hash, hostname |

### plaso_registry

It reads `registry-hives`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plaso_is_registry` | registry | key_edit | `plaso_registry` | key, hive, image_path, hostname, user |

### plaso_service_drivers

It reads `registry-hives`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasosvc_is_driver` | driver | metadata | `plaso_service_drivers` | image_path, module_name, hostname, fqdn |

### plaso_services

It reads `registry-hives`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasosvc_is_service` | service | metadata | `plaso_services` | name, image_path, exe, command_line, user, hostname, fqdn |

### plaso_shellitem

It reads `shellbags`, as log2timeline / Plaso writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `plasoshell_create` | file | create | `plaso_shellitem` | file_path, file_name, extension, hostname, user, creation_time |
| `plasoshell_modify` | file | modify | `plaso_shellitem` | file_path, file_name, extension, hostname, user |
| `plasoshell_read` | file | read | `plaso_shellitem` | file_path, file_name, extension, hostname, user |

### prefetch_dump

It reads `prefetch`, as prefetch_dump writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `prefetch_dump_is_execution` | process | create | | exe, image_path |

### recmd_batch

It reads `registry-hives`, as RECmd writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `recmd_is_value_record` | registry | value_edit | | hive, key, value, data, type, new_content, user |

### zeek_conn

It reads `zeek-logs`, as Zeek writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `zeek_conn_has_state` | flow | end, message, start | | src_ip, src_port, dest_ip, dest_port, transport_protocol, application_protocol, tcp_flags, out_bytes, in_bytes, start_time, end_time, packet_count |

### zeek_dns

It reads `zeek-logs`, as Zeek writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `zeek_dns_is_query` | flow | message | | src_ip, src_port, dest_ip, dest_port, transport_protocol, application_protocol, fqdn, start_time |

### zeek_files

It reads `zeek-logs`, as Zeek writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `zeek_is_file` | file | create | | file_name, extension, mime_type, md5_hash, sha1_hash, sha256_hash |

### zeek_http

It reads `zeek-logs`, as Zeek writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `is_http_origin` | http | get, post, put | | url_domain, url_remainder, http_version, requester_ip_address, request_body_bytes, response_body_bytes, response_status_code, request_referrer, user_agent_full, url_scheme, url_full |
| `is_http_tunnel` | http | tunnel | | url_domain, url_remainder, http_version, requester_ip_address, request_body_bytes, response_body_bytes, response_status_code, request_referrer, user_agent_full |

### zeek_smtp

It reads `zeek-logs`, as Zeek writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `zeek_is_smtp_message` | email | deliver | | src_ip, src_port, dest_ip, dest_port, src_address, dest_address, src_domain, from, to, subject, date, return_address, server_relay |

### zeek_ssl

It reads `zeek-logs`, as Zeek writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `zeek_ssl_is_tls` | flow | message | | src_ip, src_port, dest_ip, dest_port, transport_protocol, application_protocol, dest_fqdn, start_time |

### zeek_x509

It reads `zeek-logs`, as Zeek writes it.

| When | Object | Action | Identity | Columns |
| --- | --- | --- | --- | --- |
| `zeek_x509_has_fingerprint` | file | create | | sha256_hash |
