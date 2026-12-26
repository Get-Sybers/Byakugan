# Artefact classes

<!-- Made by python -m SSOT.utils.generator.evidence_pages. Do not edit: the next run writes over it. -->

What each kind of evidence is, whichever parser reads it, and what it shows. This is the model's first layer: the classes and their rows are written in `SSOT/model/schema/classes.yml`, and how far a row goes in `evidence_rules.yml` beside it.

- **Evidence** is how surely the artefact shows the action: `definitive` when it records it, `heuristic` when the action is the usual reason for it, `inferred` when it fits the action and other things as well.
- **Time** is what the time of the row says: `event-time` is when it happened, `bounded` is a limit on that, and `none` is no time.
- **Map** says whether one of the maps writes such a row today ([Model-Mapping.md](Model-Mapping.md)). A row without a reason is one that a map writes and nobody has weighed: it has the weight of its class.

## accounts

Linux and macOS, read from a disk. It is about a STIX `user-account`. Collected as `linux-core`. ForensicArtifacts: `UnixPasswdFile`, `UnixShadowFile`. No map reads it yet.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| user_account | metadata | definitive | none | /etc/passwd, /etc/shadow, dslocal user plists | Account existence and attributes as file content — a state assertion, no event time (ruling: the accounts family yields metadata rows). | |

## activities-timeline

Windows, read from a disk. Collected as `timeline`. ForensicArtifacts: `WindowsActivitiesCacheDatabase`. No map reads it yet.

## amcache

Windows, read from a disk. It is about a STIX `process`. Collected as `amcache`. ForensicArtifacts: `WindowsAMCacheHveFile`. Maps: `goamcache`, `plaso_exec_winreg/amcache`, `plaso_exec_winreg/amcache_link_time`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | create | heuristic | bounded | | | yes |
| process | create | heuristic | bounded | | | yes |

## browser-history

Windows, Linux and macOS, read from a disk. Not collected by name. ForensicArtifacts: `BrowserHistory`, `FirefoxHistory`, `InternetExplorerHistory`. Maps: `l2t_firefox_places`, `l2t_firefox_cache`, `l2t_msiecf`, `l2t_javaidx`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| http | get | definitive | event-time | | | yes |
| http | post | definitive | event-time | | | yes |
| http | put | definitive | event-time | | | yes |

## cron-persistence

Linux, read from a disk. It is about a STIX `file`. Collected as `linux-core`. ForensicArtifacts: `LinuxCronTabs`, `AnacronFiles`. Maps: `plaso_exec_cron`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| process | create | definitive | bounded | | | yes |

## evtx

Windows, read from a disk. Collected as `winevt`. ForensicArtifacts: `WindowsEventLogs`. Maps: `evtx_bits`, `evtx_kerberos_ntlm`, `evtx_more`, `evtx_process`, `evtx_rdp`, `evtx_security`, `evtx_security_sessions`, `evtx_services`, `evtx_sysmon`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| authentication | failure | definitive | event-time | Security 4625 | Security 4625 "An account failed to log on" — Status/SubStatus/FailureReason. labwork's 4625→user_session.login row reclassified here — a failed logon opens no session; its lockout-observation context kept in provenance. | yes |
| authentication | success | definitive | event-time | Security 4624 | Security 4624 "An account was successfully logged on" — subject/target SID+name, LogonType, AuthenticationPackage, workstation/IP. | yes |
| authentication | success | heuristic | event-time | Security 4648 | Security 4648 "A logon was attempted using explicit credentials" — records the ATTEMPT, not the outcome. dfir-toolkit folded 4648 into its 4624 row as definitive; split and typed heuristic per the more careful evtx-etw reading. | yes |
| authentication | success | definitive | event-time | Security 4768 (Kerberos TGT) | Kerberos TGT issuance — PreAuthType, CertIssuer fields. | yes |
| authentication | success | heuristic | event-time | Security 4769 (Kerberos TGS) | TGS requests are high-volume/low-signal; Transited-Services adds context. | yes |
| authentication | success | definitive | event-time | Security 4776 (NTLM) | NTLM credential validation — account, protocol, error code. | yes |
| driver | load | definitive | event-time | Sysmon 6 | Driver image, hashes, signature status. | yes |
| file | access | definitive | event-time | Security 5140 | Network share object accessed (C$ shape). | |
| file | acl_modify | definitive | event-time | Security 4907 | Auditing settings (SACL) on object changed. | yes |
| file | create | definitive | event-time | Sysmon 11 | Target filename, creating process, CreationUtcTime — logged at drop time. | yes |
| file | delete | definitive | event-time | Sysmon 23/26 | File delete (archived / logged) with deleting process. | yes |
| file | modify | definitive | event-time | Security 1102 | "The audit log was cleared" — self-report of destructive modification of the security log file itself. | |
| file | read | definitive | event-time | Security 5145 | Detailed file share — relative target name per access check; labwork reads it as file.read, evtx-etw folds it under access; both kept, the 5145 row carries the finer read claim. | |
| file | timestomp | definitive | event-time | Sysmon 2 | File creation time changed — previous and new timestamps recorded. legal CAR pair with NO current lane — declared-but-unreached capability. | |
| flow | start | definitive | event-time | Sysmon 3 | Network connection — src/dst ip:port, protocol, owning process. labwork typed the action flow.create; canonicalised to flow.start, matching the existing evtx_sysmon lane's pair. | yes |
| group | create | definitive | event-time | Security 4727/4731 | Security-enabled global/local group created. | |
| group | delete | definitive | event-time | Security 4730/4734 | Group deleted. | |
| group | enumerate | heuristic | event-time | Security 4798/4799 | Local group membership enumerated — recon signal. | |
| group | modify | definitive | event-time | Security 4728/4732/4756 (+ removals 4729/4733/4757) | Group membership add/remove. | |
| http | get | definitive | event-time | BITS-Client 59/60 | Transfer job started/completed — URL in fields. | yes |
| module | load | definitive | event-time | Sysmon 7 | Module path, hashes, signer, loading process. | yes |
| process | access | definitive | event-time | Security 4663 (PROCESS_VM_READ) | Kernel-object audit read access on a process (requires SACL). | yes |
| process | access | definitive | event-time | Sysmon 10 | Granted access mask, call trace, source/target (lsass credential-theft shape). | yes |
| process | create | definitive | event-time | Security 4688 | NewProcessId/NewProcessName (+ command line when audited). m365d's net.exe account-creation pattern rides this row; its 4720 half is the account-object vocabulary gap. | yes |
| process | create | definitive | event-time | Sysmon 1 | Image, command line, hashes, parent, ProcessGuid. | yes |
| process | execute | definitive | event-time | AppLocker EXE-and-DLL channel, allow decisions (8002) | AppLocker execution ALLOW decisions only — a blocked execution (8003/8004) did not execute (constraints: applocker-allow-only). | |
| process | execute | heuristic | event-time | PowerShell 4103/4104 | Module/pipeline logging and script-block capture at execution start; captures code delivered for execution, not its completion. dfir-toolkit and mitre-alerts typed definitive; labwork's heuristic reading kept (conservative). | |
| process | modify | definitive | event-time | Sysmon 25 | Process tampering (image change / hollowing indicator). legal CAR pair with NO current lane — declared-but-unreached capability. | |
| process | terminate | definitive | event-time | Security 4689 | Process exited — closes the 4688 lifetime. | yes |
| process | terminate | definitive | event-time | Sysmon 5 | Process terminated. | yes |
| registry | add | definitive | event-time | Sysmon 12 | Registry key/value create (delete variant maps to registry.remove). | yes |
| registry | key_edit | definitive | event-time | Sysmon 14 | Key/value rename. | yes |
| registry | remove | definitive | event-time | | | yes |
| registry | value_edit | definitive | event-time | Sysmon 13 | Value set — key path, data, writing process (Run/Winlogon/Defender shapes). | yes |
| scheduled_job | create | definitive | event-time | Security 4698 (MAY — Other Object Access auditing off by default) | Scheduled task created; audit-policy gated, absence proves nothing. | |
| scheduled_job | create | definitive | event-time | TaskScheduler-Operational 106 | Task registered — default-on channel (ruling: MUST when present). | |
| scheduled_job | delete | definitive | event-time | Security 4699 (MAY — Other Object Access auditing off by default) | Task deleted; audit-policy gated, absence proves nothing. | |
| scheduled_job | delete | definitive | event-time | TaskScheduler-Operational 141 | Task deleted — default-on channel (ruling: MUST when present). | |
| scheduled_job | modify | definitive | event-time | Security 4700/4701/4702 (MAY — Other Object Access auditing off by default) | Task enabled / disabled / updated; audit-policy gated, absence proves nothing. | |
| scheduled_job | modify | definitive | event-time | TaskScheduler-Operational 140 | Task updated — default-on channel (ruling: MUST when present). | |
| service | create | definitive | event-time | Security 4697 | Service installed (audit-policy gated). | yes |
| service | create | definitive | event-time | System 7045 | Service installed — Service Control Manager provider (stores qualified id 1073748869 in the SCM CSV; the join trap). dfir-toolkit's 7045 binding EXCLUDED — its script aims System-channel ids at Security.evtx (recorded source defect). | yes |
| service | modify | definitive | event-time | | | yes |
| service | stop | definitive | event-time | System 7034/7036 | Unexpected termination / state-change cluster. dfir-toolkit's 7034/7036 bindings excluded (same channel defect). | yes |
| thread | remote_create | definitive | event-time | Sysmon 8 | CreateRemoteThread — source/target process, start address. | yes |
| user_account | create | definitive | event-time | Security 4720 | "A user account was created" — User Account Management success auditing is default-on (ruling: backbone MUST when present). | |
| user_account | delete | definitive | event-time | Security 4726 | "A user account was deleted". | |
| user_account | modify | definitive | event-time | Security 4722/4723/4724/4725/4738/4740/4767/4781 | Enable / password change / password reset / disable / changed / lockout / unlock / rename — the component's own modification cluster. | |
| user_session | lock | definitive | event-time | | | yes |
| user_session | login | definitive | event-time | Security 4624, interactive-class LogonType (2/7/10/11) | The session-establishing read of 4624 — LogonType scopes it to interactive/unlock/remote-interactive classes. | yes |
| user_session | login | definitive | event-time | System 7001 (Winlogon) | Winlogon logon notification (7002 the logoff counterpart). | yes |
| user_session | login | definitive | event-time | TerminalServices-LocalSessionManager 21 (RDP) | Session logon succeeded — RDP source address in fields. | yes |
| user_session | logout | definitive | event-time | Security 4634 / 4647 | Logoff / user-initiated logoff. | yes |
| user_session | metadata | definitive | event-time | Security 4672 | Special privileges assigned to new logon — types the session. | |
| user_session | reconnect | definitive | event-time | Security 4778 (4779 = disconnect) | Session reconnected to a Window Station. | yes |
| user_session | reconnect | definitive | event-time | TerminalServices-LocalSessionManager 25 | RDP session reconnection succeeded. | yes |
| user_session | unlock | definitive | event-time | | | yes |

## filestat

Windows, Linux and macOS, read from a disk. It is about a STIX `file`. Not collected by name. Maps: `l2t_filestat`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | access | inferred | event-time | atime column | Last access only, degraded by NtfsDisableLastAccessUpdate/relatime. | |
| file | create | definitive | event-time | ext inode crtime (debugfs) | crtime.sh reads the inode birth time directly. | yes |
| file | delete | definitive | event-time | | | yes |
| file | metadata | definitive | event-time | MACB columns | Live MACB timeline (find -printf Access/Modify/Change). | |
| file | modify | inferred | event-time | mtime column | Time of the LAST content modification only — earlier edits invisible. | yes |
| file | read | definitive | event-time | | | yes |

## fseventsd

macOS, read from a disk. It is about a STIX `file`. Not collected by name. ForensicArtifacts: `MacOSFSEventsFile`. Maps: `plaso_fseventsd`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | modify | definitive | event-time | | | yes |

## launchd

macOS, read from a disk. It is about a STIX `file`. Collected as `macos-core`. ForensicArtifacts: `MacOSLaunchAgentsPlistFile`, `MacOSLaunchDaemonsPlistFile`. No map reads it yet.

## lnk-jumplists

Windows, read from a disk. It is about a STIX `file`. Collected as `recent`. ForensicArtifacts: `WindowsUserRecentFiles`, `WindowsUserJumpLists`. Maps: `gole_create`, `gole_modify`, `gole_read`, `jlecmd_dest`, `l2t_lnk`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | access | heuristic | event-time | Automatic/CustomDestinations + Recent .lnk | Shell-created access breadcrumbs; embedded target timestamps. | |
| file | create | heuristic | event-time | | | yes |
| file | modify | heuristic | event-time | | | yes |
| file | read | heuristic | event-time | | | yes |

## mft

Windows, read from a disk. It is about a STIX `file`. Collected as `mft`. ForensicArtifacts: `NTFSMFTFiles`. Maps: `l2t_mft`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | create | definitive | event-time | | | yes |
| file | delete | definitive | event-time | | | yes |
| file | modify | definitive | event-time | | | yes |
| file | read | definitive | event-time | | | yes |

## olecf

Windows, read from a disk. It is about a STIX `file`. Not collected by name. Maps: `plaso_olecf`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | create | definitive | none | | | yes |
| file | modify | definitive | none | | | yes |

## pecoff

Windows, read from a disk. It is about a STIX `file`. Not collected by name. Maps: `plaso_pecoff`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | create | definitive | none | | | yes |

## prefetch

Windows, read from a disk. It is about a STIX `process`. Collected as `prefetch`. ForensicArtifacts: `WindowsPrefetchFiles`. Maps: `plaso_exec_prefetch`, `prefetch_dump`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| process | create | definitive | event-time | | | yes |
| process | execute | heuristic | event-time | schtasks.exe / recycler-path binaries in prefetch | Prefetch run-times evidence the execution instants; the task-manipulation or staging INTENT stays an inference on top. m365d filed the schtasks rows under scheduled-tasks; the ARTEFACT is prefetch/4688, so they land here with the intent kept in basis. | |

## recyclebin

Windows, read from a disk. It is about a STIX `file`. Collected as `recyclebin`. ForensicArtifacts: `WindowsRecycleBinMetadata`. Maps: `gorb`, `l2t_recyclebin`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | delete | definitive | event-time | | | yes |

## registry-hives

Windows, read from a disk. It is about a STIX `windows-registry-key`. Collected as `registry-core`. ForensicArtifacts: `WindowsSystemRegistryFilesAndTransactionLogs`, `WindowsUserRegistryFiles`. Maps: `recmd_batch`, `plaso_registry`, `plaso_service_drivers`, `plaso_services`, `plaso_exec_winreg/bam`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| driver | metadata | definitive | bounded | | | yes |
| process | create | definitive | bounded | | | yes |
| registry | key_edit | definitive | bounded | | | yes |
| registry | value_edit | definitive | bounded | Defender Exclusions values | Exclusion Paths/Extensions/Processes values added pre-payload. | yes |
| registry | value_edit | inferred | none | Terminal Server Client UsernameHint | RDP client hint value — presence only; RetrievIR snapshots carry no timestamps. | yes |
| registry | value_edit | definitive | bounded | WDigest UseLogonCredential | Value present re-enables cleartext creds; key last-write bounds the edit. | yes |
| service | metadata | definitive | none | SYSTEM hive services enumeration | Installed service configuration as hive content — a state assertion, no event time. | yes |
| service | modify | heuristic | bounded | service Start value change (sc config shape) | Mass service-disable pattern; hive last-write bounds it. | |

## run-keys

Windows, read from a disk. It is about a STIX `windows-registry-key`. Collected as `registry-core`. ForensicArtifacts: `WindowsRunKeys`, `WindowsPersistenceRegistryKeys`. No map reads it yet.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| process | create | inferred | none | Run* value names an executable | Supports only the inference that the named binary runs at logon. | |
| registry | value_edit | definitive | bounded | IFEO Debugger value | Image File Execution Options debugger hijack (accessibility-binary shape). m365d filed under registry-hives, retrievir under run-keys — canonicalised to run-keys (the persistence-keys cluster). | |
| registry | value_edit | definitive | bounded | Run/RunOnce(Ex)/RunServices values | A value under the Run* keys evidences configured autostart persistence; the hive's key last-write bounds the edit (RetrievIR's live snapshot lacks timestamps — a collection limit, not an artefact one). dfir-toolkit's (process, execute, inferred) reading of the same keys folded here as the weaker execution INFERENCE — kept as the separate row below. | |
| registry | value_edit | inferred | none | ShellFolders startup-folder redirect | Autorun-category redirect value; snapshot without timestamps. | |

## shell-history

Linux and macOS, read from a disk. It is about a STIX `process`. Collected as `linux-core`. ForensicArtifacts: `ShellHistoryFile`, `BashShellHistoryFile`. No map reads it yet.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| process | execute | heuristic | none | .bash_history lines | Command lines without timestamps by default (HISTTIMEFORMAT absent). | |

## shellbags

Windows, read from a disk. It is about a STIX `windows-registry-key`. Collected as `usrclass`. ForensicArtifacts: `WindowsUserRegistryFiles`. Maps: `plaso_shellitem`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | create | heuristic | bounded | | | yes |
| file | modify | heuristic | bounded | | | yes |
| file | read | heuristic | bounded | | | yes |

## shimcache

Windows, read from a disk. It is about a STIX `process`. Collected as `shimcache`. ForensicArtifacts: `WindowsAppCompatCache`. Maps: `goappcompat`, `plaso_exec_winreg/appcompatcache`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| process | create | heuristic | bounded | | | yes |
| process | execute | heuristic | bounded | AppCompatCache entry | Presence implies execution at-or-before the SYSTEM hive write (the toolkit's own "SoftwareExecutedHistory" label). | |

## srum

Windows, read from a disk. Collected as `srum`. ForensicArtifacts: `WindowsSystemResourceUsageMonitorDatabaseFile`. Maps: `esedump_srum`, `l2t_srum`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| flow | message | definitive | event-time | | | yes |
| process | create | definitive | event-time | | | yes |

## ssh

Linux and macOS, read from a disk. It is about a STIX `file`. Collected as `linux-core`. ForensicArtifacts: `SSHAuthorizedKeysFiles`, `SSHKnownHostsFiles`. No map reads it yet.

## syslog-auth

Linux, read from a disk. Collected as `linux-core`. ForensicArtifacts: `LinuxAuthLogs`, `LinuxSysLogFiles`. Maps: `l2t_text`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| user_session | login | definitive | event-time | | | yes |

## ual

Windows, read from a disk. Collected as `sum`. ForensicArtifacts: `WindowsUserAccessLogging`. No map reads it yet.

## userassist

Windows, read from a disk. It is about a STIX `process`. Collected as `ntuser`. ForensicArtifacts: `WindowsUserRegistryFiles`. Maps: `plaso_exec_winreg/userassist`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| process | create | heuristic | bounded | | | yes |

## usnjrnl

Windows, read from a disk. It is about a STIX `file`. Not collected by name. ForensicArtifacts: `NTFSUSNJournal`, `NTFSLogFile`. Maps: `l2t_usnjrnl`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| file | create | definitive | event-time | USN reason flags, multi-drop burst shape | PsExec-style lateral movement dropping executables on admin shares. | yes |
| file | delete | definitive | event-time | | | yes |
| file | modify | definitive | event-time | USN modify records (accessibility-binary overwrite shape) | The USN record is definitive for the modification; the overwrite-attack reading is the detection layered on top (m365d typed the pattern heuristic — the artefact row stays definitive). | yes |

## utmpx

macOS, read from a disk. It is about a STIX `user-account`. Collected as `macos-core`. ForensicArtifacts: `MacOSUtmpxFile`. Maps: `l2t_utmpx`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| user_session | login | definitive | event-time | | | yes |
| user_session | logout | definitive | event-time | | | yes |

## wtmp

Linux, read from a disk. It is about a STIX `user-account`. Collected as `linux-core`. ForensicArtifacts: `LinuxWtmp`, `LinuxUtmpFiles`. Maps: `l2t_utmp`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| authentication | failure | definitive | event-time | btmp records | "btmp: bad logins" / lastb. | |
| user_session | login | definitive | event-time | wtmp records | "wtmp: all valid past logins" (utmp = current). | yes |
| user_session | logout | definitive | event-time | | | yes |

## zeek-logs

Any system, read from captured traffic. Not collected by name. Maps: `zeek_conn`, `zeek_dns`, `zeek_files`, `zeek_http`, `zeek_smtp`, `zeek_ssl`, `zeek_x509`.

| Object | Action | Evidence | Time | When | Why | Map |
| --- | --- | --- | --- | --- | --- | --- |
| email | deliver | definitive | event-time | | | yes |
| file | create | definitive | event-time | | | yes |
| flow | end | definitive | event-time | | | yes |
| flow | message | definitive | event-time | | | yes |
| flow | start | definitive | event-time | | | yes |
| http | get | definitive | event-time | | | yes |
| http | post | definitive | event-time | | | yes |
| http | put | definitive | event-time | | | yes |
| http | tunnel | definitive | event-time | | | yes |

## Not classes yet

`journal`, `scheduled-tasks`: no map reads them and nothing collects them.
