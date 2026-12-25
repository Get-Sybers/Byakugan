// The static (non-map) IR sections — marker kinds, routes, evtx_maps, adapters,
// canon_user, spindle, golden — authored here in Go. Bootstrapped once from the
// committed ir.json when authoring moved out of Python; hand-maintained since.
// `byakugan-parse gen-ir` serialises them and `gen-ir --check` gates drift.

package authoring

import "github.com/Get-Sybers/Byakugan/go/internal/pyjson"

func irMarkerKinds() pyjson.Value {
	return pa(
		"at",
		"basename",
		"concat",
		"const",
		"domain_of",
		"epoch_ts",
		"exe_path",
		"ext",
		"first",
		"hex_int",
		"hex_str",
		"host_label",
		"lower",
		"map_value",
		"payload",
		"regex1",
		"replace",
		"ts_before",
		"unescape_backslashes",
		"user_canon",
		"userdata",
		"win_program_name",
		"win_program_path",
	)
}

func irRoutes() pyjson.Value {
	// filename pattern -> map keys, first match wins: the routing table
	// byakugan.pipeline reads back from the IR (pipeline.ROUTES). A pattern
	// routed to [] is a DECLARED state — the file is recognised and
	// deliberately unmapped (its rows stay raw) — never an unknown file.
	return pa(
		pa(
			"_EvtxECmd_Output",
			pa(
				"evtx_security",
				"evtx_security_sessions",
				"evtx_process",
				"evtx_services",
				"evtx_sysmon",
				"evtx_bits",
				"evtx_rdp",
				"evtx_more",
				"evtx_kerberos_ntlm",
			),
		),
		// goevtx.jsonl: goevtx (the evtx lane): the same record shape, one file per log
		pa(
			"goevtx.jsonl",
			pa(
				"evtx_security",
				"evtx_security_sessions",
				"evtx_process",
				"evtx_services",
				"evtx_sysmon",
				"evtx_bits",
				"evtx_rdp",
				"evtx_more",
				"evtx_kerberos_ntlm",
			),
		),
		pa(
			"conn.json",
			pa(
				"zeek_conn",
			),
		),
		pa(
			"dns.json",
			pa(
				"zeek_dns",
			),
		),
		pa(
			"http.json",
			pa(
				"zeek_http",
			),
		),
		pa(
			"smtp.json",
			pa(
				"zeek_smtp",
			),
		),
		pa(
			"files.json",
			pa(
				"zeek_files",
			),
		),
		// ssl.json: TLS handshake -> flow (SNI in dest_fqdn)
		pa(
			"ssl.json",
			pa(
				"zeek_ssl",
			),
		),
		// x509.json: TLS certificate -> file (fingerprint = sha256)
		pa(
			"x509.json",
			pa(
				"zeek_x509",
			),
		),
		// Zeek logs with no dedicated CAR object — routed to nothing EXPLICITLY (known,
		// not unknown): their per-flow detail can enrich the flow by uid at the
		// cascade stage, but they are not CAR objects.
		pa(
			"dhcp.json",
			[]pyjson.Value{},
		),
		pa(
			"ntp.json",
			[]pyjson.Value{},
		),
		pa(
			"snmp.json",
			[]pyjson.Value{},
		),
		pa(
			"ocsp.json",
			[]pyjson.Value{},
		),
		pa(
			"weird.json",
			[]pyjson.Value{},
		),
		pa(
			"pe.json",
			[]pyjson.Value{},
		),
		pa(
			"packet_filter.json",
			[]pyjson.Value{},
		),
		pa(
			".L2tPrefetch",
			pa(
				"plaso_exec_prefetch",
			),
		),
		// .L2tWinreg: one row can be several things at once — an execution
		// artefact, the registry key it sits in, the service that key defines
		pa(
			".L2tWinreg",
			pa(
				"plaso_exec_winreg",
				"plaso_registry",
				"plaso_shellitem",
				"plaso_services",
				"plaso_service_drivers",
			),
		),
		pa(
			".L2tSyslog",
			pa(
				"plaso_exec_cron",
				"l2t_text",
			),
		),
		pa(
			".L2tCron",
			pa(
				"plaso_exec_cron",
			),
		),
		pa(
			".L2tFilestat",
			pa(
				"l2t_filestat",
			),
		),
		pa(
			".L2tMft",
			pa(
				"l2t_mft",
			),
		),
		pa(
			".L2tUsnjrnl",
			pa(
				"l2t_usnjrnl",
			),
		),
		// .L2tWinevt: Plaso legacy EVT  -> the winevtx CAR maps
		pa(
			".L2tWinevt",
			pa(
				"l2t_winevt",
			),
		),
		// .L2tWinevtx: Plaso modern EVTX -> the winevtx CAR maps
		pa(
			".L2tWinevtx",
			pa(
				"l2t_winevt",
			),
		),
		// .L2tMsiecf: IE index.dat visits -> http
		pa(
			".L2tMsiecf",
			pa(
				"l2t_msiecf",
			),
		),
		// .L2tFirefoxCache: -> http (recorded method/status)
		pa(
			".L2tFirefoxCache",
			pa(
				"l2t_firefox_cache",
			),
		),
		// .L2tSqlite: firefox page visits -> http (gated by data_type)
		pa(
			".L2tSqlite",
			pa(
				"l2t_firefox_places",
			),
		),
		// .L2tJavaIdx: Java download cache -> http
		pa(
			".L2tJavaIdx",
			pa(
				"l2t_javaidx",
			),
		),
		// .L2tLnk: shortcut target MAC times -> file (+ embedded shell items)
		pa(
			".L2tLnk",
			pa(
				"l2t_lnk",
				"plaso_shellitem",
			),
		),
		// .L2tRecycleBinInfo2: deletion events -> file/delete
		pa(
			".L2tRecycleBinInfo2",
			pa(
				"l2t_recyclebin",
			),
		),
		pa(
			".L2tRecycleBin",
			pa(
				"l2t_recyclebin",
			),
		),
		// l2t tables with NO CAR object — routed to [] EXPLICITLY (known, not
		// unknown): pe = compilation times (no CAR file action); olecf = document
		// internal streams; rplog = restore-point info; fseventsd = macOS flags
		// (2 rows, undecoded). Their rows stay raw.
		// .L2tPe: pe_coff:file -> timestamp-less file record (path + sha256 + PE meta, compile_time native); dll_import/resource -> raw
		pa(
			".L2tPe",
			pa(
				"plaso_pecoff",
			),
		),
		// .L2tOlecf: olecf:summary_info -> file (doc + authoring meta); olecf:item -> raw
		pa(
			".L2tOlecf",
			pa(
				"plaso_olecf",
			),
		),
		pa(
			".L2tRplog",
			[]pyjson.Value{},
		),
		// .L2tFseventsd: macOS FSEvents -> file/modify (never dropped)
		pa(
			".L2tFseventsd",
			pa(
				"plaso_fseventsd",
			),
		),
		// .L2tEsedb: Plaso esedb/srum -> flow + process (SRUM)
		pa(
			".L2tEsedb",
			pa(
				"l2t_srum",
			),
		),
		// _RECmd_Batch_: RECmd --json batch output -> registry
		pa(
			"_RECmd_Batch_",
			pa(
				"recmd_batch",
			),
		),
		// jlecmd_AutomaticDestinations: jump lists -> file (via adapter)
		pa(
			"jlecmd_AutomaticDestinations",
			pa(
				"jlecmd_dest",
			),
		),
		// jlecmd_CustomDestinations: pin-centric, no interaction times -> raw
		pa(
			"jlecmd_CustomDestinations",
			[]pyjson.Value{},
		),
		// _LECmd_Output: lnk: the l2t lnk map is canonical (artefact != processor)
		pa(
			"_LECmd_Output",
			[]pyjson.Value{},
		),
		pa(
			"recmd_batch.json",
			pa(
				"recmd_batch",
			),
		),
		// Get-Sybers Go parsers (DX_DFIR's godfir-toolz lane): ese_dump writes one
		// JSONL per SRUM provider table (only Network/Application usage carry a CAR
		// object — the map leaves the rest raw); prefetch_dump writes one output file.
		// NetworkDataUsage: ese_dump SRUM -> flow (network usage)
		pa(
			"NetworkDataUsage",
			pa(
				"esedump_srum",
			),
		),
		// ApplicationResourceUsage: ese_dump SRUM -> process (app usage)
		pa(
			"ApplicationResourceUsage",
			pa(
				"esedump_srum",
			),
		),
		// PrefetchDump_Output: prefetch_dump -> process (execution)
		pa(
			"PrefetchDump_Output",
			pa(
				"prefetch_dump",
			),
		),
		// The GoDFIR-toolz framework layout (godfir-toolz/<tool>/<item>/<tool>.jsonl,
		// the tools in GODFIR_TOOLS): every Go tool writes one <tool>.jsonl per
		// item, in the record shape the map above already consumes — the file name
		// is the route.
		// gore.jsonl: gore registry batch (recmd_batch shape) -> registry
		pa(
			"gore.jsonl",
			pa(
				"recmd_batch",
			),
		),
		// goprefetch.jsonl: goprefetch -> process (execution)
		pa(
			"goprefetch.jsonl",
			pa(
				"prefetch_dump",
			),
		),
		// gojle.jsonl: gojle jump lists (jlecmd_dest shape) -> file (via adapter)
		pa(
			"gojle.jsonl",
			pa(
				"jlecmd_dest",
			),
		),
		// goese writes one <table>.jsonl per SRUM provider table (NetworkDataUsage /
		// ApplicationResourceUsage route above) plus goese.jsonl, its per-table
		// index; the other provider tables (NetworkConnectivityUsage, EnergyUsage,
		// PushNotifications, ...) are SRUM-internal telemetry with no CAR object.
		pa(
			"goese.jsonl",
			[]pyjson.Value{},
		),
		// gole.jsonl: gole shortcuts -> file, one event per recorded target time
		pa(
			"gole.jsonl",
			pa(
				"gole_create",
				"gole_modify",
				"gole_read",
			),
		),
		// gorb.jsonl: gorb Recycle Bin $I records -> file/delete
		pa(
			"gorb.jsonl",
			pa(
				"gorb",
			),
		),
		// goamcache.jsonl: goamcache InventoryApplicationFile entries -> process
		pa(
			"goamcache.jsonl",
			pa(
				"goamcache",
			),
		),
		// goappcompat.jsonl: goappcompat ShimCache entries -> process
		pa(
			"goappcompat.jsonl",
			pa(
				"goappcompat",
			),
		),
		// Go tools with no CAR map yet — routed to nothing EXPLICITLY (known, not
		// unknown): a raw $MFT entry, a shellbag, a Timeline activity. Their
		// records stay raw.
		pa(
			"gomft.jsonl",
			[]pyjson.Value{},
		),
		pa(
			"gosbe.jsonl",
			[]pyjson.Value{},
		),
		pa(
			"gowxt.jsonl",
			[]pyjson.Value{},
		),
		pa(
			".L2tUtmp",
			pa(
				"l2t_utmp",
			),
		),
		pa(
			".L2tUtmpx",
			pa(
				"l2t_utmpx",
			),
		),
		pa(
			".L2tText",
			pa(
				"l2t_text",
			),
		),
	)
}

func irEvtxMaps() pyjson.Value {
	// EvtxECmd output is ONE uniform shape across all ~110 Windows channels, so it
	// is CONTENT-routed, not filename-routed: every *_EvtxECmd_Output.json (and
	// goevtx.jsonl) feeds this whole family and each map's (Channel, EventId)
	// predicate decides which rows it claims. Adding a channel/EventId is a map
	// change, never a routing change. The Security-audit families (4663/4657/
	// 4660/4670/4689/5140/5145/5156/5157/5158/5058) are NOT here: unvalidated
	// inferences, quarantined in docs/to-be-validated/evtx_audit.yml.
	return pa(
		"evtx_security",          // Security 4624/4625/4672 -> authentication
		"evtx_security_sessions", // Security 4624/4634/4647/4778/4779/4800/4801 -> user_session
		"evtx_process",           // Security 4688 -> process
		"evtx_services",          // System 7045 / Security 4697 -> service
		"evtx_sysmon",            // Sysmon EIDs -> process/flow/file/registry/module/driver/thread
		"evtx_bits",              // BITS-Client 59/60 -> http
		"evtx_rdp",               // TerminalServices 21/24/25 -> user_session
		"evtx_more",              // 4907/5857/20003/30803/7001/7002/7034 -> file/module/service/flow/user_session
		"evtx_kerberos_ntlm",     // Security 4768/4769/4771/4776 -> authentication
	)
}

func irAdapters() pyjson.Value {
	return po(
		"jlecmd_dest", po(
			"adapter", "jlecmd",
			"maps", pa(
				"jlecmd_dest",
			),
		),
		"l2t_winevt", po(
			"adapter", "winevt",
			"maps", pa(
				"evtx_security",
				"evtx_security_sessions",
				"evtx_process",
				"evtx_services",
				"evtx_sysmon",
				"evtx_bits",
				"evtx_rdp",
				"evtx_more",
				"evtx_kerberos_ntlm",
			),
		),
	)
}

func irCanonUser() pyjson.Value {
	return po(
		"wellknown_sids", po(
			"S-1-0-0", "NULL SID",
			"S-1-1-0", "EVERYONE",
			"S-1-2-0", "LOCAL",
			"S-1-3-0", "CREATOR OWNER",
			"S-1-3-1", "CREATOR GROUP",
			"S-1-5-11", "AUTHENTICATED USERS",
			"S-1-5-18", "SYSTEM",
			"S-1-5-19", "LOCAL SERVICE",
			"S-1-5-20", "NETWORK SERVICE",
			"S-1-5-32-544", "ADMINISTRATORS",
			"S-1-5-32-545", "USERS",
			"S-1-5-32-546", "GUESTS",
			"S-1-5-32-547", "POWER USERS",
			"S-1-5-32-551", "BACKUP OPERATORS",
			"S-1-5-32-555", "REMOTE DESKTOP USERS",
			"S-1-5-7", "ANONYMOUS LOGON",
		),
		"wellknown_names", po(
			"ADMINISTRATORS", "ADMINISTRATORS",
			"ANONYMOUS LOGON", "ANONYMOUS LOGON",
			"AUTHENTICATED USERS", "AUTHENTICATED USERS",
			"EVERYONE", "EVERYONE",
			"LOCAL SERVICE", "LOCAL SERVICE",
			"LOCAL SYSTEM", "SYSTEM",
			"LOCALSERVICE", "LOCAL SERVICE",
			"LOCALSYSTEM", "SYSTEM",
			"NETWORK SERVICE", "NETWORK SERVICE",
			"NETWORKSERVICE", "NETWORK SERVICE",
			"SYSTEM", "SYSTEM",
			"SYSTEMPROFILE", "SYSTEM",
		),
		"wellknown_authorities", pa(
			"BUILTIN",
			"NT AUTHORITY",
		),
	)
}

func irSpindle() pyjson.Value {
	// The row-identity registry's RULES: the namespace recipe, the object and
	// version keys, the renderings, the positional fallback, one entry per
	// identity (object, kind, scope, version, the ordered identity fields) and
	// the external forms the engine's other maps carry verbatim. SSOT.utils.generator.spindle
	// reads this back from ir.json and joins the notes in SSOT/model/spindle/spindle.yml
	// (prose, the equality rule, the passthrough's forms); `python -m
	// SSOT.utils.generator.spindle --check` holds it, the maps, the recipe and the golden
	// pins (irGolden) in step. Changing an entry's identity: bump its version and
	// re-pin its golden vector — docs/Spindle-Identity.md, the change protocol.
	return po(
		"namespace", po(
			"CAR_NS_URL", "https://github.com/Get-Sybers/Byakugan/stix",
			"SPINDLE_LABEL", "spindle",
			"CAR_NS", "1fba557d-9fd4-5bcc-9546-d3ea3e787f02",
			"SPINDLE_NS", "afab0259-176f-58d2-9e88-8f508fb46232",
		),
		"object_key", "_obj",
		"version_key", "_v",
		"renderings", pa(
			"str",
			"json",
		),
		"positional", po(
			"fields", pa(
				"SourceImage",
				"RecordId",
			),
			"version", pyjson.Int(1),
		),
		"identities", po(
			"l2t_filestat", po(
				"object", "file",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"file_path",
						"file_path",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_firefox_cache", po(
				"object", "http",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"db_path",
						"native.artefact_file",
						nil,
					),
					pa(
						"url",
						"url_full",
						nil,
					),
					pa(
						"visit_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_firefox_places", po(
				"object", "http",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"db_path",
						"native.artefact_file",
						nil,
					),
					pa(
						"url",
						"url_full",
						nil,
					),
					pa(
						"visit_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_javaidx", po(
				"object", "http",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"db_path",
						"native.artefact_file",
						nil,
					),
					pa(
						"url",
						"url_full",
						nil,
					),
					pa(
						"visit_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_lnk", po(
				"object", "file",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"lnk_file",
						"native.lnk_file",
						nil,
					),
					pa(
						"file_path",
						"file_path",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_mft", po(
				"object", "file",
				"kind", "record",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"file_reference",
						"native.file_reference",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_msiecf", po(
				"object", "http",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"db_path",
						"native.artefact_file",
						nil,
					),
					pa(
						"url",
						"url_full",
						nil,
					),
					pa(
						"visit_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_recyclebin", po(
				"object", "file",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"artefact_file",
						"native.artefact_file",
						nil,
					),
					pa(
						"file_path",
						"file_path",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_srum/application_usage", po(
				"object", "process",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"application",
						"native.application",
						nil,
					),
					pa(
						"user_identifier",
						"native.user_identifier",
						nil,
					),
					pa(
						"recorded_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_srum/network_usage", po(
				"object", "flow",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"application",
						"native.application",
						nil,
					),
					pa(
						"user_identifier",
						"native.user_identifier",
						nil,
					),
					pa(
						"interface_luid",
						"native.interface_luid",
						nil,
					),
					pa(
						"recorded_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_text", po(
				"object", "user_session",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"pid",
						"owning_pid",
						nil,
					),
					pa(
						"user",
						"user",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_usnjrnl", po(
				"object", "file",
				"kind", "record",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"usn",
						"native.update_sequence_number",
						nil,
					),
					pa(
						"file_reference",
						"native.file_reference",
						nil,
					),
				),
			),
			"l2t_utmp", po(
				"object", "user_session",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"pid",
						"owning_pid",
						nil,
					),
					pa(
						"terminal",
						"native.terminal",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"l2t_utmpx", po(
				"object", "user_session",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"pid",
						"owning_pid",
						nil,
					),
					pa(
						"terminal",
						"native.terminal",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_exec_cron", po(
				"object", "process",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"command",
						"command_line",
						nil,
					),
					pa(
						"pid",
						"pid",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_exec_prefetch", po(
				"object", "process",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"exe",
						"exe",
						nil,
					),
					pa(
						"prefetch_hash",
						"native.prefetch_hash",
						nil,
					),
					pa(
						"run_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_exec_winreg/amcache", po(
				"object", "process",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"image_path",
						"image_path",
						nil,
					),
					pa(
						"recorded_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_exec_winreg/amcache_link_time", po(
				"object", "file",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"file_path",
						"file_path",
						nil,
					),
					pa(
						"sha1",
						"sha1_hash",
						nil,
					),
				),
			),
			"plaso_exec_winreg/appcompatcache", po(
				"object", "process",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"image_path",
						"image_path",
						nil,
					),
					pa(
						"recorded_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_exec_winreg/bam", po(
				"object", "process",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"key_path",
						"native.key_path",
						nil,
					),
					pa(
						"image_path",
						"image_path",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_exec_winreg/userassist", po(
				"object", "process",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"key_path",
						"native.key_path",
						nil,
					),
					pa(
						"value_name",
						"native.value_name",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_fseventsd", po(
				"object", "file",
				"kind", "record",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"event_identifier",
						"native.event_identifier",
						nil,
					),
					pa(
						"file_path",
						"file_path",
						nil,
					),
				),
			),
			"plaso_olecf", po(
				"object", "file",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"file_path",
						"file_path",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_pecoff", po(
				"object", "file",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"file_path",
						"file_path",
						nil,
					),
					pa(
						"sha256",
						"sha256_hash",
						nil,
					),
				),
			),
			"plaso_registry", po(
				"object", "registry",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"hive",
						"hive",
						nil,
					),
					pa(
						"key_path",
						"key",
						nil,
					),
					pa(
						"last_write",
						"timestamp",
						nil,
					),
				),
			),
			"plaso_service_drivers", po(
				"object", "driver",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"key_path",
						"native.key_path",
						nil,
					),
				),
			),
			"plaso_services", po(
				"object", "service",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"key_path",
						"native.key_path",
						nil,
					),
				),
			),
			"plaso_shellitem", po(
				"object", "file",
				"kind", "entity",
				"scope", "intrinsic",
				"version", pyjson.Int(1),
				"identity", pa(
					pa(
						"origin",
						"native.origin",
						nil,
					),
					pa(
						"file_path",
						"file_path",
						nil,
					),
					pa(
						"event_time",
						"timestamp",
						nil,
					),
				),
			),
		),
		"external", po(
			"esedump_srum_application", po(
				"object", "process",
				"form", po(
					"fields", pa(
						"AppId",
						"UserId",
						"TimeStamp",
					),
				),
			),
			"esedump_srum_network", po(
				"object", "flow",
				"form", po(
					"fields", pa(
						"AppId",
						"UserId",
						"InterfaceLuid",
						"TimeStamp",
						"BytesSent",
						"BytesRecvd",
					),
				),
			),
			"evtx_record", po(
				"object", "process",
				"form", po(
					"fields", pa(
						"Computer",
						"Channel",
						"EventRecordId",
					),
				),
			),
			"goamcache_entry", po(
				"object", "process",
				"form", po(
					"fields", pa(
						"FullPath",
						"FileKeyLastWriteTimestamp",
					),
				),
			),
			"goappcompat_entry", po(
				"object", "process",
				"form", po(
					"fields", pa(
						"SourceFile",
						"ControlSet",
						"CacheEntryPosition",
					),
				),
			),
			"gole_lnk", po(
				"object", "file",
				"form", po(
					"fields", pa(
						"SourceFile",
					),
				),
			),
			"gorb_record", po(
				"object", "file",
				"form", po(
					"fields", pa(
						"SourceName",
					),
				),
			),
			"jlecmd_entry", po(
				"object", "file",
				"form", po(
					"fields", pa(
						"SourceFile",
						"EntryNumber",
					),
				),
			),
			"memory_proc_offset", po(
				"object", "process",
				"form", po(
					"form", "proc-{hex}",
				),
			),
			"prefetch_dump_pf", po(
				"object", "process",
				"form", po(
					"fields", pa(
						"Executable",
						"Hash",
					),
				),
			),
			"recmd_value", po(
				"object", "registry",
				"form", po(
					"fields", pa(
						"HivePath",
						"KeyPath",
						"ValueName",
					),
				),
			),
			"sysmon_process_guid", po(
				"object", "process",
				"form", po(
					"marker", po(
						"payload", "ProcessGuid",
					),
				),
			),
			"zeek_cert_fp", po(
				"object", "file",
				"form", po(
					"field", "fingerprint",
				),
			),
			"zeek_fuid", po(
				"object", "file",
				"form", po(
					"fields", pa(
						"fuid",
					),
				),
			),
			"zeek_uid", po(
				"object", "flow",
				"form", po(
					"field", "uid",
				),
			),
			"zeek_uid_trans_depth", po(
				"object", "http",
				"form", po(
					"fields", pa(
						"uid",
						"trans_depth",
					),
				),
			),
			"zeek_uid_trans_id", po(
				"object", "flow",
				"form", po(
					"fields", pa(
						"uid",
						"trans_id",
					),
				),
			),
		),
	)
}

func irGolden() pyjson.Value {
	// The golden vectors: per entry the rendered key and the guid the recipe
	// mints for its sample (a real corpus row, or a labelled synthetic one), the
	// positional vector, one vector per external form and the recipe vector.
	// Pins, not derivations: ids_test replays them here and SSOT.utils.generator.spindle
	// re-mints them in Python, so a changed identity or sample without a new pin
	// (and version) fails both. Each sample's provenance: the comment above it.
	return po(
		"spindle", po(
			"version", pyjson.Int(2),
			"recipe", po(
				"canonical_json", po(
					"input", po(
						"b", pyjson.Int(1),
						"a", "é",
					),
					"output", "{\"a\":\"é\",\"b\":1}",
				),
				"namespaces", po(
					"STIX_NS", "00abedb4-aa42-466c-9c01-fed23315a9b7",
					"CAR_NS", "1fba557d-9fd4-5bcc-9546-d3ea3e787f02",
					"SPINDLE_NS", "afab0259-176f-58d2-9e88-8f508fb46232",
				),
				"mint", "guid = uuid5(SPINDLE_NS, canonical_json(key))",
			),
		),
		"positional", po(
			"version", pyjson.Int(1),
			"fields", pa(
				"SourceImage",
				"RecordId",
			),
			"source", "synthetic",
			"key", po(
				"_obj", "file",
				"_v", pyjson.Int(1),
				"SourceImage", "M57-JO.jsonl",
				"RecordId", "42",
			),
			"guid", "c2a2034c-66e0-5af6-9576-7f523a541f10",
		),
		"identities", pa(
			// golden: real: M57-JO filestat row (tests/test_spindle_ids.py _FILESTAT); the fixture's wrap time
			po(
				"name", "l2t_filestat",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"file_path", "\\Program Files\\app\\FPEXT.MSG",
					"event_time", "2020-09-16T13:14:30.462820Z",
				),
				"guid", "fef81767-4b0e-540a-a830-031b85f14bcc",
			),
			// golden: synthetic: M57-JO-shaped (tests/test_car_plaso_web.py)
			po(
				"name", "l2t_firefox_cache",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "http",
					"_v", pyjson.Int(1),
					"db_path", "NTFS:\\Documents and Settings\\Jo\\Local Settings\\Application Data\\Mozilla\\Firefox\\Profiles\\x.default\\Cache\\_CACHE_001_",
					"url", "http://windowsupdate.microsoft.com/",
					"visit_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "1bcdb758-ae1c-5b46-8420-57ec34d6ed5f",
			),
			// golden: synthetic: M57-JO-shaped (tests/test_car_plaso_web.py)
			po(
				"name", "l2t_firefox_places",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "http",
					"_v", pyjson.Int(1),
					"db_path", "NTFS:\\Documents and Settings\\Jo\\Application Data\\Mozilla\\Firefox\\Profiles\\x.default\\places.sqlite",
					"url", "http://windowsupdate.microsoft.com/",
					"visit_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "472d594d-b0be-540c-ae6b-c41ccd6cb215",
			),
			// golden: synthetic: M57-JO-shaped (tests/test_car_plaso_web.py)
			po(
				"name", "l2t_javaidx",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "http",
					"_v", pyjson.Int(1),
					"db_path", "NTFS:\\Documents and Settings\\Jo\\Application Data\\Sun\\Java\\Deployment\\cache\\6.0\\12\\1e0d05cc-6a7b1b6d.idx",
					"url", "http://dl.javafx.com/jogl.jar",
					"visit_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "faf26bb5-c15f-54d2-9d91-dfa021c9faff",
			),
			// golden: synthetic: M57-JO-shaped (tests/test_car_plaso_web.py; the shortcut path is not the real one)
			po(
				"name", "l2t_lnk",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"lnk_file", "NTFS:\\Documents and Settings\\Jo\\Desktop\\OpenOffice.org.lnk",
					"file_path", "C:\\Program Files\\OO3\\soffice.exe",
					"event_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "f686d851-c7c8-5ad5-afa0-4ca78a50fd2d",
			),
			// golden: synthetic: no real mft row in the corpus (tests/test_spindle_ids.py _MFT)
			po(
				"name", "l2t_mft",
				"kind", "record",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"file_reference", "843",
					"event_time", "2020-09-16T13:14:30.462820Z",
				),
				"guid", "068d2085-7fa8-5c23-b8a0-708ad624c773",
			),
			// golden: synthetic: M57-JO-shaped visit (tests/test_car_plaso_web.py; the index.dat path is not the real one)
			po(
				"name", "l2t_msiecf",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "http",
					"_v", pyjson.Int(1),
					"db_path", "NTFS:\\Documents and Settings\\Jo\\Local Settings\\Temporary Internet Files\\Content.IE5\\index.dat",
					"url", "http://windowsupdate.microsoft.com/x",
					"visit_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "f779714e-f2ab-5e43-b8a5-473efe90ccfe",
			),
			// golden: synthetic: M57-JO-shaped (tests/test_car_plaso_web.py)
			po(
				"name", "l2t_recyclebin",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"artefact_file", "NTFS:\\RECYCLER\\S-1-5-21-606747145-1547161642-1644491937-500\\INFO2",
					"file_path", "C:\\Documents and Settings\\Jo\\secret.xls",
					"event_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "8c5cd823-db54-563d-81b3-1536972aac3d",
			),
			// golden: synthetic: LoneWolf-shaped (tests/test_car_srum_recmd.py)
			po(
				"name", "l2t_srum/application_usage",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "process",
					"_v", pyjson.Int(1),
					"application", "\\Device\\HarddiskVolume4\\Windows\\System32\\LogonUI.exe",
					"user_identifier", "S-1-5-18",
					"recorded_time", "2018-03-27T12:19:00Z",
				),
				"guid", "5d2c8766-f567-5a22-ba28-88db1338b619",
			),
			// golden: synthetic: LoneWolf-shaped (tests/test_car_srum_recmd.py)
			po(
				"name", "l2t_srum/network_usage",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "flow",
					"_v", pyjson.Int(1),
					"application", "DiagTrack",
					"user_identifier", "S-1-5-21-1-2-3-1001",
					"interface_luid", "19985273102270464",
					"recorded_time", "2018-03-27T12:19:00Z",
				),
				"guid", "46be4a7e-d922-5388-81a5-585aa3b1e738",
			),
			// golden: real: dualserver sshd Accepted row (tests/test_car_plaso_linux.py _SSH); the fixture's wrap time
			po(
				"name", "l2t_text",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "user_session",
					"_v", pyjson.Int(1),
					"pid", "3756",
					"user", "insec",
					"event_time", "2020-09-16T13:14:30.462820Z",
				),
				"guid", "e1a0dee2-1e31-5f03-8c97-e8d5bcedb9ac",
			),
			// golden: real: M57-JO usnjrnl row (tests/test_spindle_ids.py _USN)
			po(
				"name", "l2t_usnjrnl",
				"kind", "record",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"usn", "1048576",
					"file_reference", "281474976727294",
				),
				"guid", "e9e7f63e-c0a2-53b0-8a13-eb628df6843b",
			),
			// golden: real: dualserver wtmp USER_PROCESS row (tests/test_car_plaso_linux.py _UTMP); the fixture's wrap time
			po(
				"name", "l2t_utmp",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "user_session",
					"_v", pyjson.Int(1),
					"pid", "3401",
					"terminal", "tty7",
					"event_time", "2020-09-16T13:14:30.462820Z",
				),
				"guid", "d08f2b4d-4324-5d5c-8a92-c135fac818d2",
			),
			// golden: synthetic: no utmpx row in the corpus; shaped like the utmp one
			po(
				"name", "l2t_utmpx",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "user_session",
					"_v", pyjson.Int(1),
					"pid", "501",
					"terminal", "ttys000",
					"event_time", "2020-09-16T13:14:30.462820Z",
				),
				"guid", "3bbc38ab-8ac0-5aa2-bc78-d4028e4f5795",
			),
			// golden: real: dualserver cron task-run row (tests/test_car_plaso_exec.py _CRON)
			po(
				"name", "plaso_exec_cron",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "process",
					"_v", pyjson.Int(1),
					"command", "test -x /etc/cron.daily/popularity-contest && /etc/cron.daily/popularity-contest --crond",
					"pid", "2534",
					"event_time", "2020-08-26T11:46:13.000000Z",
				),
				"guid", "02fb1264-b522-55cf-9c74-568b97d3f3ca",
			),
			// golden: real: M57-JO SVCHOST.EXE-3530F672.pf run (tests/test_car_plaso_exec.py _PREFETCH_EXEC)
			po(
				"name", "plaso_exec_prefetch",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "process",
					"_v", pyjson.Int(1),
					"exe", "SVCHOST.EXE",
					"prefetch_hash", "892401266",
					"run_time", "2009-11-20T09:31:29.671875Z",
				),
				"guid", "9c9a2690-4727-5eda-94e1-6968d3e8168b",
			),
			// golden: synthetic: no amcache row in the corpus (tests/test_car_plaso_exec.py _AMCACHE)
			po(
				"name", "plaso_exec_winreg/amcache",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "process",
					"_v", pyjson.Int(1),
					"image_path", "c:\\users\\bob\\downloads\\evil.exe",
					"recorded_time", "2023-05-01T10:00:00.000000Z",
				),
				"guid", "cbebdba4-d979-509a-95d2-f6086a7a9efc",
			),
			// golden: synthetic: the same entry's Link Time row (tests/test_car_plaso_exec.py _AMCACHE_LINK)
			po(
				"name", "plaso_exec_winreg/amcache_link_time",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"file_path", "c:\\users\\bob\\downloads\\evil.exe",
					"sha1", "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",
				),
				"guid", "781d4f10-ba73-54ab-a36e-71246cfb24ba",
			),
			// golden: real: M57-JO AppCompatCache row (tests/test_car_plaso_exec.py _APPCOMPAT)
			po(
				"name", "plaso_exec_winreg/appcompatcache",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "process",
					"_v", pyjson.Int(1),
					"image_path", "\\??\\C:\\WINDOWS\\system32\\hkcmd.exe",
					"recorded_time", "2004-02-10T18:31:30.000000Z",
				),
				"guid", "8968e86e-b445-5d89-b6f0-4ada1121a0ba",
			),
			// golden: synthetic: no bam row in the corpus (tests/test_car_plaso_exec.py _BAM)
			po(
				"name", "plaso_exec_winreg/bam",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "process",
					"_v", pyjson.Int(1),
					"key_path", "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\bam\\State\\UserSettings\\S-1-5-21-1-2-3-1001",
					"image_path", "\\Device\\HarddiskVolume2\\Windows\\System32\\notepad.exe",
					"event_time", "2023-05-01T11:00:00.000000Z",
				),
				"guid", "0ff183da-a2cc-5ff1-969d-98837e8c5c02",
			),
			// golden: real: M57-JO UserAssist row (tests/test_car_plaso_exec.py _USERASSIST_RUNPATH)
			po(
				"name", "plaso_exec_winreg/userassist",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "real",
				"key", po(
					"_obj", "process",
					"_v", pyjson.Int(1),
					"key_path", "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{75048700-EF1F-11D0-9888-006097DEACF9}\\Count",
					"value_name", "UEME_RUNPATH:E:\\R54402.EXE",
					"event_time", "2009-11-20T01:23:45.000000Z",
				),
				"guid", "e0862967-c63f-5dfb-aa1c-a6db372da12b",
			),
			// golden: synthetic: no fseventsd row in the corpus; the plaso FSEvents record shape
			po(
				"name", "plaso_fseventsd",
				"kind", "record",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"event_identifier", "226530",
					"file_path", "/Users/jo/Documents/notes.txt",
				),
				"guid", "cd7ebdf2-0e7f-554a-8c47-7c7a7975aa8f",
			),
			// golden: synthetic: no olecf row in the corpus; an OLE document's summary-info row
			po(
				"name", "plaso_olecf",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"file_path", "\\Documents and Settings\\Jo\\My Documents\\budget.xls",
					"event_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "9dddb200-9b58-5f57-a1c5-96c6c6ae9961",
			),
			// golden: synthetic: tests/test_car_plaso_fs_extra.py _PE_HEADER
			po(
				"name", "plaso_pecoff",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"file_path", "\\Windows\\System32\\evil.dll",
					"sha256", "b5de10a000000000000000000000000000000000000000000000000000000000",
				),
				"guid", "f0b51854-1690-5460-9841-4e17061c24a2",
			),
			// golden: synthetic: M57-JO-shaped Run key snapshot (tests/test_spindle_ids.py _REGISTRY)
			po(
				"name", "plaso_registry",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "registry",
					"_v", pyjson.Int(1),
					"hive", "NTFS:\\WINDOWS\\system32\\config\\software",
					"key_path", "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
					"last_write", "2020-09-16T13:14:30.462820Z",
				),
				"guid", "a575d9ce-94fc-5bee-b275-796a81fdda40",
			),
			// golden: synthetic: a kernel driver's Services subkey, the LoneWolf iagpio row's key (tests/test_car_services.py)
			po(
				"name", "plaso_service_drivers",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "driver",
					"_v", pyjson.Int(1),
					"key_path", "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\iagpio",
				),
				"guid", "8097702b-d342-52fc-858d-b2e1c946f503",
			),
			// golden: synthetic: a Services subkey in the shape the LoneWolf rows have (tests/test_car_services.py)
			po(
				"name", "plaso_services",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "service",
					"_v", pyjson.Int(1),
					"key_path", "HKEY_LOCAL_MACHINE\\System\\ControlSet001\\Services\\BITS",
				),
				"guid", "1524e30e-3fcf-537e-ac1b-b4bb62f9ee0d",
			),
			// golden: synthetic: a shell item embedded in the lnk above
			po(
				"name", "plaso_shellitem",
				"kind", "entity",
				"version", pyjson.Int(1),
				"source", "synthetic",
				"key", po(
					"_obj", "file",
					"_v", pyjson.Int(1),
					"origin", "NTFS:\\Documents and Settings\\Jo\\Desktop\\OpenOffice.org.lnk",
					"file_path", "C:\\Program Files\\OO3\\soffice.exe",
					"event_time", "2009-11-20T19:13:29.625000Z",
				),
				"guid", "a7e59ec8-7d03-5df4-b5bf-8151bff49aa7",
			),
		),
		"external", pa(
			// golden: real: LoneWolf SRUDB.dat ApplicationResourceUsage
			po(
				"name", "esedump_srum_application",
				"kind", "record",
				"source", "real",
				"car_object", "process",
				"values", po(
					"AppId", pyjson.Int(388),
					"UserId", pyjson.Int(951),
					"TimeStamp", "2024-02-20T07:50:59Z",
				),
				"guid", "process-388-951-2024-02-20T07:50:59Z",
			),
			// golden: real: LoneWolf SRUDB.dat NetworkDataUsage (scratchpad stage3-parity)
			po(
				"name", "esedump_srum_network",
				"kind", "record",
				"source", "real",
				"car_object", "flow",
				"values", po(
					"AppId", pyjson.Int(102),
					"UserId", pyjson.Int(8),
					"InterfaceLuid", pyjson.Int(1689399632855040),
					"TimeStamp", "2024-02-20T07:50:00Z",
					"BytesSent", pyjson.Int(2100),
					"BytesRecvd", pyjson.Int(1440),
				),
				"guid", "flow-102-8-1689399632855040-2024-02-20T07:50:00Z-2100-1440",
			),
			// golden: real: LoneWolf Security 4688 (tests/test_car_winevt_adapter.py)
			po(
				"name", "evtx_record",
				"kind", "record",
				"source", "real",
				"car_object", "process",
				"values", po(
					"Computer", "WIN-1M3263ACE5D",
					"Channel", "Security",
					"EventRecordId", pyjson.Int(2623),
				),
				"guid", "process-WIN-1M3263ACE5D-Security-2623",
			),
			// golden: synthetic: the record goamcache writes for its own test hive
			po(
				"name", "goamcache_entry",
				"kind", "entity",
				"source", "synthetic",
				"car_object", "process",
				"values", po(
					"FullPath", "c:\\windows\\system32\\notepad.exe",
					"FileKeyLastWriteTimestamp", "2024-03-01T12:00:00Z",
				),
				"guid", "process-c:\\windows\\system32\\notepad.exe-2024-03-01T12:00:00Z",
			),
			// golden: synthetic: the record goappcompat writes for its own test hive
			po(
				"name", "goappcompat_entry",
				"kind", "record",
				"source", "synthetic",
				"car_object", "process",
				"values", po(
					"SourceFile", "/input/Windows/System32/config/SYSTEM",
					"ControlSet", pyjson.Int(1),
					"CacheEntryPosition", pyjson.Int(0),
				),
				"guid", "process-/input/Windows/System32/config/SYSTEM-1-0",
			),
			// golden: real: the shortcut golnk ships as test data, as gole records it
			po(
				"name", "gole_lnk",
				"kind", "record",
				"source", "real",
				"car_object", "file",
				"values", po(
					"SourceFile", "/input/Users/IEUser/Desktop/sample.lnk",
				),
				"guid", "file-/input/Users/IEUser/Desktop/sample.lnk",
			),
			// golden: synthetic: the record gorb writes for its own test $I file
			po(
				"name", "gorb_record",
				"kind", "record",
				"source", "synthetic",
				"car_object", "file",
				"values", po(
					"SourceName", "/input/_Recycle.Bin/S-1-5-21-1-2-3-1001/_IQ3K5N7.docx",
				),
				"guid", "file-/input/_Recycle.Bin/S-1-5-21-1-2-3-1001/_IQ3K5N7.docx",
			),
			// golden: synthetic (tests/test_car_jlecmd.py shape)
			po(
				"name", "jlecmd_entry",
				"kind", "record",
				"source", "synthetic",
				"car_object", "file",
				"values", po(
					"SourceFile", "/in/fb3b.automaticDestinations-ms",
					"EntryNumber", pyjson.Int(1),
				),
				"guid", "file-/in/fb3b.automaticDestinations-ms-1",
			),
			// golden: synthetic: 0x1a2b -> proc-1a2b (tests/test_derive.py)
			po(
				"name", "memory_proc_offset",
				"kind", "entity",
				"source", "synthetic",
				"car_object", "process",
				"values", po(
					"offset", pyjson.Int(6699),
				),
				"guid", "proc-1a2b",
			),
			// golden: real: LoneWolf ADDINUTIL.EXE-4E6085D4.pf
			po(
				"name", "prefetch_dump_pf",
				"kind", "entity",
				"source", "real",
				"car_object", "process",
				"values", po(
					"Executable", "ADDINUTIL.EXE",
					"Hash", "0x4E6085D4",
				),
				"guid", "process-ADDINUTIL.EXE-0x4E6085D4",
			),
			// golden: synthetic (tests/test_car_srum_recmd.py shape)
			po(
				"name", "recmd_value",
				"kind", "record",
				"source", "synthetic",
				"car_object", "registry",
				"values", po(
					"HivePath", "/in/UsrClass.dat",
					"KeyPath", "S-1-5-21-1_Classes\\X",
					"ValueName", "LangID",
				),
				"guid", "registry-/in/UsrClass.dat-S-1-5-21-1_Classes\\X-LangID",
			),
			// golden: real: a Sysmon ProcessGuid (tests/test_car_winevt_adapter.py)
			po(
				"name", "sysmon_process_guid",
				"kind", "entity",
				"source", "real",
				"car_object", "process",
				"values", po(
					"ProcessGuid", "{DFAE8213-70EB-5CDD-0000-0010F66D0A00}",
				),
				"guid", "{DFAE8213-70EB-5CDD-0000-0010F66D0A00}",
			),
			// golden: synthetic (tests/test_car_zeek_x509.py)
			po(
				"name", "zeek_cert_fp",
				"kind", "entity",
				"source", "synthetic",
				"car_object", "file",
				"values", po(
					"fingerprint", "bac9e9e2d4e38c7716fc17dcd701dd45e226cd9b623f21e9a145921fb5b6dc4d",
				),
				"guid", "bac9e9e2d4e38c7716fc17dcd701dd45e226cd9b623f21e9a145921fb5b6dc4d",
			),
			// golden: synthetic (tests/test_car_zeek_extra.py)
			po(
				"name", "zeek_fuid",
				"kind", "entity",
				"source", "synthetic",
				"car_object", "file",
				"values", po(
					"fuid", "FdEQ",
				),
				"guid", "file-FdEQ",
			),
			// golden: synthetic: Zeek uid shape (tests/test_car_zeek_conn.py)
			po(
				"name", "zeek_uid",
				"kind", "entity",
				"source", "synthetic",
				"car_object", "flow",
				"values", po(
					"uid", "CtEReq24zLXEGt4V67",
				),
				"guid", "CtEReq24zLXEGt4V67",
			),
			// golden: synthetic (tests/test_car_zeek_extra.py)
			po(
				"name", "zeek_uid_trans_depth",
				"kind", "record",
				"source", "synthetic",
				"car_object", "http",
				"values", po(
					"uid", "Cno6",
					"trans_depth", pyjson.Int(1),
				),
				"guid", "http-Cno6-1",
			),
			// golden: synthetic (tests/test_car_zeek_dns.py)
			po(
				"name", "zeek_uid_trans_id",
				"kind", "record",
				"source", "synthetic",
				"car_object", "flow",
				"values", po(
					"uid", "CEVU",
					"trans_id", pyjson.Int(23150),
				),
				"guid", "flow-CEVU-23150",
			),
		),
	)
}
