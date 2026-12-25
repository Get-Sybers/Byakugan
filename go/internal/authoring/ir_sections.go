// The static (non-map) IR sections — marker kinds, routes, evtx_maps, adapters,
// canon_user — authored here in Go. Bootstrapped once from the committed
// ir.json when authoring moved out of Python; hand-maintained since. The
// identity sections, spindle and golden, are the model's (identity.go).
// `byakugan-parse gen-ir` serialises them all and `gen-ir --check` gates drift.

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
