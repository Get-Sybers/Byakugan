// The IR sections that are not maps and are written here in Go: the kinds of
// marker, and the adapters. The other ones are the model's (model_files.go).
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

// irAdapters names the adapters: what takes a file's records apart before a map
// reads them, and the maps that read what comes out. A route to an adapter has
// its name in the place of a map's.
func irAdapters(evtxMaps pyjson.Value) pyjson.Value {
	return po(
		"jlecmd_dest", po("adapter", "jlecmd", "maps", pa("jlecmd_dest")),
		"l2t_winevt", po("adapter", "winevt", "maps", evtxMaps),
	)
}
