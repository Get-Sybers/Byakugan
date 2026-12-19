// Variant gates of the gowindowlicker sub-tools that parse one Windows
// artefact each and write their own record shape (Get-Sybers/gowindowlicker):
//
//	gorb        -> gorb_is_deletion          (a Recycle Bin $I record)
//	goappcompat -> goappcompat_is_entry      (a ShimCache entry)
//	goamcache   -> goamcache_is_file_entry   (an InventoryApplicationFile entry)
//	gole        -> gole_has_created / _modified / _accessed (a shortcut's target times)
//
// Each reads the tool's own UNWRAPPED record, like the RECmd and JLECmd gates.
package predicates

import (
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

func init() {
	Register("gorb_is_deletion", func(r *record.Record) bool {
		return record.PyStr(r.Get("FileType")) == "$I" && record.Truthy(r.Get("FileName"))
	})
	Register("goappcompat_is_entry", func(r *record.Record) bool {
		return record.Truthy(r.Get("Path"))
	})
	Register("goamcache_is_file_entry", func(r *record.Record) bool {
		return record.Truthy(r.Get("FullPath"))
	})
	Register("gole_has_created", func(r *record.Record) bool { return gotoolsLnkTime(r, "TargetCreated") })
	Register("gole_has_modified", func(r *record.Record) bool { return gotoolsLnkTime(r, "TargetModified") })
	Register("gole_has_accessed", func(r *record.Record) bool { return gotoolsLnkTime(r, "TargetAccessed") })
}

// gotoolsLnkTime is true when the shortcut names its target and records the
// given target time. An unset FILETIME decodes to the year 1601 and Go's zero
// time to the year 1: neither is a time the target was touched.
func gotoolsLnkTime(r *record.Record, field string) bool {
	if !record.Truthy(r.Get("LocalPath")) && !record.Truthy(r.Get("TargetIDAbsolutePath")) {
		return false
	}
	ts, ok := r.Get(field).(string)
	return ok && ts != "" && !strings.HasPrefix(ts, "1601-") && !strings.HasPrefix(ts, "0001-")
}
