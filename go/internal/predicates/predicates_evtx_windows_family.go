// Variant predicates of SSOT/utils/generator/mappings/evtx_windows.py — the
// evtx_security_sessions (Security 4624/4634/4647/4778/4779 → user_session),
// evtx_services (System 7045 / Security 4697 → service) and evtx_process
// (Security 4688 → process) families, ported clause by clause. Every gate is
// `rec.get("EventId") == <id> and "<Channel>" in str(rec.get("Channel", ""))`.
//
// FILE NAME: a Go file whose name ends in `_windows.go` carries an implicit
// GOOS=windows build constraint, so the linux build would silently drop it and
// every gate here would read as "not registered". `_family` defeats that.
package predicates

import (
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

func init() {
	Register("evtxwin_is_sec_4624", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "Security", 4624)
	})
	// `in (4634, 4647, 4779)`: tuple membership is `==` per element.
	Register("evtxwin_is_sec_logoff", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "Security", 4634, 4647, 4779)
	})
	Register("evtxwin_is_sec_4778", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "Security", 4778)
	})
	// 4800 "the workstation was locked" / 4801 "the workstation was unlocked"
	Register("evtxwin_is_sec_4800", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "Security", 4800)
	})
	Register("evtxwin_is_sec_4801", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "Security", 4801)
	})
	Register("evtxwin_is_sys_7045", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "System", 7045)
	})
	Register("evtxwin_is_sec_4697", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "Security", 4697)
	})
	Register("evtxwin_is_sec_4688", func(r *record.Record) bool {
		return evtxwinIsChannelEvent(r, "Security", 4688)
	})
}

// evtxwinIsChannelEvent is the module's single gate shape: EventId equals one
// of ids (numEq) and the Channel string (getStr) contains channel.
func evtxwinIsChannelEvent(r *record.Record, channel string, ids ...int64) bool {
	v := r.Get("EventId")
	hit := false
	for _, id := range ids {
		if numEq(v, id) {
			hit = true
			break
		}
	}
	return hit && strings.Contains(getStr(r, "Channel"), channel)
}
