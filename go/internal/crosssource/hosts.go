package crosssource

import (
	"os"
	"strings"
	"unicode/utf8"

	"github.com/Get-Sybers/Byakugan/go/internal/helper"
	"github.com/Get-Sybers/Byakugan/go/internal/nativeids"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// RegistryFile is the name of a case's L1-physical registry. It starts with a
// dot so that no walk for sources enters it.
const RegistryFile = ".L1-physical.db"

// RegistryBinEnv names the registry reader to run, where it is not beside
// this binary or on PATH.
const RegistryBinEnv = "BYAKUGAN_L1PHYSICAL_BIN"

// reader is the registry reader. It is another module's binary, because the
// registry is a SQLite file and this module has no dependencies.
var reader = helper.Program{
	Name: "byakugan-l1physical", Env: RegistryBinEnv,
	What: "the L1-physical registry reader", Needs: "the case's registry is read by it",
	Build: "make -C go/l1physical build",
}

// RegistryPath is the registry a case is read with: the one given, or the one
// in the case directory. It is "" when that file is not there, and the case
// is then read without one.
func RegistryPath(caseDir, given string) string {
	path := given
	if path == "" {
		path = pypath.Join(caseDir, RegistryFile)
	}
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

// RegistryRows reads the rows of a registry, as they are stored.
func RegistryRows(path string) ([]*pyjson.Object, error) {
	return reader.Objects("spindles", "--db", path)
}

// blank is the engine's blank rule: null, nothing, white space and "-".
func blank(v pyjson.Value) bool {
	if v == nil {
		return true
	}
	s := record.Strip(record.PyStr(v))
	return s == "" || s == "-"
}

// A HostGroup is what the registry holds for one machine: the assets it was
// collected as, the names the lanes gave it, and its volumes and disks.
type HostGroup struct {
	HostID                   string
	Assets, Labels           []string
	VolumeGUIDs, DiskSerials []string
}

func add(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// ReconcileHosts groups the registry's rows by the host id the operating
// system gives a machine, which is the same whoever parsed the image. The
// rows are stored as they were collected, so this is where a volume GUID and
// a disk serial are put in their canonical form. Rows with no host id are
// grouped under "": they name no machine and join nothing.
func ReconcileHosts(rows []*pyjson.Object) []*HostGroup {
	var out []*HostGroup
	byID := map[string]*HostGroup{}
	for _, row := range rows {
		id := ""
		if v := get(row, "host_id"); record.Truthy(v) {
			id = record.Strip(record.PyStr(v))
		}
		h, ok := byID[id]
		if !ok {
			h = &HostGroup{HostID: id}
			byID[id] = h
			out = append(out, h)
		}
		h.Assets = append(h.Assets, record.PyStr(get(row, "asset_id")))
		if label := get(row, "host_label"); !blank(label) {
			h.Labels = add(h.Labels, record.Strip(record.PyStr(label)))
		}
		if volume, ok := nativeids.Canonical(get(row, "volume_guid")); ok && volume != "" {
			h.VolumeGUIDs = add(h.VolumeGUIDs, volume)
		}
		if serial, ok := nativeids.AsSerial(get(row, "disk_serial")); ok && serial != "" {
			h.DiskSerials = add(h.DiskSerials, serial)
		}
	}
	return out
}

// noHost are the host values that name no machine: nothing, the parsers' "-",
// and the name every unconfigured Linux image or appliance has. Sources that
// carry one are unrelated until something else says otherwise.
var noHost = map[string]bool{"": true, "-": true, "localhost": true, "localhost.localdomain": true}

// joinable is host when it names a machine, and nil when it does not.
func joinable(host pyjson.Value) pyjson.Value {
	if host == nil || noHost[strings.ToLower(record.Strip(record.PyStr(host)))] {
		return nil
	}
	return host
}

// A HostScope says which machine a row belongs to, so that one machine's
// lanes share a scope whatever each lane called it. It is settled in this
// order: the host id the parser stamped on the record; else the host id the
// registry records for the source's evidence asset; else the one host id the
// registry lists the row's host label under; else the label itself. A label
// the registry lists under two host ids names no one machine.
type HostScope struct {
	assets  []string // in the order the registry first lists them
	byAsset map[string]string
	byLabel map[string][]string
}

// NewHostScope is the scope a registry's host groups give. No groups give a
// scope that knows only labels.
func NewHostScope(groups []*HostGroup) *HostScope {
	s := &HostScope{byAsset: map[string]string{}, byLabel: map[string][]string{}}
	for _, g := range groups {
		if g.HostID == "" {
			continue // no host id: joins nothing
		}
		for _, asset := range g.Assets {
			if _, known := s.byAsset[asset]; !known {
				s.assets = append(s.assets, asset)
			}
			s.byAsset[asset] = g.HostID
		}
		for _, label := range g.Labels {
			folded := strings.ToLower(label)
			s.byLabel[folded] = add(s.byLabel[folded], g.HostID)
		}
	}
	return s
}

// assetHost is the host of the asset a source is named after. A source of the
// flat layout is named <lane>_<tool>_<asset id>, so the longest asset id the
// name ends in is taken.
func (s *HostScope) assetHost(source string) (string, bool) {
	best, found := "", false
	for _, asset := range s.assets {
		if source != asset && !strings.HasSuffix(source, "_"+asset) {
			continue
		}
		if !found || utf8.RuneCountInString(asset) > utf8.RuneCountInString(best) {
			best, found = asset, true
		}
	}
	return s.byAsset[best], found
}

// Of returns the machine a row's host-scoped keys are scoped to, or nil.
func (s *HostScope) Of(row *pyjson.Object) pyjson.Value {
	if stamp, ok := get(native(row), "Host").(*pyjson.Object); ok {
		if id := get(stamp, "MachineID"); record.Truthy(id) {
			return strings.ToLower(record.Strip(record.PyStr(id)))
		}
	}
	source := ""
	if v := get(row, "_source"); record.Truthy(v) {
		source = record.PyStr(v)
	}
	if host, ok := s.assetHost(source); ok && host != "" {
		return host
	}
	label := joinable(get(row, "source_host"))
	if label == nil {
		return nil
	}
	ids := s.byLabel[strings.ToLower(record.PyStr(label))]
	switch len(ids) {
	case 0:
		return label
	case 1:
		return ids[0]
	}
	return nil
}
