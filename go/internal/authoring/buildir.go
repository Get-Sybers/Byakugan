package authoring

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/predicates"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// IRVersion is the IR document version this authoring layer emits (export_ir's
// IR_VERSION / ir.Version).
const IRVersion = 1

// po builds an insertion-ordered pyjson object from alternating (string key,
// value) pairs — the compact literal form the generated ir_sections.go uses. A
// malformed call (odd argument count, or a non-string key) is a programming
// error in the generated tables, so it panics rather than silently dropping a
// pair or mis-typing a key.
func po(kv ...pyjson.Value) *pyjson.Object {
	if len(kv)%2 != 0 {
		panic("authoring.po: odd number of arguments (keys and values must pair up)")
	}
	o := pyjson.NewObject()
	for i := 0; i < len(kv); i += 2 {
		k, ok := kv[i].(string)
		if !ok {
			panic(fmt.Sprintf("authoring.po: key %d is %T, want string", i, kv[i]))
		}
		o.Set(k, kv[i+1])
	}
	return o
}

// pa builds a pyjson array.
func pa(vs ...pyjson.Value) []pyjson.Value { return vs }

// mappingsSection assembles the IR `mappings` object from the Go-authored map
// registry (sorted keys, as export_ir emits).
func mappingsSection() *pyjson.Object {
	o := pyjson.NewObject()
	for _, k := range Keys() {
		e, ok := Lookup(k)
		if !ok { // Keys() derives from the registry, so this is an unreachable invariant break
			panic("authoring: Keys() lists " + k + " but Lookup() has no entry")
		}
		o.Set(k, e.Encode())
	}
	return o
}

// predicateNames is the IR `predicate_names` — the LIVE Go predicate registry
// (sorted), so the names the engine can dispatch are the source of truth (not a
// transcribed list).
func predicateNames() []pyjson.Value {
	ns := predicates.Registered()
	sort.Strings(ns)
	out := make([]pyjson.Value, len(ns))
	for i, n := range ns {
		out[i] = n
	}
	return out
}

// BuildIR assembles the full IR document — the Go-native equivalent of
// byakugan/export_ir.py's build_ir(). `mappings` comes from the Go authoring
// registry, `predicate_names` from the live Go predicate registry, `marker_kinds`
// and `adapters` from ir_sections.go, and the rest from the model
// (model_files.go). Insertion order here need not match export_ir (the engine
// reads by key; equality is checked via Canonical, which sorts). It refuses a map
// that names an object, an action or a field the model does not have.
func BuildIR() (*pyjson.Object, error) {
	m, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	if found := problems(m); len(found) > 0 {
		return nil, fmt.Errorf("the maps and the model (SSOT/model/car/objects/) differ:\n  %s", strings.Join(found, "\n  "))
	}
	identity, err := readModelFile("identity.json", rawIdentity)
	if err != nil {
		return nil, err
	}
	parsers, err := readModelFile("parsers.json", rawParsers)
	if err != nil {
		return nil, err
	}
	evtxMaps, err := parsers.section("evtx_maps")
	if err != nil {
		return nil, err
	}
	o := pyjson.NewObject()
	o.Set("ir_version", pyjson.Int(IRVersion))
	o.Set("marker_kinds", irMarkerKinds())
	o.Set("mappings", mappingsSection())
	o.Set("adapters", irAdapters(evtxMaps))
	o.Set("predicate_names", predicateNames())
	if err := parsers.addTo(o, "routes", "evtx_maps"); err != nil {
		return nil, err
	}
	if err := identity.addTo(o, "spindle", "canon_user", "golden"); err != nil {
		return nil, err
	}
	return o, nil
}
