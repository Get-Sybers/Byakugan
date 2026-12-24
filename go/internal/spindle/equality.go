package spindle

import (
	"math/big"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// The kinds of identity that name the same thing whoever recorded it, and the
// reserved names of a spindle key.
const (
	kindRecord = "record"
	kindEntity = "entity"
	objectKey  = "_obj"
	versionKey = "_v"
)

// nativeOf is the native record of a row, under either name it goes by: an
// event's `_native` or a written row's `native`. Anything but an object reads
// as an empty one.
func nativeOf(ev *pyjson.Object) *pyjson.Object {
	v, ok := ev.Get("_native")
	if !ok {
		v, _ = ev.Get("native")
	}
	if o, isObject := v.(*pyjson.Object); isObject {
		return o
	}
	return pyjson.NewObject()
}

// entryOf is the registry entry a row was minted under: the entry of the
// row's artefact, for its object, whose identity names and version are the
// key's. There is none for a positional row, a row that carries a sensor's
// own id, or a key that matches no entry.
func (r *registry) entryOf(ev *pyjson.Object) *entry {
	keyValue, _ := nativeOf(ev).Get(NativeKey)
	key, ok := keyValue.(*pyjson.Object)
	if !ok {
		return nil
	}
	names := map[string]bool{}
	for _, k := range key.Keys() {
		if k != objectKey && k != versionKey {
			names[k] = true
		}
	}
	version, _ := key.Get(versionKey)
	object, _ := ev.Get("car_object")
	artefactValue, _ := ev.Get("source_artefact")
	artefact := record.PyStr(artefactValue)
	for _, name := range r.names {
		e := r.identities[name]
		if name != artefact && !strings.HasPrefix(name, artefact+"/") {
			continue
		}
		if obj, isStr := object.(string); !isStr || obj != e.object {
			continue
		}
		if len(e.identity) != len(names) || !record.PyEq(big.NewInt(int64(e.version)), version) {
			continue
		}
		same := true
		for _, f := range e.identity {
			same = same && names[f.name]
		}
		if same {
			return e
		}
	}
	return nil
}

// EquatableAcrossSources reports whether a row may be equated with a row of
// another source by its exact host, object and guid. It may when it carries a
// guid and either that guid is a sensor's or a tool's own id, equated by its
// value, or it was minted from the row's own content (scope intrinsic) under
// an entry that names a record or an entity. A positional identity never is,
// nor is a row with no guid. That both rows pass, with the same key version,
// is for the caller to ask.
func EquatableAcrossSources(ev *pyjson.Object) (bool, error) {
	r, err := load()
	if err != nil {
		return false, err
	}
	guid, _ := ev.Get("guid")
	if s, isStr := guid.(string); guid == nil || (isStr && s == "") {
		return false, nil
	}
	native := nativeOf(ev)
	_, hasKey := native.Get(NativeKey)
	scope, hasScope := native.Get(NativeScope)
	if !hasKey && !hasScope {
		return true, nil // a sensor's own id: equated by exact value
	}
	if s, isStr := scope.(string); !isStr || s != Intrinsic {
		return false, nil
	}
	e := r.entryOf(ev)
	return e != nil && (e.kind == kindRecord || e.kind == kindEntity), nil
}
