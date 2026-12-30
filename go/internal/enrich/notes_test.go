package enrich

import (
	"slices"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/notes"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// nativeKeys is every key that the native record of any of the events has. A
// native that is no record has none.
func nativeKeys(events []*pyjson.Object) map[string]bool {
	keys := map[string]bool{}
	for _, ev := range events {
		if native, ok := get(ev, "_native").(*pyjson.Object); ok {
			for _, k := range native.Keys() {
				keys[k] = true
			}
		}
	}
	return keys
}

// What the fold and the links add to a native record is a note of the schema
// (SSOT/model/car/native.yaml): a key that is there afterwards and was in no
// row before. The vectors show every note of this package at work, so one that
// is written under another name is seen here.
func TestEnrichAddsOnlyNotesToNative(t *testing.T) {
	added := map[string]bool{}
	for _, cv := range list(enrichVectors(t), "cases") {
		c := cv.(*pyjson.Object)
		before := nativeKeys(events(c))
		got, err := Enrich(events(c))
		if err != nil {
			t.Fatalf("%s: Enrich: %v", text(c, "name"), err)
		}
		for key := range nativeKeys(got) {
			if before[key] {
				continue
			}
			if !slices.Contains(notes.All, key) {
				t.Errorf("%s: Enrich wrote native.%s, which is not a note of the schema", text(c, "name"), key)
			}
			added[key] = true
		}
	}
	// the notes of other packages: what a guid was made from, a value that its column
	// cannot hold, and the one that the engine only reads
	elsewhere := []string{notes.SpindleKey, notes.SpindleScope, notes.SpindleRef, notes.Unconverted,
		notes.ModifierProcessGUID, notes.ModifierProcessLink}
	for _, name := range notes.All {
		if !added[name] && !slices.Contains(elsewhere, name) {
			t.Errorf("no vector shows the note %s being written", name)
		}
	}
}
