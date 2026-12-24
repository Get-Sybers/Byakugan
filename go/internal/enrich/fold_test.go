package enrich

import (
	"os"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/rules"
)

// vectors loads testdata/fold_vectors.json: the rows fold in byakugan/enrich.py
// returns for each list of events, recorded by tests/gen_go_fold_vectors.py.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	return loadVectors(t, "testdata/fold_vectors.json")
}

func loadVectors(t *testing.T, path string) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc.(*pyjson.Object)
}

func list(o *pyjson.Object, key string) []pyjson.Value {
	l, _ := get(o, key).([]pyjson.Value)
	return l
}

func text(o *pyjson.Object, key string) string {
	s, _ := get(o, key).(string)
	return s
}

func events(c *pyjson.Object) []*pyjson.Object {
	var out []*pyjson.Object
	for _, v := range list(c, "events") {
		out = append(out, v.(*pyjson.Object))
	}
	return out
}

func TestFoldVectors(t *testing.T) {
	cases := list(vectors(t), "cases")
	if len(cases) < 17 {
		t.Fatalf("suspiciously few fold vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			got, err := Fold(events(c), text(c, "mode"))
			if err != nil {
				t.Fatalf("Fold: %v", err)
			}
			want := list(c, "folded")
			if len(got) != len(want) {
				t.Fatalf("folded to %d rows, want %d", len(got), len(want))
			}
			for i, ev := range got {
				line, err := pyjson.Dumps(ev)
				if err != nil {
					t.Fatalf("row %d: %v", i, err)
				}
				if line != want[i].(string) {
					t.Errorf("row %d differs from the Python fold's:\n got %s\nwant %s", i, line, want[i])
				}
			}
		})
	}
}

func TestFoldRefusesWhatThePythonFoldRefuses(t *testing.T) {
	cases := list(vectors(t), "error_cases")
	if len(cases) < 9 {
		t.Fatalf("suspiciously few error vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			if _, err := Fold(events(c), text(c, "mode")); err == nil {
				t.Fatalf("Fold accepted what the Python fold refuses (%s)", text(c, "raises"))
			}
		})
	}
}

// The recorded key and default mode are what the embedded rules say: a rules
// change that is not regenerated for Go fails here as well as in make drift.
func TestRulesMatchTheRecording(t *testing.T) {
	doc, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	v := vectors(t)
	fields, err := rules.Strings(doc, "dedupe", "key")
	if err != nil {
		t.Fatal(err)
	}
	want := list(v, "key")
	if len(fields) != len(want) {
		t.Fatalf("dedupe.key has %d fields, the recording %d", len(fields), len(want))
	}
	for i, f := range fields {
		if f != want[i].(string) {
			t.Errorf("dedupe.key[%d] = %q, the recording has %q", i, f, want[i])
		}
	}
	if mode, _ := rules.Get(doc, "dedupe", "fold").(string); mode != text(v, "default_mode") {
		t.Errorf("dedupe.fold = %q, the recording has %q", mode, text(v, "default_mode"))
	}
}

func TestFoldReturnsTheRowsItWasGiven(t *testing.T) {
	a, b := pyjson.NewObject(), pyjson.NewObject()
	for _, ev := range []*pyjson.Object{a, b} {
		ev.Set("car_object", "file")
		ev.Set("guid", "F1")
	}
	b.Set("file_name", "x")
	out, err := Fold([]*pyjson.Object{a, b}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0] != a {
		t.Fatalf("the folded row is not the first row given: %v", out)
	}
	if name := get(a, "file_name"); name != "x" {
		t.Errorf("the first row was not filled in place: file_name = %v", name)
	}
}
