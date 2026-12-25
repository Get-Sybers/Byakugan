package store

import (
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// vectors loads testdata/store_vectors.json: what byakugan/store.py does with
// each input, recorded before it was retired.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/store_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc.(*pyjson.Object)
}

func list(t *testing.T, o *pyjson.Object, key string) []pyjson.Value {
	t.Helper()
	v, ok := o.Get(key)
	if !ok {
		t.Fatalf("vector has no %q", key)
	}
	l, _ := v.([]pyjson.Value)
	return l
}

func text(o *pyjson.Object, key string) string {
	v, _ := o.Get(key)
	s, _ := v.(string)
	return s
}

func events(t *testing.T, c *pyjson.Object) []*pyjson.Object {
	t.Helper()
	var out []*pyjson.Object
	for _, v := range list(t, c, "events") {
		out = append(out, v.(*pyjson.Object))
	}
	return out
}

// sameCounts compares what the store reports with a recorded {object: rows}.
func sameCounts(t *testing.T, what string, got []Count, want pyjson.Value) {
	t.Helper()
	w := want.(*pyjson.Object)
	if len(got) != w.Len() {
		t.Errorf("%s: got %v, want %d objects %v", what, got, w.Len(), w.Keys())
		return
	}
	for i, k := range w.Keys() {
		n, _ := w.Get(k)
		if got[i].Object != k || big.NewInt(int64(got[i].Rows)).Cmp(n.(*big.Int)) != 0 {
			t.Errorf("%s: entry %d is %v, want %s: %v", what, i, got[i], k, n)
		}
	}
}

// sameEvents compares events with the recorded json.dumps line of each.
func sameEvents(t *testing.T, got []*pyjson.Object, want []pyjson.Value) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("read %d events, want %d", len(got), len(want))
		return
	}
	for i, ev := range got {
		line, err := pyjson.Dumps(ev)
		if err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		if line != want[i].(string) {
			t.Errorf("event %d:\n got %s\nwant %s", i, line, want[i])
		}
	}
}

// The header the schema generates is the one the Python store wrote rows by.
func TestHeaderMatchesThePythonStore(t *testing.T) {
	model, err := carmodel.Load()
	if err != nil {
		t.Fatal(err)
	}
	header := model.Header()
	want := list(t, vectors(t), "header")
	if len(want) != len(header) {
		t.Fatalf("the header has %d columns, the Python store %d", len(header), len(want))
	}
	for i, h := range header {
		if h != want[i].(string) {
			t.Errorf("header[%d] = %q, want %q", i, h, want[i])
		}
	}
}

func TestExportVectors(t *testing.T) {
	cases := list(t, vectors(t), "export_cases")
	if len(cases) < 6 {
		t.Fatalf("suspiciously few export vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			st, err := New()
			if err != nil {
				t.Fatal(err)
			}
			n, err := st.InsertEvents(events(t, c))
			if err != nil {
				t.Fatalf("InsertEvents: %v", err)
			}
			if want, _ := c.Get("inserted"); big.NewInt(int64(n)).Cmp(want.(*big.Int)) != 0 {
				t.Errorf("inserted %d, want %v", n, want)
			}
			dir := filepath.Join(t.TempDir(), "car")
			written, err := st.ExportJSONL(dir)
			if err != nil {
				t.Fatalf("ExportJSONL: %v", err)
			}
			exported, _ := c.Get("exported")
			sameCounts(t, "exported", written, exported)

			treeV, _ := c.Get("tree")
			tree := treeV.(*pyjson.Object)
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			wantNames := append([]string(nil), tree.Keys()...)
			sort.Strings(wantNames)
			if len(names) != len(wantNames) {
				t.Fatalf("wrote %v, want %v", names, wantNames)
			}
			for i, name := range names {
				if name != wantNames[i] {
					t.Fatalf("wrote %v, want %v", names, wantNames)
				}
				got, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if want := text(tree, name); string(got) != want {
					t.Errorf("%s differs from the Python store's bytes:\n got %q\nwant %q", name, got, want)
				}
			}

			back, err := ReadEvents(dir, nil)
			if err != nil {
				t.Fatalf("ReadEvents: %v", err)
			}
			sameEvents(t, back, list(t, c, "read_events"))
		})
	}
}

func TestReaderVectors(t *testing.T) {
	cases := list(t, vectors(t), "reader_cases")
	if len(cases) < 10 {
		t.Fatalf("suspiciously few reader vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			dir := t.TempDir()
			filesV, _ := c.Get("files")
			files := filesV.(*pyjson.Object)
			for _, name := range files.Keys() {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text(files, name)), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var objects []string
			if v, _ := c.Get("objects"); v != nil {
				objects = []string{}
				for _, o := range v.([]pyjson.Value) {
					objects = append(objects, o.(string))
				}
			}
			got, err := ReadEvents(dir, objects)
			if err != nil {
				t.Fatalf("ReadEvents: %v", err)
			}
			sameEvents(t, got, list(t, c, "read_events"))
		})
	}
}

func TestErrorVectors(t *testing.T) {
	cases := list(t, vectors(t), "error_cases")
	if len(cases) < 5 {
		t.Fatalf("suspiciously few error vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			st, err := New()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := st.InsertEvents(events(t, c)); err == nil {
				t.Fatalf("InsertEvents accepted what the Python store refuses (%s)", text(c, "raises"))
			}
			kept, _ := c.Get("kept")
			sameCounts(t, "kept", st.Counts(), kept)
		})
	}
}

func TestReadJSONLFileErrors(t *testing.T) {
	dir := t.TempDir()
	rows, err := ReadJSONL(filepath.Join(dir, "absent.jsonl"))
	if err != nil || rows != nil {
		t.Errorf("a missing file: got %v, %v; want nothing and no error", rows, err)
	}
	bad := filepath.Join(dir, "car_file.jsonl")
	if err := os.WriteFile(bad, []byte("{\"a\": 1}\n\xff\xfe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadJSONL(bad); err == nil {
		t.Error("a file that is not UTF-8 was read without an error")
	}
	if _, err := ReadEvents(dir, []string{"file"}); err == nil {
		t.Error("ReadEvents hid the error of a file that is not UTF-8")
	}
}

func TestExportRewritesItsFilesAndLeavesOthers(t *testing.T) {
	dir := t.TempDir()
	stale := filepath.Join(dir, "car_file.jsonl")
	other := filepath.Join(dir, "car_process.jsonl")
	for _, p := range []string{stale, other} {
		if err := os.WriteFile(p, []byte("stale line that is longer than the new content\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	st, err := New()
	if err != nil {
		t.Fatal(err)
	}
	ev := pyjson.NewObject()
	ev.Set("car_object", "file")
	if _, err := st.InsertEvents([]*pyjson.Object{ev}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ExportJSONL(dir); err != nil {
		t.Fatal(err)
	}
	rows, err := ReadJSONL(stale)
	if err != nil || len(rows) != 1 {
		t.Errorf("car_file.jsonl was not rewritten whole: %d rows, %v", len(rows), err)
	}
	if got, _ := os.ReadFile(other); string(got) != "stale line that is longer than the new content\n" {
		t.Errorf("car_process.jsonl has no rows in the store but was changed: %q", got)
	}
}
