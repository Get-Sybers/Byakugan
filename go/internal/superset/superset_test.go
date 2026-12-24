package superset

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/rules"
)

// vectors loads testdata/superset_vectors.json: what byakugan/superset.py
// returns and writes, recorded by tests/gen_go_superset_vectors.py.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/superset_vectors.json")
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

func objects(o *pyjson.Object, key string) []*pyjson.Object {
	out := []*pyjson.Object{}
	for _, v := range list(o, key) {
		out = append(out, v.(*pyjson.Object))
	}
	return out
}

func number(t *testing.T, v pyjson.Value) int {
	t.Helper()
	n, ok := v.(*big.Int)
	if !ok {
		t.Fatalf("%v is not an integer", v)
	}
	return int(n.Int64())
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(raw)
}

func lines(t *testing.T, rows []*pyjson.Object) []string {
	t.Helper()
	out := make([]string, len(rows))
	for i, row := range rows {
		line, err := pyjson.Dumps(row)
		if err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
		out[i] = line
	}
	return out
}

func sameLines(t *testing.T, what string, got []string, want []pyjson.Value) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d rows, the Python module gives %d", what, len(got), len(want))
	}
	for i, line := range got {
		if line != want[i].(string) {
			t.Errorf("%s %d differs from the Python module's:\n got %s\nwant %s", what, i, line, want[i])
		}
	}
}

func TestColumnsMatchTheRecording(t *testing.T) {
	v := vectors(t)
	for key, columns := range map[string][]string{
		"rel_columns": RelColumns, "inferred_columns": InferredColumns, "content_columns": ContentColumns,
	} {
		want := list(v, key)
		if len(columns) != len(want) {
			t.Fatalf("%s: %d columns, the recording has %d", key, len(columns), len(want))
		}
		for i, c := range columns {
			if c != want[i].(string) {
				t.Errorf("%s[%d] = %q, the recording has %q", key, i, c, want[i])
			}
		}
	}
}

func TestEdgeVectors(t *testing.T) {
	cases := objects(vectors(t), "cases")
	if len(cases) < 19 {
		t.Fatalf("suspiciously few edge vectors: %d", len(cases))
	}
	for _, c := range cases {
		t.Run(text(c, "name"), func(t *testing.T) {
			edges, err := EdgesFromEvents(objects(c, "events"))
			if err != nil {
				t.Fatalf("EdgesFromEvents: %v", err)
			}
			sameLines(t, "edge", lines(t, edges), list(c, "edges"))

			dir := t.TempDir()
			st, err := BuildFromEvents(dir, objects(c, "events"))
			if err != nil {
				t.Fatalf("BuildFromEvents: %v", err)
			}
			if got := read(t, dir, RelationshipsFile); got != text(c, "exported") {
				t.Errorf("%s differs from the Python module's:\n got %s\nwant %s", RelationshipsFile, got, text(c, "exported"))
			}
			if got := number(t, get(st.Counts(), "relationships")); got != number(t, get(c, "relationships")) {
				t.Errorf("%d relationships, the Python module counts %v", got, get(c, "relationships"))
			}
		})
	}
}

func TestBuildRefusesWhatThePythonModuleRefuses(t *testing.T) {
	cases := objects(vectors(t), "error_cases")
	if len(cases) < 8 {
		t.Fatalf("suspiciously few error vectors: %d", len(cases))
	}
	for _, c := range cases {
		t.Run(text(c, "name"), func(t *testing.T) {
			if _, err := BuildFromEvents(t.TempDir(), objects(c, "events")); err == nil {
				t.Fatalf("BuildFromEvents accepted what the Python module refuses (%s)", text(c, "raises"))
			}
		})
	}
}

// fill hands a store case's rows to a store and exports it, the way the
// recorder did.
func fill(c *pyjson.Object, dir string) (st *Store, returned, exported map[string]int, err error) {
	st = New()
	returned = map[string]int{"edges": st.InsertEdges(objects(c, "edges"))}
	if returned["inferred"], err = st.InsertInferredNodes(objects(c, "inferred")); err != nil {
		return nil, nil, nil, err
	}
	if returned["content"], err = st.InsertContentNodes(objects(c, "content")); err != nil {
		return nil, nil, nil, err
	}
	if returned["refs"], err = st.InsertEntityRefs(objects(c, "refs")); err != nil {
		return nil, nil, nil, err
	}
	exported = map[string]int{}
	for name, write := range map[string]func(string) (int, error){
		"relationships": st.ExportJSONL, "inferred": st.ExportInferredJSONL, "content": st.ExportContentJSONL,
	} {
		if exported[name], err = write(dir); err != nil {
			return nil, nil, nil, err
		}
	}
	return st, returned, exported, nil
}

func TestStoreVectors(t *testing.T) {
	cases := objects(vectors(t), "store_cases")
	if len(cases) < 6 {
		t.Fatalf("suspiciously few store vectors: %d", len(cases))
	}
	for _, c := range cases {
		t.Run(text(c, "name"), func(t *testing.T) {
			dir := t.TempDir()
			st, returned, exported, err := fill(c, dir)
			if err != nil {
				t.Fatalf("the store refused the rows: %v", err)
			}
			for what, got := range map[string]map[string]int{"returned": returned, "exported": exported} {
				want := get(c, what).(*pyjson.Object)
				for _, name := range want.Keys() {
					if got[name] != number(t, get(want, name)) {
						t.Errorf("%s[%s] = %d, the Python store gives %v", what, name, got[name], get(want, name))
					}
				}
			}
			counts, err := pyjson.Dumps(st.Counts())
			if err != nil {
				t.Fatal(err)
			}
			if want, _ := pyjson.Dumps(get(c, "counts")); counts != want {
				t.Errorf("counts %s, the Python store gives %s", counts, want)
			}
			files := get(c, "files").(*pyjson.Object)
			for _, name := range []string{RelationshipsFile, InferredFile, ContentFile} {
				if got := read(t, dir, name); got != text(files, name) {
					t.Errorf("%s differs from the Python store's:\n got %s\nwant %s", name, got, text(files, name))
				}
			}
			sameLines(t, "entity reference", lines(t, st.EntityRefs()), list(c, "entity_refs"))
		})
	}
}

func TestStoreRefusesWhatThePythonStoreRefuses(t *testing.T) {
	cases := objects(vectors(t), "store_error_cases")
	if len(cases) < 10 {
		t.Fatalf("suspiciously few store error vectors: %d", len(cases))
	}
	for _, c := range cases {
		t.Run(text(c, "name"), func(t *testing.T) {
			if _, _, _, err := fill(c, t.TempDir()); err == nil {
				t.Fatalf("the store accepted what the Python store refuses (%s)", text(c, "raises"))
			}
		})
	}
}

// Every named edge the engine emits has a verb in the embedded rules: a rule
// file that drops one fails here, not at the first event that needs it.
func TestEveryNamedEdgeHasAVerb(t *testing.T) {
	if _, err := rules.Cascade(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"parent_process", "process_access", "process_modify", "flow_contains",
		"file_executed", "thread_injection", "auth_session"} {
		if verb, err := edgeVerb(name); err != nil || verb == nil {
			t.Errorf("no verb for the %s edge: %v", name, err)
		}
	}
}
