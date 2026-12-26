package pipeline

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
)

// vectors loads testdata/pipeline_vectors.json: what byakugan/pipeline.py
// answers, recorded before it was retired.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/pipeline_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc.(*pyjson.Object)
}

func get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

func text(o *pyjson.Object, key string) string {
	s, _ := get(o, key).(string)
	return s
}

func cases(t *testing.T, key string, atLeast int) []*pyjson.Object {
	t.Helper()
	list, _ := get(vectors(t), key).([]pyjson.Value)
	if len(list) < atLeast {
		t.Fatalf("suspiciously few %s vectors: %d", key, len(list))
	}
	out := make([]*pyjson.Object, len(list))
	for i, v := range list {
		out[i] = v.(*pyjson.Object)
	}
	return out
}

func dumps(t *testing.T, v pyjson.Value) string {
	t.Helper()
	s, err := pyjson.Dumps(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func values(list []string) []pyjson.Value {
	out := make([]pyjson.Value, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

// writeTree writes a tree from its entries, as the recorder did: files
// (empty), directories and links.
func writeTree(t *testing.T, root string, entries pyjson.Value) {
	t.Helper()
	list, _ := entries.([]pyjson.Value)
	for _, v := range list {
		e := v.(*pyjson.Object)
		if dir := text(e, "dir"); dir != "" {
			if err := os.MkdirAll(filepath.Join(root, dir), 0o777); err != nil {
				t.Fatal(err)
			}
			continue
		}
		rel := text(e, "file") + text(e, "link")
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
			t.Fatal(err)
		}
		var err error
		if text(e, "link") != "" {
			err = os.Symlink(text(e, "to"), path)
		} else {
			err = os.WriteFile(path, nil, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The vectors are what the Python pipeline answered, but for the four names with
// .L2tUtmpx in them: it took those for .L2tUtmp, which came first in its table.
func TestRouteVectors(t *testing.T) {
	for _, c := range cases(t, "routes", 300) {
		got, err := Route(text(c, "path"))
		if err != nil {
			t.Fatal(err)
		}
		if want := dumps(t, get(c, "artefacts")); dumps(t, values(got)) != want {
			t.Errorf("Route(%q) = %v, want %s", text(c, "path"), got, want)
		}
	}
	maps, err := EvtxMaps()
	if err != nil {
		t.Fatal(err)
	}
	if want := dumps(t, get(vectors(t), "evtx_maps")); dumps(t, values(maps)) != want {
		t.Errorf("EvtxMaps() = %v, the Python pipeline has %s", maps, want)
	}
}

func TestRawL2TVectors(t *testing.T) {
	for _, c := range cases(t, "raw_l2t", 26) {
		t.Run(text(c, "name"), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), text(c, "file"))
			if encoded, ok := get(c, "bytes").(string); ok {
				raw, err := hex.DecodeString(encoded)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got := IsRawL2T(path)
			if want, _ := get(c, "raw").(bool); got != want {
				t.Errorf("IsRawL2T = %v, want %v", got, want)
			}
		})
	}
}

// A first record that is nested too deep to read is none, as the maps' reader has it.
func TestRawL2TSkipsARecordNestedTooDeep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep.jsonl")
	deep := `{"data_type": ` + strings.Repeat("[", pyjson.MaxRecordDepth) + strings.Repeat("]", pyjson.MaxRecordDepth) + "}"
	if err := os.WriteFile(path, []byte(deep), 0o600); err != nil {
		t.Fatal(err)
	}
	if IsRawL2T(path) {
		t.Fatal("IsRawL2T read a record nested too deep")
	}
}

// A row holds what its record does a few levels deeper, and has to be read again. A
// record that is nested deeper than one can be is skipped, and no other with it.
func TestARowIsAsDeepAsItsReadersRead(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "conn.json")
	record := func(uid string, depth int) string { // the record itself is one level
		return `{"ts": 1, "uid": "` + uid + `", "conn_state": "SF", "history": ` + strings.Repeat("[", depth-1) + strings.Repeat("]", depth-1) + "}\n"
	}
	data := record("deepest", pyjson.MaxRecordDepth) + record("deeper", pyjson.MaxRecordDepth+1) + record("other", 2)
	if err := os.WriteFile(source, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ProcessFile(source, filepath.Join(dir, "out"), Options{Derive: true}); err != nil {
		t.Fatal(err)
	}
	line, err := os.ReadFile(filepath.Join(dir, "out", "car_flow.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := store.ReadObjectJSONL(filepath.Join(dir, "out"), "flow")
	if err != nil || len(rows) != 2 || strings.Count(string(line), "\n") != 2 {
		t.Fatalf("%d rows of %d lines, %v, want those of two records", len(rows), strings.Count(string(line), "\n"), err)
	}
	if deep := strings.Count(string(line), "["); deep < pyjson.MaxRecordDepth-1 {
		t.Fatalf("the deepest value is not in its row: %d brackets", deep)
	}
}

// A timeline that was cut off and written on, saved with a byte order mark and as
// the lines of an array, loses the lines that are no record and nothing else.
func TestADamagedTimelineKeepsItsRecords(t *testing.T) {
	event := func(parser, name string) string {
		return `{"data_type": "windows:prefetch:execution", "parser": "` + parser + `", "timestamp": 1600262070462820, ` +
			`"timestamp_desc": "Last Time Executed", "executable": "` + name + `", "path_hints": ["\\A\\` + name + `"]}`
	}
	dir := t.TempDir()
	source := filepath.Join(dir, strings.Repeat("timeline-", 26)+".jsonl") // 240 characters: a name with more is none
	lines := []string{"\ufeff[", `{"data_type": "windows:pre`, "17", event("prefetch", "A.EXE") + ",", "[1, 2]",
		event(strings.Repeat("a", 300), "NONE.EXE") + ",", event("prefetch", "B.EXE"), "]"}
	if err := os.WriteFile(source, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsRawL2T(source) {
		t.Fatal("it was not taken for a timeline")
	}
	events, err := Parsed(source, filepath.Join(dir, "out"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range events {
		got = append(got, text(ev, "exe"))
	}
	if strings.Join(got, " ") != "A.EXE B.EXE" {
		t.Fatalf("the events of %q, want those of A.EXE and B.EXE", got)
	}
}

func TestDiscoverVectors(t *testing.T) {
	for _, c := range cases(t, "trees", 9) {
		t.Run(text(c, "name"), func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "processed")
			if get(c, "entries") != nil {
				if err := os.MkdirAll(root, 0o777); err != nil {
					t.Fatal(err)
				}
				writeTree(t, root, get(c, "entries"))
			}
			found, err := DiscoverSources(root + text(c, "root_suffix"))
			if err != nil {
				t.Fatal(err)
			}
			want, _ := get(c, "sources").([]pyjson.Value)
			if len(found) != len(want) {
				t.Errorf("%d sources, the Python pipeline finds %d", len(found), len(want))
			}
			for i, src := range found {
				if i >= len(want) {
					t.Errorf("source %d: %s is one the Python pipeline does not find", i, src.Name)
					continue
				}
				placed, ok := strings.CutPrefix(src.Path, root)
				if !ok {
					t.Fatalf("source %d: %s is not under the tree", i, src.Path)
				}
				got := dumps(t, []pyjson.Value{src.Name, "ROOT" + placed, src.Host})
				if got != dumps(t, want[i]) {
					t.Errorf("source %d: %s, the Python pipeline finds %s", i, got, dumps(t, want[i]))
				}
			}
		})
	}
}

func TestSourceFileVectors(t *testing.T) {
	for _, c := range cases(t, "files", 6) {
		t.Run(text(c, "name"), func(t *testing.T) {
			root := t.TempDir()
			writeTree(t, root, get(c, "entries"))
			var got []pyjson.Value
			for _, f := range SourceFiles(root + "/" + text(c, "path")) {
				placed, ok := strings.CutPrefix(f, root)
				if !ok {
					t.Fatalf("%s is not under the tree", f)
				}
				got = append(got, "ROOT"+placed)
			}
			if got == nil {
				got = []pyjson.Value{}
			}
			if dumps(t, got) != dumps(t, get(c, "source_files")) {
				t.Errorf("files %s, the Python pipeline yields %s", dumps(t, got), dumps(t, get(c, "source_files")))
			}
		})
	}
}

// Sub-directories of a source are walked in name order. Python walks them in
// whatever order the file system lists them, so no vector can hold this.
func TestSourceFilesWalkSubdirectoriesInNameOrder(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"b/2.json", "a/1.json", "c/sub/4.json", "c/3.json", "0.json"} {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, f := range SourceFiles(root) {
		got = append(got, strings.TrimPrefix(f, root+"/"))
	}
	if want := "0.json a/1.json b/2.json c/3.json c/sub/4.json"; strings.Join(got, " ") != want {
		t.Errorf("files %v, want %s", got, want)
	}
}
