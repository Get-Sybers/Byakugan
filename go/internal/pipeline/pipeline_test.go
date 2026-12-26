package pipeline

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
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
			got, err := IsRawL2T(path)
			if err != nil {
				t.Fatal(err)
			}
			if want, _ := get(c, "raw").(bool); got != want {
				t.Errorf("IsRawL2T = %v, the Python pipeline says %v", got, want)
			}
		})
	}
}

// A first record nested too deep to read is an error in Python too, where
// RecursionError is not among the errors the check forgives.
func TestRawL2TRefusesARecordNestedTooDeep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deep.jsonl")
	if err := os.WriteFile(path, []byte(strings.Repeat("[", pyjson.MaxDepth+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := IsRawL2T(path); err == nil {
		t.Fatal("IsRawL2T read a record nested too deep")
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
