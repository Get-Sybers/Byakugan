package anamnesis

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// vectors loads testdata/anamnesis_vectors.json: the events of each car.db. The
// Python reader returned them before it was retired, but for the kinds of their
// values: it handed a value on as SQLite holds it, and a column has one kind now.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/anamnesis_vectors.json")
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
	v, _ := o.Get(key)
	l, _ := v.([]pyjson.Value)
	return l
}

func text(o *pyjson.Object, key string) string {
	v, _ := o.Get(key)
	s, _ := v.(string)
	return s
}

// buildDB creates the car.db a case describes, at the path the vectors were
// recorded from: the directory name is the image name a row falls back to.
func buildDB(t *testing.T, rel string, statements []pyjson.Value) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+uriPath(path))
	if err != nil {
		t.Fatal(err)
	}
	// An empty database is still a file, as sqlite3.connect leaves one.
	if _, err := db.Exec("PRAGMA user_version = 0"); err != nil {
		t.Fatal(err)
	}
	for _, s := range statements {
		if _, err := db.Exec(s.(string)); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestLoadVectors(t *testing.T) {
	doc := vectors(t)
	rel := text(doc, "path")
	cases := list(doc, "cases")
	if len(cases) < 9 {
		t.Fatalf("suspiciously few vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			got, err := Load(buildDB(t, rel, list(c, "sql")), text(c, "image_name"))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			want := list(c, "events")
			if len(got) != len(want) {
				t.Fatalf("read %d events, want %d", len(got), len(want))
			}
			for i, ev := range got {
				line, err := pyjson.Dumps(ev)
				if err != nil {
					t.Fatalf("event %d: %v", i, err)
				}
				if line != want[i].(string) {
					t.Errorf("event %d differs from the vector's:\n got %s\nwant %s", i, line, want[i])
				}
			}
		})
	}
}

func TestLoadRefusesWhatThePythonReaderRefuses(t *testing.T) {
	doc := vectors(t)
	cases := list(doc, "error_cases")
	if len(cases) == 0 {
		t.Fatal("no error vectors")
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			if _, err := Load(buildDB(t, text(doc, "path"), list(c, "sql")), ""); err == nil {
				t.Fatalf("Load accepted what the Python reader refuses (%s)", text(c, "raises"))
			}
		})
	}
}

// The Python reader would hand a BLOB on as bytes and would create a missing
// file. This reader refuses both: neither belongs in a finished CAR.
func TestLoadRefusesBlobsAndMissingFiles(t *testing.T) {
	blob := []pyjson.Value{
		`CREATE TABLE "file" (event_id INTEGER PRIMARY KEY, "native", "payload")`,
		`INSERT INTO "file" ("payload") VALUES (x'00ff')`,
	}
	_, err := Load(buildDB(t, "memory/IMG-7/car.db", blob), "")
	if err == nil || !strings.Contains(err.Error(), "BLOB") {
		t.Errorf("a BLOB column: got %v, want an error naming it", err)
	}
	missing := filepath.Join(t.TempDir(), "car.db")
	if _, err := Load(missing, ""); err == nil {
		t.Error("a missing car.db was read without an error")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("reading a missing car.db created it")
	}
}

func TestLoadLeavesTheDatabaseUntouched(t *testing.T) {
	path := buildDB(t, "memory/IMG-7/car.db", []pyjson.Value{
		`CREATE TABLE "driver" (event_id INTEGER PRIMARY KEY, "native", "driver_name")`,
		`INSERT INTO "driver" ("driver_name") VALUES ('d1')`,
	})
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, ""); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Error("Load changed the car.db it read")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("Load left files beside car.db: %v", entries)
	}
}

func TestURIPathEscapesWhatSQLiteReads(t *testing.T) {
	if got, want := uriPath("/a b/50%/q?x#y/car.db"), "/a b/50%25/q%3fx%23y/car.db"; got != want {
		t.Errorf("uriPath = %q, want %q", got, want)
	}
	dir := filepath.Join(t.TempDir(), "odd %41?#", "IMG-9")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "car.db")
	db, err := sql.Open("sqlite", "file:"+uriPath(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`CREATE TABLE "driver" (event_id INTEGER PRIMARY KEY, "native", "driver_name")`,
		`INSERT INTO "driver" ("driver_name") VALUES ('d1')`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	events, err := Load(path, "")
	if err != nil || len(events) != 1 {
		t.Fatalf("a path with URI characters: %d events, %v", len(events), err)
	}
	if host, _ := events[0].Get("source_host"); host != "IMG-9" {
		t.Errorf("source_host = %v, want the directory name IMG-9", host)
	}
}
