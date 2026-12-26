package anamnesis

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The cases of testdata/rows.json: statements that make a car.db, and its rows
// as Python's own sqlite3 reads them.
type vectors struct {
	Path  string `json:"path"`
	Cases []struct {
		Name string   `json:"name"`
		SQL  []string `json:"sql"`
		Rows []string `json:"rows"`
	} `json:"cases"`
}

// buildDB creates the car.db the statements describe, in a directory of its own.
func buildDB(t testing.TB, rel string, statements ...string) string {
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
	for _, s := range append([]string{"PRAGMA user_version = 0"}, statements...) {
		if _, err := db.Exec(s); err != nil {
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

// read is the lines WriteRows gives for a car.db.
func read(t *testing.T, carDB string, skip ...string) ([]string, error) {
	t.Helper()
	var out bytes.Buffer
	err := WriteRows(&out, carDB, skip...)
	if out.Len() == 0 {
		return nil, err
	}
	return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n"), err
}

func TestTheRowsAreWhatIsStored(t *testing.T) {
	raw, err := os.ReadFile("testdata/rows.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc vectors
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 11 {
		t.Fatalf("suspiciously few vectors: %d", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got, err := read(t, buildDB(t, doc.Path, c.SQL...))
			if err != nil {
				t.Fatalf("WriteRows: %v", err)
			}
			if len(got) != len(c.Rows) {
				t.Fatalf("read %d rows, want %d", len(got), len(c.Rows))
			}
			for i := range got {
				if got[i] != c.Rows[i] {
					t.Errorf("row %d differs from the vector's:\n got %s\nwant %s", i, got[i], c.Rows[i])
				}
			}
		})
	}
}

// A name that has to be quoted, a real number without a fraction, and one JSON has no word for.
func TestWhatAValueLooksLike(t *testing.T) {
	path := buildDB(t, "IMG/car.db",
		`CREATE TABLE "odd ""name""" ("a""b", c REAL, d REAL, e REAL)`,
		`INSERT INTO "odd ""name""" VALUES ('x', 2.0, 9e999, -9e999)`)
	got, err := read(t, path)
	want := `{"table": "odd \"name\"", "row": {"a\"b": "x", "c": 2.0, "d": Infinity, "e": -Infinity}}`
	if err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("got %v, %v\nwant %s", got, err, want)
	}
}

func TestASkippedTableIsNotRead(t *testing.T) {
	path := buildDB(t, "IMG/car.db",
		`CREATE TABLE "driver" (event_id INTEGER PRIMARY KEY, "driver_name")`,
		`INSERT INTO "driver" ("driver_name") VALUES ('d1')`,
		`CREATE TABLE "image_context" ("key", "value")`,
		`INSERT INTO "image_context" VALUES ('os', 'Windows')`)
	got, err := read(t, path, "image_context", "not there")
	if err != nil || len(got) != 1 || !strings.Contains(got[0], `"table": "driver"`) {
		t.Errorf("got %v, %v, want the driver alone", got, err)
	}
	if all, err := read(t, path); err != nil || len(all) != 2 {
		t.Errorf("got %v, %v, want both tables", all, err)
	}
}

// Neither a BLOB, nor text that is not UTF-8, nor a missing file belongs in a
// finished CAR. (The Python reader handed bytes on, and created the file.)
func TestNoValueStopsTheReading(t *testing.T) {
	got, err := read(t, buildDB(t, "memory/IMG-7/car.db", `CREATE TABLE "file" (event_id INTEGER PRIMARY KEY, "native", "payload")`,
		`INSERT INTO "file" ("payload") VALUES (x'00ff'), (CAST(x'41ff42' AS TEXT)), ('fine')`))
	want := []string{
		`{"table": "file", "row": {"event_id": 1, "native": null, "payload": "00ff"}}`,
		`{"table": "file", "row": {"event_id": 2, "native": null, "payload": "A�B"}}`,
		`{"table": "file", "row": {"event_id": 3, "native": null, "payload": "fine"}}`,
	}
	if err != nil || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %s, %v\nwant %s", strings.Join(got, "\n"), err, strings.Join(want, "\n"))
	}
}

func TestAMissingFileIsNotMade(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "car.db")
	if _, err := read(t, missing); err == nil {
		t.Error("a missing car.db was read without an error")
	}
	if _, err := os.Stat(missing); err == nil {
		t.Error("reading a missing car.db created it")
	}
}

func TestTheDatabaseIsLeftUntouched(t *testing.T) {
	path := buildDB(t, "memory/IMG-7/car.db",
		`CREATE TABLE "driver" (event_id INTEGER PRIMARY KEY, "native", "driver_name")`,
		`INSERT INTO "driver" ("driver_name") VALUES ('d1')`)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read(t, path); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("the car.db changed when it was read")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("files were left beside car.db: %v", entries)
	}
}

func TestURIPathEscapesWhatSQLiteReads(t *testing.T) {
	if got, want := uriPath("/a b/50%/q?x#y/car.db"), "/a b/50%25/q%3fx%23y/car.db"; got != want {
		t.Errorf("uriPath = %q, want %q", got, want)
	}
	path := buildDB(t, "odd %41?#/IMG-9/car.db",
		`CREATE TABLE "driver" (event_id INTEGER PRIMARY KEY, "native", "driver_name")`,
		`INSERT INTO "driver" ("driver_name") VALUES ('d1')`)
	if rows, err := read(t, path); err != nil || len(rows) != 1 {
		t.Fatalf("a path with URI characters: %d rows, %v", len(rows), err)
	}
}
