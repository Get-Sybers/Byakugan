package anamnesis

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// FuzzRow stores any values under any names, and reads them back as they are.
func FuzzRow(f *testing.F) {
	f.Add("process", "exe", "winlogon.exe", []byte{0, 0xff}, int64(100), 1.5)
	f.Add(`odd "name"`, `a"b`, "A\xffB\x00\u2028<&>", []byte{}, int64(math.MinInt64), math.Inf(-1))
	f.Add("driver", "%", "\xed\xa0\x80", []byte(nil), int64(0), math.NaN())
	f.Add("module", "timestamp", "2024-05-01 10:00:00", []byte("text"), int64(-1), 1e300)
	f.Fuzz(func(t *testing.T, table, column, text string, blob []byte, whole int64, fraction float64) {
		path := filepath.Join(t.TempDir(), "car.db")
		db, err := sql.Open("sqlite", "file:"+uriPath(path))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		const own = "own " // so that no name is one of the others', or SQLite's
		if _, err := db.Exec("CREATE TABLE " + quote(own+table) + " (" + quote(own+column) + " TEXT, b, w INTEGER, f REAL)"); err != nil {
			t.Skip("SQLite has no such name")
		}
		if _, err := db.Exec("INSERT INTO "+quote(own+table)+" VALUES (?, ?, ?, ?)", text, blob, whole, fraction); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := WriteRows(&out, path); err != nil {
			t.Fatalf("a value stops the reading: %v", err)
		}
		as := func(s string) string { // a text as JSON has it
			b, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
		inHex, inWords := "null", "null" // what SQLite stores for no bytes at all, and for NaN
		if blob != nil {
			inHex = as(hex.EncodeToString(blob))
		}
		switch {
		case math.IsInf(fraction, 1):
			inWords = "Infinity"
		case math.IsInf(fraction, -1):
			inWords = "-Infinity"
		case !math.IsNaN(fraction):
			inWords = strconv.FormatFloat(fraction, 'g', -1, 64)
			if fraction == math.Trunc(fraction) && math.Abs(fraction) < 1e21 {
				inWords += ".0"
			}
		}
		want := `{"table": ` + as(own+table) + `, "row": {` + as(own+column) + ": " + as(text) + `, "b": ` + inHex +
			`, "w": ` + strconv.FormatInt(whole, 10) + `, "f": ` + inWords + "}}\n"
		if got := out.String(); got != want {
			t.Fatalf("read  %swant %s", got, want)
		}
	})
}

// FuzzDamaged reads a car.db of which some bytes are others: a file that was cut off,
// or written over. It is an error or it is not, but what is given is lines of JSON.
func FuzzDamaged(f *testing.F) {
	whole, err := os.ReadFile(buildDB(f, "IMG/car.db", "PRAGMA page_size = 512",
		`CREATE TABLE "process" (event_id INTEGER PRIMARY KEY, "guid" TEXT, "pid" INTEGER, "native" TEXT)`,
		`INSERT INTO "process" VALUES (1, 'proc-1', 100, '{"offset": "0x1"}'), (2, 'proc-2', 104, '{}'), (3, NULL, NULL, NULL)`,
		`CREATE TABLE "module" (event_id INTEGER PRIMARY KEY, "guid" TEXT, "base_address" TEXT, "size" REAL)`,
		`INSERT INTO "module" VALUES (1, 'mod-1', '0x1000', 1.5), (2, 'mod-2', printf('%.*c', 2000, 'x'), 9e999)`))
	if err != nil {
		f.Fatal(err)
	}
	for _, at := range []int{0, 16, 18, 24, 28, 100, 103, 105, 108, 512, 515, 1024, 1029, len(whole) - 20} { // headers, mostly
		f.Add(uint16(at), []byte{0xff}, uint16(len(whole)))
	}
	f.Add(uint16(0), []byte{}, uint16(600))
	f.Fuzz(func(t *testing.T, at uint16, other []byte, length uint16) {
		data := bytes.Clone(whole)
		if int(at) < len(data) {
			copy(data[at:], other)
		}
		path := filepath.Join(t.TempDir(), "car.db")
		if err := os.WriteFile(path, data[:min(int(length), len(data))], 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		_ = WriteRows(&out, path)
		for _, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n")) {
			line = bytes.ReplaceAll(line, []byte(": Infinity"), []byte(": 0")) // which JSON has no word for
			if len(line) > 0 && !json.Valid(bytes.ReplaceAll(line, []byte(": -Infinity"), []byte(": 0"))) {
				t.Fatalf("not JSON: %s", line)
			}
		}
	})
}
