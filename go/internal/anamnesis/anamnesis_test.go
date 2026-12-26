package anamnesis

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// vectors loads testdata/anamnesis_vectors.json: the rows of each car.db, and
// their events. The Python reader returned the events before it was retired, but
// for the kinds of their values: it handed a value on as SQLite holds it, and a
// column has one kind now.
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

// rows is the lines of the reader that a case has, decoded as the engine does.
func rows(t *testing.T, c *pyjson.Object) []*pyjson.Object {
	t.Helper()
	var out []*pyjson.Object
	for _, line := range list(c, "rows") {
		v, err := pyjson.DecodeString(line.(string))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, v.(*pyjson.Object))
	}
	return out
}

func TestEventsVectors(t *testing.T) {
	doc := vectors(t)
	cases := list(doc, "cases")
	if len(cases) < 10 {
		t.Fatalf("suspiciously few vectors: %d", len(cases))
	}
	fallback, err := ImageName(text(doc, "path")) // where the vectors were recorded: memory/IMG-7/car.db
	if err != nil || fallback != "IMG-7" {
		t.Fatalf("ImageName = %q, %v, want the directory's name IMG-7", fallback, err)
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			image := text(c, "image_name")
			if image == "" {
				image = fallback
			}
			got, err := Events(rows(t, c), image)
			if err != nil {
				t.Fatalf("Events: %v", err)
			}
			want := list(c, "events")
			if len(got) != len(want) {
				t.Fatalf("got %d events, want %d", len(got), len(want))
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

func TestEventsRefusesWhatThePythonReaderRefuses(t *testing.T) {
	cases := list(vectors(t), "error_cases")
	if len(cases) == 0 {
		t.Fatal("no error vectors")
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			_, err := Events(rows(t, c), "IMG-7")
			if err == nil || !strings.HasPrefix(err.Error(), "anamnesis: table process row 1: ") {
				t.Fatalf("got %v, want the row the Python reader refuses (%s)", err, text(c, "raises"))
			}
		})
	}
}

func TestALineThatIsNotARowIsRefused(t *testing.T) {
	for _, line := range []string{`{}`, `{"table": "process"}`, `{"row": {}}`, `{"table": "process", "row": []}`} {
		v, err := pyjson.DecodeString(line)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Events([]*pyjson.Object{v.(*pyjson.Object)}, "IMG"); err == nil {
			t.Errorf("%s was taken for a row", line)
		}
	}
}

func TestTheOtherTablesAreTheModels(t *testing.T) {
	got, err := OtherTables()
	if err != nil || !slices.Equal(got, []string{"image_context"}) {
		t.Errorf("OtherTables = %v, %v", got, err)
	}
}

func TestImageNameIsTheDirectorys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "odd %41?#", "IMG-9")
	if got, err := ImageName(filepath.Join(dir, "car.db")); err != nil || got != "IMG-9" {
		t.Errorf("ImageName = %q, %v, want IMG-9", got, err)
	}
}
