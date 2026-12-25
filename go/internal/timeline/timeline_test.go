package timeline

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/treetest"
)

// vectors loads testdata/timeline_vectors.json: what byakugan/timeline.py
// answers, recorded by tests/gen_go_timeline_vectors.py.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/timeline_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc.(*pyjson.Object)
}

func text(o *pyjson.Object, key string) string {
	s, _ := get(o, key).(string)
	return s
}

func list(t *testing.T, o *pyjson.Object, key string, atLeast int) []*pyjson.Object {
	t.Helper()
	items, _ := get(o, key).([]pyjson.Value)
	if len(items) < atLeast {
		t.Fatalf("suspiciously few %s vectors: %d", key, len(items))
	}
	out := make([]*pyjson.Object, len(items))
	for i, v := range items {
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

// now is the instant the recorder ran its range checks at.
func now(t *testing.T, doc *pyjson.Object) time.Time {
	t.Helper()
	at, err := time.Parse("2006-01-02T15:04:05.999999-07:00", text(doc, "now"))
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// options reads a recorded set of filters.
func options(o *pyjson.Object) Options {
	str := func(key string) *string {
		if s, ok := get(o, key).(string); ok {
			return &s
		}
		return nil
	}
	return Options{
		Host: str("host"), After: str("after"), Before: str("before"),
		ObjectsOnly: get(o, "objects_only") == true, EdgesOnly: get(o, "edges_only") == true,
	}
}

// outcome compares what a run gave with what the Python module gave: the
// lines and the extent, the message it stopped with, or that it raised.
func outcome(t *testing.T, name string, want *pyjson.Object, at time.Time, rows []*pyjson.Object, err error, root string) {
	t.Helper()
	switch {
	case text(want, "stops") != "":
		if err == nil || strings.ReplaceAll(err.Error(), root, "ROOT") != text(want, "stops") {
			t.Errorf("%s: got %v, the Python module stops with %q", name, err, text(want, "stops"))
		}
	case text(want, "raises") != "":
		if err == nil {
			t.Errorf("%s: gave %d entries, the Python module raises %s", name, len(rows), text(want, "raises"))
		}
	case err != nil:
		t.Errorf("%s: %v", name, err)
	default:
		lines := make([]pyjson.Value, len(rows))
		for i, e := range rows {
			lines[i] = dumps(t, e)
		}
		if got, wanted := dumps(t, lines), dumps(t, get(want, "lines")); got != wanted {
			t.Errorf("%s: the timeline differs from the Python one\n--- go ---\n%.1500s\n--- python ---\n%.1500s", name, got, wanted)
		}
		x := Span(rows, at)
		extent := pyjson.NewObject()
		extent.Set("first", x.First)
		extent.Set("last", x.Last)
		extent.Set("out_of_range", pyjson.Int(int64(x.OutOfRange)))
		if got, wanted := dumps(t, extent), dumps(t, get(want, "extent")); got != wanted {
			t.Errorf("%s: Span = %s, the Python module reports %s", name, got, wanted)
		}
	}
}

func TestTreesGiveThePythonTimeline(t *testing.T) {
	doc := vectors(t)
	at := now(t, doc)
	runs := 0
	for _, c := range list(t, doc, "trees", 10) {
		root := t.TempDir()
		if err := treetest.Write(root, get(c, "entries")); err != nil {
			t.Fatal(err)
		}
		path := root
		if below := text(c, "path"); below != "" {
			path = pypath.Join(root, below)
		}
		stores := make([]pyjson.Value, 0)
		for _, s := range FindStores(path) {
			stores = append(stores, strings.ReplaceAll(s, root, "ROOT"))
		}
		if got, want := dumps(t, stores), dumps(t, get(c, "stores")); got != want {
			t.Errorf("%s: FindStores = %.600s, the Python module reads %.600s", text(c, "name"), got, want)
		}
		for _, run := range list(t, c, "runs", 1) {
			o, _ := get(run, "options").(*pyjson.Object)
			rows, err := Build(path, options(o))
			outcome(t, text(c, "name")+" "+dumps(t, o), run, at, rows, err, root)
			runs++
		}
	}
	if runs < 30 {
		t.Errorf("only %d runs over trees", runs)
	}
}

func TestEntriesFromElsewhereAreOrderedAsPythonOrdersThem(t *testing.T) {
	doc := vectors(t)
	at := now(t, doc)
	for _, c := range list(t, doc, "sorts", 15) {
		given, _ := get(c, "entries").([]pyjson.Value)
		entries := make([]*pyjson.Object, len(given))
		for i, v := range given {
			entries[i] = v.(*pyjson.Object)
		}
		o, _ := get(c, "options").(*pyjson.Object)
		rows, err := FromEntries(entries, options(o))
		outcome(t, text(c, "name"), c, at, rows, err, "\x00")
	}
}

func TestInRangeIsWhatPythonFindsInRange(t *testing.T) {
	doc := vectors(t)
	at := now(t, doc)
	inside := 0
	for _, c := range list(t, doc, "in_range", 40) {
		entry := pyjson.NewObject()
		entry.Set("timestamp", get(c, "timestamp"))
		want := get(c, "want") == true
		if want {
			inside++
		}
		if InRange(entry, at) != want {
			t.Errorf("InRange(%s) = %v, the Python module says %v", dumps(t, get(c, "timestamp")), !want, want)
		}
	}
	if inside < 10 {
		t.Errorf("only %d timestamps in range", inside)
	}
}

// The order a timeline is written in depends on its entries alone: the same
// entries handed over in any order give the same lines. (Entries that differ
// only in the order of their keys are the exception, in Python as here: they
// tie to the last and stay as they came. The vectors hold that case too.)
func TestTheOrderDoesNotDependOnTheOrderGiven(t *testing.T) {
	var first string
	seen := 0
	for _, c := range list(t, vectors(t), "sorts", 15) {
		if !strings.HasPrefix(text(c, "name"), "everything, in order") {
			continue
		}
		seen++
		if lines := dumps(t, get(c, "lines")); first == "" {
			first = lines
		} else if lines != first {
			t.Errorf("%s gives other lines than the first order", text(c, "name"))
		}
	}
	if seen < 4 {
		t.Fatalf("only %d orders of the same entries in the vectors", seen)
	}
}

func TestWriteJSONLWritesOneLineForEachEntry(t *testing.T) {
	a, b := pyjson.NewObject(), pyjson.NewObject()
	a.Set("timestamp", "2020-01-01T00:00:00Z")
	a.Set("text", "caf\u00e9 \U0001f600")
	b.Set("kind", "relationship")
	out := t.TempDir() + "/" + File
	if err := WriteJSONL([]*pyjson.Object{a, b}, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	want := `{"timestamp": "2020-01-01T00:00:00Z", "text": "caf\u00e9 \ud83d\ude00"}` + "\n" + `{"kind": "relationship"}` + "\n"
	if err != nil || string(got) != want {
		t.Errorf("wrote %q (%v), want %q", got, err, want)
	}
	if err := WriteJSONL(nil, t.TempDir()+"/absent/"+File); err == nil {
		t.Error("writing under a directory that is not there did not fail")
	}
}

// A stamp after the run is out of range, once it is further ahead than a
// clock may run: the skew is a year.
func TestAStampAfterTheRunIsOutOfRange(t *testing.T) {
	at := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)
	for stamp, want := range map[string]bool{
		"2025-05-31T00:00:00Z": true, // within the skew
		"2025-06-03T00:00:00Z": false,
		"not a time":           false,
	} {
		entry := pyjson.NewObject()
		entry.Set("timestamp", stamp)
		if InRange(entry, at) != want {
			t.Errorf("InRange(%q) for a run at %s = %v, want %v", stamp, at.Format(time.RFC3339), !want, want)
		}
	}
}
