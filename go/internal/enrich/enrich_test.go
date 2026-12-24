package enrich

import (
	"math"
	"math/big"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// enrichVectors loads testdata/enrich_vectors.json: the events enrich in
// byakugan/enrich.py returns for each list of events, recorded by
// tests/gen_go_enrich_vectors.py.
func enrichVectors(t *testing.T) *pyjson.Object {
	t.Helper()
	return loadVectors(t, "testdata/enrich_vectors.json")
}

func TestEnrichVectors(t *testing.T) {
	cases := list(enrichVectors(t), "cases")
	if len(cases) < 22 {
		t.Fatalf("suspiciously few enrich vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			got, err := Enrich(events(c))
			if err != nil {
				t.Fatalf("Enrich: %v", err)
			}
			want := list(c, "enriched")
			if len(got) != len(want) {
				t.Fatalf("enriched to %d events, want %d", len(got), len(want))
			}
			for i, ev := range got {
				line, err := pyjson.Dumps(ev)
				if err != nil {
					t.Fatalf("event %d: %v", i, err)
				}
				if line != want[i].(string) {
					t.Errorf("event %d differs from the Python enrichment's:\n got %s\nwant %s", i, line, want[i])
				}
			}
		})
	}
}

func TestEnrichRefusesWhatThePythonEnrichmentRefuses(t *testing.T) {
	cases := list(enrichVectors(t), "error_cases")
	if len(cases) < 9 {
		t.Fatalf("suspiciously few error vectors: %d", len(cases))
	}
	for _, cv := range cases {
		c := cv.(*pyjson.Object)
		t.Run(text(c, "name"), func(t *testing.T) {
			if _, err := Enrich(events(c)); err == nil {
				t.Fatalf("Enrich accepted what the Python enrichment refuses (%s)", text(c, "raises"))
			}
		})
	}
}

func newEvent(pairs ...any) *pyjson.Object {
	ev := pyjson.NewObject()
	for i := 0; i < len(pairs); i += 2 {
		ev.Set(pairs[i].(string), pairs[i+1])
	}
	return ev
}

// The links refuse a time they cannot order. Python leaves a NaN unordered and
// orders two lists, so these are deliberate differences, recorded here because
// no vector can hold them.
func TestEnrichRefusesATimeItCannotOrder(t *testing.T) {
	for name, when := range map[string]pyjson.Value{
		"a NaN":  math.NaN(),
		"a list": []pyjson.Value{big.NewInt(1)},
	} {
		t.Run(name, func(t *testing.T) {
			process := newEvent("car_object", "process", "car_action", "create", "source_host", "H",
				"guid", "P1", "pid", big.NewInt(100), "timestamp", when)
			file := newEvent("car_object", "file", "car_action", "create", "source_host", "H",
				"guid", "F1", "owning_pid", big.NewInt(100), "timestamp", when)
			if _, err := Enrich([]*pyjson.Object{process, file}); err == nil {
				t.Fatal("Enrich ordered a time that has no order")
			}
		})
	}
}

// Enrich changes the events it is given and returns them: a row a later row
// links to is the same row the caller holds.
func TestEnrichReturnsTheEventsItWasGiven(t *testing.T) {
	process := newEvent("car_object", "process", "car_action", "create", "source_host", "H",
		"guid", "P1", "pid", big.NewInt(100), "exe", "evil.exe")
	file := newEvent("car_object", "file", "car_action", "create", "source_host", "H",
		"guid", "F1", "owning_guid_native", "P1")
	out, err := Enrich([]*pyjson.Object{process, file})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || out[0] != process || out[1] != file {
		t.Fatalf("Enrich did not return the events it was given: %v", out)
	}
	if owner := get(file, "owning_guid"); owner != "P1" {
		t.Errorf("the file was not linked in place: owning_guid = %v", owner)
	}
}
