package derive

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/superset"
)

// vectors loads testdata/derive_vectors.json: what each part of
// byakugan/derive.py returns, recorded before it was retired.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/derive_vectors.json")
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

func sameLines(t *testing.T, what string, rows []*pyjson.Object, want []pyjson.Value) {
	t.Helper()
	if len(rows) != len(want) {
		t.Errorf("%s: %d rows, the Python pass gives %d", what, len(rows), len(want))
	}
	for i, row := range rows {
		if i >= len(want) {
			break
		}
		line, err := pyjson.Dumps(row)
		if err != nil {
			t.Fatalf("%s %d: %v", what, i, err)
		}
		if line != want[i].(string) {
			t.Errorf("%s %d differs from the Python pass's:\n got %s\nwant %s", what, i, line, want[i])
		}
	}
}

// whole runs the pass the way the pipeline does: over a store that holds the
// declared edges, writing into dir.
func whole(events []*pyjson.Object, dir string) (*pyjson.Object, error) {
	st, err := superset.BuildFromEvents(dir, events)
	if err != nil {
		return nil, err
	}
	return Derive(events, st, dir)
}

func TestDeriveVectors(t *testing.T) {
	cases := objects(get(vectors(t), "cases"))
	if len(cases) < 22 {
		t.Fatalf("suspiciously few derive vectors: %d", len(cases))
	}
	for _, c := range cases {
		t.Run(str(c, "name"), func(t *testing.T) {
			events := func() []*pyjson.Object { return objects(get(c, "events")) }

			links, err := LinkEdges(events())
			if err != nil {
				t.Fatalf("LinkEdges: %v", err)
			}
			sameLines(t, "link", links, list(c, "links"))

			actors, err := ActorEdges(events())
			if err != nil {
				t.Fatalf("ActorEdges: %v", err)
			}
			sameLines(t, "actor edge", actors, list(c, "actors"))

			given := events()
			observed, err := observedSet(given)
			if err != nil {
				t.Fatalf("observedSet: %v", err)
			}
			nodes, inferred, err := Reconstruct(given, observed)
			if err != nil {
				t.Fatalf("Reconstruct: %v", err)
			}
			sameLines(t, "inferred node", nodes, list(c, "inferred_nodes"))
			sameLines(t, "inferred edge", inferred, list(c, "inferred_edges"))

			content, refs, err := ContentEntities(events())
			if err != nil {
				t.Fatalf("ContentEntities: %v", err)
			}
			sameLines(t, "content node", content, list(c, "content_nodes"))
			sameLines(t, "entity reference", refs, list(c, "entity_refs"))

			dir := t.TempDir()
			summary, err := whole(events(), dir)
			if err != nil {
				t.Fatalf("Derive: %v", err)
			}
			if line, _ := pyjson.Dumps(summary); line != str(c, "summary") {
				t.Errorf("summary differs from the Python pass's:\n got %s\nwant %s", line, str(c, "summary"))
			}
			files := get(c, "files").(*pyjson.Object)
			for _, name := range files.Keys() {
				raw, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatalf("read %s: %v", name, err)
				}
				if string(raw) != str(files, name) {
					t.Errorf("%s differs from the Python pass's:\n got %s\nwant %s", name, raw, str(files, name))
				}
			}
		})
	}
}

func TestDeriveRefusesWhatThePythonPassRefuses(t *testing.T) {
	cases := objects(get(vectors(t), "error_cases"))
	if len(cases) < 10 {
		t.Fatalf("suspiciously few error vectors: %d", len(cases))
	}
	for _, c := range cases {
		t.Run(str(c, "name"), func(t *testing.T) {
			if _, err := whole(objects(get(c, "events")), t.TempDir()); err == nil {
				t.Fatalf("Derive accepted what the Python pass refuses (%s)", str(c, "raises"))
			}
		})
	}
}

// The rules the engine embeds compile: an accept pattern the regex adapter
// cannot translate fails here, not at the first event that meets it.
func TestTheEmbeddedRulesLoad(t *testing.T) {
	rs, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.identities) < 6 || len(rs.links) < 2 || len(rs.actors) < 3 || len(rs.reconstruct) < 5 {
		t.Errorf("fewer rules than relationships.yml declares: %d identities, %d links, %d actors, %d reconstruct",
			len(rs.identities), len(rs.links), len(rs.actors), len(rs.reconstruct))
	}
}

// A deliberate difference from Python, which no vector can hold: \d in a gate
// is an ASCII digit here and any Unicode digit there (the regex adapter's
// known delta). A real SID has only ASCII digits.
func TestGateDigitsAreASCII(t *testing.T) {
	rs, err := load()
	if err != nil {
		t.Fatal(err)
	}
	var sid *identity
	for _, id := range rs.identities {
		if id.name == "sid" {
			sid = id
		}
	}
	if sid == nil {
		t.Fatal("the rules have no sid identity")
	}
	if got, ok := sid.value("s-1-5-21-1-2-3-1001"); !ok || got != "S-1-5-21-1-2-3-1001" {
		t.Errorf("a real SID passes the gate as %q", got)
	}
	if _, ok := sid.value("S-1-5-18"); ok {
		t.Error("a SID that names no account passes the gate")
	}
	if _, ok := sid.value("S-1-5-21-\u0661-2-3-4"); ok {
		t.Error("a SID with a digit beyond ASCII passes the gate: the regex adapter's \\d has changed")
	}
}

// Every reconstruct rule carries its scope, and the scope tells events
// apart. An unquoted `on:` in the YAML is the boolean true there and scopes
// nothing: the rules are written with the key quoted, and this holds them to
// it.
func TestReconstructRulesCarryAWorkingScope(t *testing.T) {
	rs, err := load()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]reconstructRule{}
	for _, r := range rs.reconstruct {
		if on, ok := r.on.(string); !ok || on == "" {
			t.Errorf("reconstruct rule %s has no scope: %v", r.name, r.on)
		}
		byName[r.name] = r
	}
	for _, c := range []struct{ rule, object, action string }{
		{"auth_session_target", "authentication", "failure"},
		{"parent_process", "process", "terminate"},
		{"owning_process", "process", "create"},
	} {
		rule, known := byName[c.rule]
		if !known {
			t.Errorf("no reconstruct rule %s", c.rule)
			continue
		}
		ev := pyjson.NewObject()
		ev.Set("car_object", c.object)
		ev.Set("car_action", c.action)
		if in, err := inScope(rule.on, ev); err != nil || in {
			t.Errorf("%s (on %v) takes a %s %s: %v, %v", c.rule, rule.on, c.object, c.action, in, err)
		}
	}
}
