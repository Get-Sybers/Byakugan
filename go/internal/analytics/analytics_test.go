package analytics

import (
	"os"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// vectors loads testdata/analytics_vectors.json: what byakugan/analytics.py
// answers, recorded by tests/gen_go_analytics_vectors.py.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/analytics_vectors.json")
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

func objects(t *testing.T, v pyjson.Value, what string, atLeast int) []*pyjson.Object {
	t.Helper()
	items, _ := v.([]pyjson.Value)
	if len(items) < atLeast {
		t.Fatalf("suspiciously few %s vectors: %d", what, len(items))
	}
	out := make([]*pyjson.Object, len(items))
	for i, item := range items {
		out[i] = item.(*pyjson.Object)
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

// clauses is an analytic's clauses as the vectors hold them.
func clauses(cs []Clause) []pyjson.Value {
	out := make([]pyjson.Value, len(cs))
	for i, c := range cs {
		o := pyjson.NewObject()
		o.Set("name", c.Name)
		o.Set("source", c.Source)
		out[i] = o
	}
	return out
}

// optional is a word the Python module has as None when it is empty.
func optional(s string) pyjson.Value {
	if s == "" {
		return nil
	}
	return s
}

func TestThePinnedCorpusCompilesAsPythonCompilesIt(t *testing.T) {
	doc := vectors(t)
	corpus, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := objects(t, get(doc, "corpus"), "analytic", 100)
	if len(corpus) != len(want) {
		t.Fatalf("%d analytics, the Python module loads %d", len(corpus), len(want))
	}
	for i, an := range corpus {
		got := pyjson.NewObject()
		got.Set("id", an.ID)
		got.Set("title", an.Title)
		got.Set("runnable", an.Runnable)
		got.Set("skip_reason", optional(an.SkipReason))
		got.Set("car_object", optional(an.CarObject))
		got.Set("car_action", optional(an.CarAction))
		got.Set("clauses", clauses(an.Clauses))
		hit := Hit{Analytic: an}
		got.Set("coverage", get(hit.JSON(), "coverage"))
		got.Set("pseudocode", optional(an.Pseudocode))
		got.Set("severity", an.Severity)
		if g, w := dumps(t, got), dumps(t, want[i]); g != w {
			t.Errorf("analytic %d differs\n--- go ---\n%.900s\n--- python ---\n%.900s", i, g, w)
		}
		// as one object, it is the same analytic without its clauses
		entry := an.JSON()
		for _, key := range entry.Keys() {
			if g, w := dumps(t, get(entry, key)), dumps(t, get(want[i], key)); g != w {
				t.Errorf("analytic %d as JSON: %s = %s, the Python module has %s", i, key, g, w)
			}
		}
		if len(entry.Keys()) != len(want[i].Keys())-1 {
			t.Errorf("analytic %d as JSON has the fields %v", i, entry.Keys())
		}
	}
	if g, w := dumps(t, CoverageReport(corpus)), dumps(t, get(doc, "report")); g != w {
		t.Errorf("CoverageReport = %s\nthe Python module reports %s", g, w)
	}
}

func TestPseudocodeCompilesAsPythonCompilesIt(t *testing.T) {
	for _, c := range objects(t, get(vectors(t), "pseudocode"), "pseudocode", 25) {
		object, action, compiled, reason := CompilePseudocode(text(c, "code"))
		got := pyjson.NewObject()
		got.Set("object", optional(object))
		got.Set("action", optional(action))
		got.Set("reason", optional(reason))
		got.Set("clauses", clauses(compiled))
		want := pyjson.NewObject()
		for _, k := range []string{"object", "action", "reason", "clauses"} {
			want.Set(k, get(c, k))
		}
		if g, w := dumps(t, got), dumps(t, want); g != w {
			t.Errorf("CompilePseudocode(%q) = %s, the Python compiler gives %s", text(c, "code"), g, w)
		}
	}
}

func TestExpressionsMatchTheRowsPythonMatches(t *testing.T) {
	doc := vectors(t)
	rows := objects(t, get(doc, "rows"), "row", 15)
	unread := 0
	for _, c := range objects(t, get(doc, "expressions"), "expression", 40) {
		match, ok := compileExpr(text(c, "expr"))
		want, reads := get(c, "matches").([]pyjson.Value)
		if !reads {
			unread++
		}
		if ok != reads {
			t.Errorf("compileExpr(%q): read = %v, the Python parser: %v", text(c, "expr"), ok, reads)
			continue
		}
		for i := range want {
			if got := match(rows[i]); got != (want[i] == true) {
				t.Errorf("%q over row %d (%s) = %v, the Python predicate says %v", text(c, "expr"), i, dumps(t, rows[i]), got, !got)
			}
		}
	}
	if unread < 8 {
		t.Errorf("only %d expressions that do not read", unread)
	}
}

func TestFieldsResolveAsPythonResolvesThem(t *testing.T) {
	doc := vectors(t)
	rows := objects(t, get(doc, "rows"), "row", 15)
	for _, c := range objects(t, get(doc, "fields"), "field", 100) {
		row := rows[get(c, "row").(interface{ Int64() int64 }).Int64()]
		if g, w := dumps(t, Field(row, text(c, "name"))), dumps(t, get(c, "want")); g != w {
			t.Errorf("Field(%s, %q) = %s, the Python lookup gives %s", dumps(t, row), text(c, "name"), g, w)
		}
	}
}

func TestOperatorsCompareAsPythonCompares(t *testing.T) {
	probes, _ := get(vectors(t), "compare").([]pyjson.Value)
	if len(probes) < 2500 {
		t.Fatalf("suspiciously few comparisons: %d", len(probes))
	}
	yes := 0
	for _, p := range probes {
		c := p.([]pyjson.Value)
		want := c[3] == true
		if want {
			yes++
		}
		if got := Compare(c[0], c[1].(string), c[2]); got != want {
			t.Errorf("Compare(%s, %q, %s) = %v, the Python operator says %v", dumps(t, c[0]), c[1], dumps(t, c[2]), got, want)
		}
	}
	if yes < 500 {
		t.Errorf("only %d comparisons that hold", yes)
	}
}

func TestWordsNameTheObjectsAndActionsPythonTakesThemFor(t *testing.T) {
	model, err := carmodel.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range objects(t, get(vectors(t), "words"), "word", 10) {
		word := text(c, "word")
		if got := snake(word); got != text(c, "snake") {
			t.Errorf("snake(%q) = %q, want %q", word, got, text(c, "snake"))
		}
		obj, known := carObject(model, word)
		if want, has := get(c, "object").(string); known != has || obj != want {
			t.Errorf("carObject(%q) = %q, %v; the Python module gives %s", word, obj, known, dumps(t, get(c, "object")))
		}
		actions, _ := get(c, "actions").(*pyjson.Object)
		if actions == nil {
			continue
		}
		for _, w := range actions.Keys() {
			act, known := carAction(model, w, obj)
			if want, has := get(actions, w).(string); known != has || act != want {
				t.Errorf("carAction(%q, %s) = %q, %v; the Python module gives %s", w, obj, act, known, dumps(t, get(actions, w)))
			}
		}
	}
}

// Rows built from the corpus's own literals: every hit the Python analytics
// score on them, in order, and no other.
func TestTheAnalyticsFlagTheRowsPythonFlags(t *testing.T) {
	fuzz, _ := get(vectors(t), "fuzz").(*pyjson.Object)
	corpus, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	byObject := map[string][]*pyjson.Object{}
	rows, _ := get(fuzz, "rows").(*pyjson.Object)
	for _, obj := range rows.Keys() {
		byObject[obj] = objects(t, get(rows, obj), "row of "+obj, 200)
	}
	want := objects(t, get(fuzz, "hits"), "hit", 200)
	hits := FlagRows(byObject, corpus)
	fired := map[string]bool{}
	for i, h := range hits {
		fired[dumps(t, h.Analytic.ID)] = true
		if i < len(want) {
			if g, w := dumps(t, h.JSON()), dumps(t, want[i]); g != w {
				t.Fatalf("hit %d differs\n--- go ---\n%s\n--- python ---\n%s", i, g, w)
			}
		}
	}
	if len(hits) != len(want) {
		t.Errorf("%d hits, the Python analytics score %d", len(hits), len(want))
	}
	if len(fired) < 40 {
		t.Errorf("only %d analytics fired: the rows do not reach the corpus", len(fired))
	}
}

// Python lower-cases two letters by more than the letter itself. The rule is
// record.PyLower's; it is held here, beside the comparisons that lean on it.
func TestLowerCaseIsPythons(t *testing.T) {
	probes, _ := get(vectors(t), "lower").([]pyjson.Value)
	if len(probes) < 50 {
		t.Fatalf("suspiciously few lower-case probes: %d", len(probes))
	}
	for _, p := range probes {
		pair := p.([]pyjson.Value)
		if got := record.PyLower(pair[0].(string)); got != pair[1].(string) {
			t.Errorf("PyLower(%q) = %q, str.lower() gives %q", pair[0], got, pair[1])
		}
	}
}

// The words of a search name an object and an action of the model however
// they are spelled, and name none where the model has none.
func TestObjectAndActionNormalisation(t *testing.T) {
	model, err := carmodel.Load()
	if err != nil {
		t.Fatal(err)
	}
	for word, want := range map[string]string{"Process": "process", "UserSession": "user_session", "User_Session": "user_session"} {
		if obj, ok := carObject(model, word); !ok || obj != want {
			t.Errorf("carObject(%q) = %q, %v, want %q", word, obj, ok, want)
		}
	}
	if obj, ok := carObject(model, "SystemLogs"); ok { // not a CAR object
		t.Errorf("carObject(SystemLogs) = %q", obj)
	}
	for _, c := range []struct{ word, object, want string }{
		{"Create", "process", "create"},
		{"RemoteCreate", "thread", "remote_create"},
		{"BootUp", "process", ""}, // not a process action
	} {
		if act, ok := carAction(model, c.word, c.object); ok != (c.want != "") || act != c.want {
			t.Errorf("carAction(%q, %s) = %q, %v, want %q", c.word, c.object, act, ok, c.want)
		}
	}
}
