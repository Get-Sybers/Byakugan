package sigma

import (
	"os"
	"slices"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/analytics"
	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// vectors loads testdata/sigma_vectors.json: what byakugan/sigma.py answers,
// recorded before it was retired.
func vectors(t testing.TB) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/sigma_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if _, err := fieldMap(); err != nil {
		t.Fatal(err)
	}
	return doc.(*pyjson.Object)
}

func str(o *pyjson.Object, key string) string {
	s, _ := get(o, key).(string)
	return s
}

func objects(t testing.TB, v pyjson.Value, what string, atLeast int) []*pyjson.Object {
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

func dumps(t testing.TB, v pyjson.Value) string {
	t.Helper()
	s, err := pyjson.Dumps(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The lists written by hand here name objects, actions and columns of the model.
func TestTheListsNameWhatTheModelHas(t *testing.T) {
	model, err := carmodel.Load()
	if err != nil {
		t.Fatal(err)
	}
	for category, to := range logsource {
		if object, ok := model.Get(to[0]); !ok || !slices.Contains(object.Actions, to[1]) {
			t.Errorf("%s: the model has no %s with the action %s", category, to[0], to[1])
		}
	}
	file, _ := model.Get("file")
	for field, columns := range supplement {
		for _, column := range columns { // the import hash has none: it stays in the source's own record
			if column != "imphash" && !slices.Contains(file.Fields, column) {
				t.Errorf("%s: a file has no column %s", field, column)
			}
		}
	}
}

func TestConditionsReadAsPythonReadsThem(t *testing.T) {
	doc := vectors(t)
	var results []map[string]bool
	var names [][]string
	for _, r := range objects(t, get(doc, "results"), "result set", 5) {
		m := map[string]bool{}
		for _, k := range r.Keys() {
			m[k] = get(r, k) == true
		}
		results, names = append(results, m), append(names, r.Keys())
	}
	unread := 0
	for _, c := range objects(t, get(doc, "conditions"), "condition", 50) {
		cond := str(c, "condition")
		tokens := make([]pyjson.Value, 0)
		for _, tok := range tokenize(cond) {
			tokens = append(tokens, tok)
		}
		if g, w := dumps(t, tokens), dumps(t, get(c, "tokens")); g != w {
			t.Errorf("tokenize(%q) = %s, the Python tokenizer gives %s", cond, g, w)
		}
		tree, ok := parse(cond)
		want, reads := get(c, "says").([]pyjson.Value)
		if !reads {
			unread++
		}
		if ok != reads {
			t.Errorf("parse(%q): read = %v, the Python parser: %v", cond, ok, reads)
			continue
		}
		for i := range want {
			if got := tree.eval(names[i], results[i]); got != (want[i] == true) {
				t.Errorf("%q over result set %d = %v, the Python condition says %v", cond, i, got, !got)
			}
		}
	}
	if unread < 8 {
		t.Errorf("only %d conditions that do not read", unread)
	}
}

func TestValuesMatchUnderEachModifierAsInPython(t *testing.T) {
	probes, _ := get(vectors(t), "matchers").([]pyjson.Value)
	if len(probes) < 5000 {
		t.Fatalf("suspiciously few matcher probes: %d", len(probes))
	}
	yes := 0
	for _, p := range probes {
		c := p.([]pyjson.Value)
		mode, value, text := c[0].(string), c[1].(string), c[2].(string)
		want := c[3] == true
		if want {
			yes++
		}
		if got := matcherFor(mode, value)(text); got != want {
			t.Errorf("%s %q against %q = %v, the Python matcher says %v", mode, value, text, got, want)
		}
	}
	if yes < 500 {
		t.Errorf("only %d probes that match", yes)
	}
}

func TestTagsNameTheTechniquesPythonFinds(t *testing.T) {
	for _, c := range objects(t, get(vectors(t), "tags"), "tag list", 10) {
		if get(c, "raises") == true {
			continue // Python cannot walk a number; a rule's tags are a list here
		}
		techniques, found := TechniqueTags(get(c, "tags"))
		if _, isList := get(c, "tags").([]pyjson.Value); !isList {
			continue // a string or a mapping of tags: Python walks its letters or its keys, and finds nothing either
		}
		if g, w := dumps(t, techniques), dumps(t, get(c, "techniques")); g != w {
			t.Errorf("techniques of %s = %s, the Python module finds %s", dumps(t, get(c, "tags")), g, w)
		}
		if g, w := dumps(t, found), dumps(t, get(c, "tactics")); g != w {
			t.Errorf("tactics of %s = %s, the Python module finds %s", dumps(t, get(c, "tags")), g, w)
		}
	}
}

// describe is a compiled rule as the vectors hold one.
func describe(an *analytics.Analytic) pyjson.Value {
	if an == nil {
		return nil
	}
	optional := func(s string) pyjson.Value {
		if s == "" {
			return nil
		}
		return s
	}
	clauses := make([]pyjson.Value, len(an.Clauses))
	for i, c := range an.Clauses {
		o := pyjson.NewObject()
		o.Set("name", c.Name)
		o.Set("source", c.Source)
		clauses[i] = o
	}
	out := pyjson.NewObject()
	out.Set("id", an.ID)
	out.Set("title", an.Title)
	out.Set("runnable", an.Runnable)
	out.Set("skip_reason", optional(an.SkipReason))
	out.Set("car_object", optional(an.CarObject))
	out.Set("car_action", optional(an.CarAction))
	out.Set("severity", an.Severity)
	out.Set("coverage", get(analytics.Hit{Analytic: an}.JSON(), "coverage"))
	out.Set("clauses", clauses)
	return out
}

// A corpus written to reach every branch of the compiler, and one generated
// from the rows' own values: each rule as it compiles, the report, and every
// hit over the rows, with the lists hayabusa keeps honoured and not.
func TestRulesCompileAndFireAsInPython(t *testing.T) {
	doc := vectors(t)
	rules, _ := get(doc, "rules").([]pyjson.Value)
	byObject := map[string][]*pyjson.Object{}
	rows, _ := get(doc, "rows").(*pyjson.Object)
	for _, obj := range rows.Keys() {
		byObject[obj] = objects(t, get(rows, obj), "row of "+obj, 1)
	}
	skip := map[string]bool{}
	for _, id := range get(doc, "skip_ids").([]pyjson.Value) {
		skip[id.(string)] = true
	}
	for _, run := range objects(t, get(doc, "runs"), "run", 2) {
		honor := get(run, "honor_lists") == true
		want := get(run, "compiled").([]pyjson.Value)
		if len(want) != len(rules) || len(rules) < 250 {
			t.Fatalf("%d rules and %d compiled in the vectors", len(rules), len(want))
		}
		var corpus []*analytics.Analytic
		for i, rule := range rules {
			an, ok, err := Compile(rule, Options{SkipIDs: skip, IncludeNoisy: !honor})
			if err != nil {
				t.Fatalf("rule %d: %v", i, err)
			}
			if !ok {
				an = nil
			} else {
				corpus = append(corpus, an)
			}
			if g, w := dumps(t, describe(an)), dumps(t, want[i]); g != w {
				t.Errorf("rule %d (lists honoured: %v) differs\n--- go ---\n%.700s\n--- python ---\n%.700s", i, honor, g, w)
			}
		}
		if g, w := dumps(t, CoverageReport(corpus)), dumps(t, get(run, "report")); g != w {
			t.Errorf("CoverageReport = %s\nthe Python module reports %s", g, w)
		}
		hits := analytics.FlagRows(byObject, Runnable(corpus))
		wanted := objects(t, get(run, "hits"), "hit", 100)
		for i, h := range hits {
			if i < len(wanted) {
				if g, w := dumps(t, h.JSON()), dumps(t, wanted[i]); g != w {
					t.Fatalf("hit %d (lists honoured: %v) differs\n--- go ---\n%s\n--- python ---\n%s", i, honor, g, w)
				}
			}
		}
		if len(hits) != len(wanted) {
			t.Errorf("%d hits, the Python rules score %d", len(hits), len(wanted))
		}
	}
}

// A rule that says its log source in another way than a rule does is put off with the
// reason, like any other that cannot run, and the ones beside it run.
func TestARuleOfAnotherShapeIsPutOff(t *testing.T) {
	for _, source := range []string{`"windows"`, `["process_creation"]`, `{"category": ["process_creation"]}`, `{"category": {"a": 1}}`, `null`} {
		v, err := pyjson.DecodeString(`{"id": "x", "tags": ["attack.t1059"], "logsource": ` + source + `, "detection": {"a": {"Image": "x"}, "condition": "a"}}`)
		if err != nil {
			t.Fatal(err)
		}
		an, ok, err := Compile(v, Options{})
		if err != nil || !ok || an.Runnable || an.SkipReason == "" {
			t.Errorf("logsource %s: %+v, %v, %v", source, an, ok, err)
		}
	}
}

// Python's patterns have what Go's do not: a lookaround, a backreference, an
// atomic group, a possessive repeat, verbose mode. A rule's test with one
// does not run here: it never holds, and the rule is reported.
func TestAPatternOnlyPythonReadsNeverHolds(t *testing.T) {
	patterns, _ := get(vectors(t), "python_only").([]pyjson.Value)
	if len(patterns) < 8 {
		t.Fatalf("suspiciously few patterns: %d", len(patterns))
	}
	for _, p := range patterns {
		m := matcherFor("re", p.(string))
		for _, text := range []string{"cmd.exe", "a", "aa", "ab", "ac", "", "a b"} {
			if m(text) {
				t.Errorf("%q matched %q: a pattern Go cannot read must not match", p, text)
			}
		}
		if !Unreadable(p.(string)) {
			t.Errorf("%q is not reported as a pattern that cannot run", p)
		}
	}
	for _, fine := range []string{"cmd", `^a{,2}$`, `\u0041`, "(?i)x", `[\w]+`} {
		if Unreadable(fine) {
			t.Errorf("%q is reported as a pattern that cannot run", fine)
		}
	}
}
