package sigma

import (
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/analytics"
	"github.com/Get-Sybers/Byakugan/go/internal/oddvalue"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// FuzzRule compiles a rule of which one value is another, among rules that are as they
// were. A rule runs or says why it does not, the ones beside it flag what they always
// did, and a second run flags the same.
func FuzzRule(f *testing.F) {
	doc := vectors(f)
	var rules []*pyjson.Object
	listed, _ := get(doc, "rules").([]pyjson.Value)
	for _, v := range listed {
		if rule, ok := v.(*pyjson.Object); ok {
			rules = append(rules, rule)
		}
	}
	rows := map[string][]*pyjson.Object{}
	byObject, _ := get(doc, "rows").(*pyjson.Object)
	for _, object := range byObject.Keys() {
		rows[object] = objects(f, get(byObject, object), "row of "+object, 1)
	}
	beside := []*pyjson.Object{pyjson.Clone(rules[0]).(*pyjson.Object), pyjson.Clone(rules[1]).(*pyjson.Object)}
	hits := func(t testing.TB, corpus []*analytics.Analytic) (lines []string) {
		for _, h := range analytics.FlagRows(rows, Runnable(corpus)) {
			lines = append(lines, dumps(t, h.JSON()))
		}
		return lines
	}
	load := func(t testing.TB, docs ...*pyjson.Object) []*analytics.Analytic {
		var lines []*pyjson.Object
		for _, d := range docs {
			line := pyjson.NewObject()
			line.Set("doc", d)
			lines = append(lines, line)
		}
		corpus, err := Load(lines, true)
		if err != nil || len(corpus) != len(docs) {
			t.Fatalf("%d of %d rules: %v", len(corpus), len(docs), err)
		}
		return corpus
	}
	always := hits(f, load(f, beside...))
	if len(always) == 0 {
		f.Fatal("the rules beside it flag nothing")
	}
	for i, odd := range append([]string{`"\\"`, `"*?[a](?i)"`, `"1 of them and not ("`, `"a|re"`}, oddvalue.Seeds...) {
		f.Add(uint16(i*11), uint16(i), odd)
	}
	f.Fuzz(func(t *testing.T, whichRule, whichValue uint16, odd string) {
		rule := pyjson.Clone(rules[int(whichRule)%len(rules)]).(*pyjson.Object)
		oddvalue.Put(rule, int(whichValue), oddvalue.Read(odd))
		corpus := load(t, append([]*pyjson.Object{rule}, beside...)...)
		if an := corpus[0]; an.Runnable == (an.SkipReason != "") {
			t.Fatalf("it runs: %v, and it does not, because %q", an.Runnable, an.SkipReason)
		}
		first := hits(t, corpus)
		if second := hits(t, corpus); len(second) != len(first) {
			t.Fatalf("%d hits, and %d the second time", len(first), len(second))
		}
		if rest := hits(t, corpus[1:]); len(rest) != len(always) {
			t.Fatalf("the rules beside it flag %d rows, and %d without it", len(rest), len(always))
		}
		dumps(t, CoverageReport(corpus))
	})
}
