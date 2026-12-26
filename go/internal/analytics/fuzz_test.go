package analytics

import (
	"slices"
	"strings"
	"testing"
)

// FuzzPseudocode compiles any text as the logic of an analytic, and runs what it says
// over rows. It compiles to clauses or there is a reason why not, and the same text
// always means the same.
func FuzzPseudocode(f *testing.F) {
	doc := vectors(f)
	rows := objects(f, get(doc, "rows"), "row", 10)
	for _, c := range objects(f, get(doc, "pseudocode"), "pseudocode", 20) {
		f.Add(text(c, "code"))
	}
	for _, c := range objects(f, get(doc, "expressions"), "expression", 40) {
		f.Add("p = search Process:Create\nfilter p where (" + text(c, "expr") + ")")
	}
	f.Add("p = search Process:Create\nfilter p where (" + strings.Repeat("not (", 50) + `exe == "a"` + strings.Repeat(")", 51))
	run := func(code string) (names []string, held []bool, reason string) {
		_, _, clauses, reason := CompilePseudocode(code)
		for _, c := range clauses {
			names = append(names, c.Name+": "+c.Source)
			for _, row := range rows {
				held = append(held, c.Match(row))
			}
		}
		return names, held, reason
	}
	f.Fuzz(func(t *testing.T, code string) {
		names, held, reason := run(code)
		if (len(names) == 0) == (reason == "") {
			t.Fatalf("%d clauses, and the reason %q", len(names), reason)
		}
		if again, heldAgain, _ := run(code); !slices.Equal(again, names) || !slices.Equal(heldAgain, held) {
			t.Fatalf("%q, and the second time %q", names, again)
		}
	})
}
