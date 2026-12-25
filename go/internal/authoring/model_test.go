package authoring

import (
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
)

// A map cannot name what the schema does not have: the IR is not built.
func TestAMapIsHeldToTheModel(t *testing.T) {
	m, err := carmodel.Load()
	if err != nil {
		t.Fatal(err)
	}
	if found := problems(m); len(found) != 0 {
		t.Fatalf("the maps and the model differ: %v", found)
	}
	sound := Leaf{Object: "http", Action: "get", Props: []Prop{{"url_domain", "host"}}}
	for _, tc := range []struct {
		name string
		with func(*Leaf)
		want []string
	}{
		{"a sound map", func(*Leaf) {}, nil},
		{"an object", func(l *Leaf) { l.Object = "website" }, []string{`test: the model has no object "website"`}},
		{"a field", func(l *Leaf) { l.Props = append(l.Props, Prop{"url_host", "host"}) }, []string{`test: http has no field "url_host"`}},
		{"a field of another object", func(l *Leaf) { l.Props = []Prop{{"command_line", "x"}} }, []string{`test: http has no field "command_line"`}},
		{"an action", func(l *Leaf) { l.Action = "fetch" }, []string{`test: http has no action "fetch"`}},
		{"a constant action", func(l *Leaf) { l.Action = Const("fetch") }, []string{`test: http has no action "fetch"`}},
		{"one of a table's actions", func(l *Leaf) {
			l.Action = First(MapValue("method", map[string]string{"GET": "get", "HEAD": "head"}, true), Const("get"))
		}, []string{`test: http has no action "head"`}},
		{"an action the record gives", func(l *Leaf) { l.Action = Lower("method") }, []string{
			"test: the action of its http rows comes from the record as it is: map its values to the model's",
		}},
		{"an action that may be a field's value", func(l *Leaf) { l.Action = First("method", Const("get")) }, []string{
			"test: the action of its http rows comes from the record as it is: map its values to the model's",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := sound
			tc.with(&l)
			got := l.problems("test", m)
			if len(got) != len(tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("got %q, want %q", got[i], tc.want[i])
				}
			}
		})
	}
}
