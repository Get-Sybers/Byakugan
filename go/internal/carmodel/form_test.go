package carmodel

import (
	_ "embed"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

//go:embed testdata/forms.json
var formFixtures []byte

// SSOT/fixtures/forms.yaml has values as sources write them, and what each is
// in a row. The tools are held to the same file (tests/test_tree.py).
func TestForms(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	v, err := pyjson.Decode(formFixtures)
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := v.(*pyjson.Object).Get("values")
	tried := map[string]bool{}
	for _, one := range listed.([]pyjson.Value) {
		o := one.(*pyjson.Object)
		text := func(key string) string {
			v, _ := o.Get(key)
			s, _ := v.(string)
			return s
		}
		name, value, want := text("form"), text("value"), text("written")
		tried[name] = true
		form := m.Form(name)
		if form == nil {
			t.Errorf("%s: the model has no such form", name)
			continue
		}
		got, ok := form.Written(value)
		if got != want || ok != (want != "") {
			t.Errorf("%s: %q is written %q (%v), want %q", name, value, got, ok, want)
		}
		if again, _ := form.Written(got); ok && again != got {
			t.Errorf("%s: %q is written %q, and that is written %q", name, value, got, again)
		}
	}
	for name := range m.forms {
		if !tried[name] {
			t.Errorf("%s: the fixtures have no value of it", name)
		}
	}
}

func TestFormOfAColumn(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if m.FormOf("sha256_hash") == nil || m.FormOf("sha256_hash") != m.Form("sha256") {
		t.Error("sha256_hash is not written as a SHA-256 hash is")
	}
	for _, column := range []string{"command_line", "timestamp", "guid", "no_such_column"} {
		if m.FormOf(column) != nil {
			t.Errorf("%s has a form", column)
		}
	}
}
