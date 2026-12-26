package carmodel

import (
	"slices"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// FuzzWritten writes any text in each form that the schema has. One that is of the
// form is written the same again: a row is written in its forms once more by whoever
// loads it, and has to stay as it is.
func FuzzWritten(f *testing.F) {
	m, err := Load()
	if err != nil {
		f.Fatal(err)
	}
	names := make([]string, 0, len(m.forms))
	for name := range m.forms {
		names = append(names, name)
	}
	slices.Sort(names)
	v, err := pyjson.Decode(formFixtures)
	if err != nil {
		f.Fatal(err)
	}
	listed, _ := v.(*pyjson.Object).Get("values")
	for _, one := range listed.([]pyjson.Value) {
		name, _ := one.(*pyjson.Object).Get("form")
		value, _ := one.(*pyjson.Object).Get("value")
		f.Add(uint8(slices.Index(names, name.(string))), value.(string))
	}
	f.Fuzz(func(t *testing.T, which uint8, value string) {
		name := names[int(which)%len(names)]
		form := m.Form(name)
		once, ok := form.Written(value)
		if !ok {
			if once != "" {
				t.Fatalf("%s: %q is not of it, and is written %q", name, value, once)
			}
			return
		}
		if twice, ok := form.Written(once); !ok || twice != once {
			t.Fatalf("%s: %q is written %q, and that %q (%v)", name, value, once, twice, ok)
		}
	})
}
