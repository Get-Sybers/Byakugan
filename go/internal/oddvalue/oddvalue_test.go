package oddvalue

import (
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

func TestEveryValueCanBeAnother(t *testing.T) {
	const doc = `{"a": 1, "b": {"c": [2, {"d": 3}]}}`
	for n, want := range []string{
		`{"a": "x", "b": {"c": [2, {"d": 3}]}}`, `{"a": 1, "b": "x"}`, `{"a": 1, "b": {"c": "x"}}`,
		`{"a": 1, "b": {"c": ["x", {"d": 3}]}}`, `{"a": 1, "b": {"c": [2, "x"]}}`, `{"a": 1, "b": {"c": [2, {"d": "x"}]}}`,
		`{"a": "x", "b": {"c": [2, {"d": 3}]}}`,
	} {
		v := Read(doc)
		Put(v, n, Read("x"))
		if got, err := pyjson.Dumps(v); err != nil || got != want {
			t.Errorf("value %d: %s, %v; want %s", n, got, err, want)
		}
	}
	Put("no document", 1, nil)
}
