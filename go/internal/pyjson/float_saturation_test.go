package pyjson

import (
	"math"
	"testing"
)

// Python's json.loads reads a number too large for a float as inf and one too
// small as 0.0. The row store reads lines other tools wrote, so it meets both.
func TestDecodeSaturatesFloatsLikePython(t *testing.T) {
	cases := []struct {
		token string
		want  float64
		dumps string
	}{
		{"1e400", math.Inf(1), "Infinity"},
		{"-1e400", math.Inf(-1), "-Infinity"},
		{"1E+999", math.Inf(1), "Infinity"},
		{"1e-400", 0, "0.0"},
	}
	for _, c := range cases {
		v, err := DecodeString(c.token)
		if err != nil {
			t.Errorf("%s: %v (Python reads it as %s)", c.token, err, c.dumps)
			continue
		}
		f, ok := v.(float64)
		if !ok || f != c.want {
			t.Errorf("%s: got %v, want %v", c.token, v, c.want)
		}
		if s, err := Dumps(v); err != nil || s != c.dumps {
			t.Errorf("%s: Dumps gives %q, %v; want %q", c.token, s, err, c.dumps)
		}
	}
	if _, err := DecodeString("1e"); err == nil {
		t.Error(`"1e" is not a number and was accepted`)
	}
}
