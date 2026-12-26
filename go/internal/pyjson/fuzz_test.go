package pyjson

import (
	"strings"
	"testing"
)

// FuzzDecode reads any bytes. What reads as JSON is written, in each way there is to
// write it, as something that reads as the same: a row is written once and read by
// everything after.
func FuzzDecode(f *testing.F) {
	for _, s := range []string{
		`{"a": 1, "b": [true, false, null, -0.0, 1.5e300, 1e999, NaN, -Infinity], "a": {"c": ""}}`,
		`"\ud83d\ude00 \ud800 \u0000\u001f\u007f\u2028 é"`, "\"\xed\xa0\x80\xff\"", `-12345678901234567890`, `[[[[]]]]`, ` {} `,
		strings.Repeat("9", MaxDigits), strings.Repeat("[", 40) + strings.Repeat("]", 40),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Decode(data)
		if err != nil {
			return
		}
		first, err := Dumps(v)
		if err != nil {
			t.Fatalf("what was read cannot be written: %v", err)
		}
		for name, write := range map[string]func(Value) (string, error){
			"Dumps": Dumps, "DumpsCompact": DumpsCompact, "DumpsIndent": func(v Value) (string, error) { return DumpsIndent(v, 1) },
			"DumpsIndentASCII": func(v Value) (string, error) { return DumpsIndentASCII(v, 2) },
		} {
			s, err := write(v)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			again, err := DecodeString(s)
			if err != nil {
				t.Fatalf("%s writes %q, which does not read: %v", name, s, err)
			}
			if second, err := Dumps(again); err != nil || second != first {
				t.Fatalf("%s: %q was read as %q", name, first, second)
			}
		}
		// what ids are made from has one form, however often it is made
		canonical, err := Canonical(v)
		if err != nil {
			t.Fatal(err)
		}
		again, err := DecodeString(canonical)
		if err != nil {
			t.Fatalf("Canonical writes %q, which does not read: %v", canonical, err)
		}
		if second, err := Canonical(again); err != nil || second != canonical {
			t.Fatalf("Canonical: %q, then %q", canonical, second)
		}
	})
}
