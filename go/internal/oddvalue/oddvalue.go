// Package oddvalue puts another value in the place of one in a valid document, for
// the fuzz tests: what a fuzzer makes of random bytes is hardly ever a record, a rule
// or a row, and this always is.
package oddvalue

import "github.com/Get-Sybers/Byakugan/go/internal/pyjson"

// Seeds are values that something has gone wrong with before, or could.
var Seeds = []string{
	`null`, `true`, `0`, `-1`, `1.5`, `1e999`, `NaN`, `1e300`, `99999999999999999999`, `[]`, `["a", {"b": 1}]`, `{"a": [1]}`,
	`""`, `" "`, `"\ud800"`, `"\u0000"`, `"0x"`, `"0001-01-01T00:00:00Z"`, `"HKEY_LOCAL_MACHINE\\x"`, `". exe"`,
}

// Read is the value that a text is: what JSON reads it as, or the text itself.
func Read(s string) pyjson.Value {
	if v, err := pyjson.DecodeString(s); err == nil {
		return v
	}
	return s
}

// Put puts another value in the place of the n-th one of doc, an object or a list. The
// values are counted through what is nested in it, and round again after the last.
func Put(doc pyjson.Value, n int, odd pyjson.Value) {
	if set := places(doc); len(set) > 0 {
		set[n%len(set)](odd)
	}
}

// places is a function for each value in doc that puts another there.
func places(doc pyjson.Value) (set []func(pyjson.Value)) {
	switch x := doc.(type) {
	case *pyjson.Object:
		for _, key := range x.Keys() {
			held, _ := x.Get(key)
			set = append(set, func(v pyjson.Value) { x.Set(key, v) })
			set = append(set, places(held)...)
		}
	case []pyjson.Value:
		for i, held := range x {
			set = append(set, func(v pyjson.Value) { x[i] = v })
			set = append(set, places(held)...)
		}
	}
	return set
}
