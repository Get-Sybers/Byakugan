package pyjson

import (
	"errors"
	"strings"
	"testing"
)

// CPython 3.13 reads lists and objects nested 9,998 deep and raises
// RecursionError at 9,999 (measured with json.loads). The decoder draws the
// same line, as an error: without one, a few million brackets overflow the
// goroutine stack and take the process down.
func TestDecodeNestingLimit(t *testing.T) {
	lists := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	objects := func(n int) string { return strings.Repeat(`{"a":`, n) + "1" + strings.Repeat("}", n) }
	mixed := func(n int) string {
		return strings.Repeat(`[{"a":`, n/2) + "1" + strings.Repeat("}]", n/2)
	}
	for name, doc := range map[string]string{
		"lists at the limit": lists(MaxDepth), "objects at the limit": objects(MaxDepth),
		"lists and objects at the limit": mixed(MaxDepth),
		"many siblings, each shallow":    "[" + strings.Repeat("[[1]],", 20000) + "[[1]]]",
		"deep, then shallow again":       "[" + lists(MaxDepth-1) + "," + lists(MaxDepth-1) + "]",
	} {
		if _, err := DecodeString(doc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"lists one past the limit": lists(MaxDepth + 1), "objects one past the limit": objects(MaxDepth + 1),
		"lists and objects one past the limit": mixed(MaxDepth + 2),
		"three million lists":                  lists(3_000_000),
		"three million opening brackets":       strings.Repeat("[", 3_000_000),
	} {
		if _, err := DecodeString(doc); !errors.Is(err, ErrTooDeep) {
			t.Errorf("%s: got %v, want ErrTooDeep", name, err)
		}
	}
	// a malformed document is not a deep one
	if _, err := DecodeString("[1,]"); err == nil || errors.Is(err, ErrTooDeep) {
		t.Errorf("a malformed document: got %v", err)
	}
}
