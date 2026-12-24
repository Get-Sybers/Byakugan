package pyjson

import "testing"

// A clone is equal to what it was cloned from and shares nothing that can be
// changed: writing to one leaves the other as it was.
func TestClone(t *testing.T) {
	doc, err := DecodeString(`{"a": [1, {"b": "x"}, [2.5, null]], "n": {"k": true}, "s": "text", "big": 123456789012345678901234567890}`)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := Dumps(doc)
	clone := Clone(doc).(*Object)
	if got, _ := Dumps(clone); got != before {
		t.Fatalf("the clone is %s, not %s", got, before)
	}

	a, _ := clone.Get("a")
	list := a.([]Value)
	list[0] = "changed"
	list[1].(*Object).Set("b", "changed")
	list[1].(*Object).Set("new", Int(1))
	list[2].([]Value)[0] = "changed"
	n, _ := clone.Get("n")
	n.(*Object).Delete("k")
	clone.Set("s", "changed")
	clone.Set("added", nil)

	if got, _ := Dumps(doc); got != before {
		t.Errorf("changing the clone changed the original:\n got %s\nwant %s", got, before)
	}
	for _, v := range []Value{nil, true, "s", Int(3), 1.5, []Value{}, NewObject(), []Value(nil)} {
		got, _ := Dumps(Clone(v))
		want, _ := Dumps(v)
		if got != want {
			t.Errorf("Clone(%s) = %s", want, got)
		}
	}
}
