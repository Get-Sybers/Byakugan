package pyjson

import "testing"

func TestObjectDelete(t *testing.T) {
	o := NewObject()
	for _, k := range []string{"a", "b", "c"} {
		o.Set(k, k)
	}
	keys := o.Keys()
	if !o.Delete("b") {
		t.Fatal(`Delete("b") reported absent`)
	}
	if o.Delete("b") {
		t.Error(`a second Delete("b") reported present`)
	}
	if _, ok := o.Get("b"); ok || o.Len() != 2 {
		t.Errorf("after Delete: Len %d, b present %v", o.Len(), ok)
	}
	if got := o.Keys(); len(got) != 2 || got[0] != "a" || got[1] != "c" {
		t.Errorf("keys after Delete: %v, want [a c]", got)
	}
	if len(keys) != 3 || keys[1] != "b" {
		t.Errorf("Delete changed a slice a caller already held: %v", keys)
	}
	o.Set("b", "again")
	if got := o.Keys(); got[len(got)-1] != "b" {
		t.Errorf("a key set after Delete goes last, got %v", got)
	}
}
