package record

import (
	"math"
	"math/big"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

func obj(pairs ...any) *pyjson.Object {
	o := pyjson.NewObject()
	for i := 0; i < len(pairs); i += 2 {
		o.Set(pairs[i].(string), pairs[i+1])
	}
	return o
}

func TestPyEq(t *testing.T) {
	one, big53 := big.NewInt(1), new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 53), big.NewInt(1))
	cases := []struct {
		name string
		a, b pyjson.Value
		want bool
	}{
		{"None is None", nil, nil, true},
		{"None is not empty text", nil, "", false},
		{"int and float", one, 1.0, true},
		{"bool and int", true, one, true},
		{"false and zero", false, 0.0, true},
		{"negative zero", 0.0, math.Copysign(0, -1), true},
		{"int and text", one, "1", false},
		{"a large int is not the float that rounds to it", big53, float64(1 << 53), false},
		{"NaN is not NaN", math.NaN(), math.NaN(), false},
		{"infinities", math.Inf(1), math.Inf(1), true},
		{"opposite infinities", math.Inf(1), math.Inf(-1), false},
		{"text", "a", "a", true},
		{"lists", []pyjson.Value{one, "a"}, []pyjson.Value{1.0, "a"}, true},
		{"lists of different length", []pyjson.Value{one}, []pyjson.Value{one, one}, false},
		{"list order", []pyjson.Value{one, "a"}, []pyjson.Value{"a", one}, false},
		{"dicts whatever the order", obj("a", one, "b", "x"), obj("b", "x", "a", true), true},
		{"dicts with different keys", obj("a", one), obj("b", one), false},
		{"dict and list", obj(), []pyjson.Value{}, false},
		{"nested", obj("k", []pyjson.Value{obj("z", nil)}), obj("k", []pyjson.Value{obj("z", nil)}), true},
	}
	for _, c := range cases {
		if got := PyEq(c.a, c.b); got != c.want {
			t.Errorf("%s: PyEq = %v, want %v", c.name, got, c.want)
		}
		if got := PyEq(c.b, c.a); got != c.want {
			t.Errorf("%s (swapped): PyEq = %v, want %v", c.name, got, c.want)
		}
	}
	if !PyIn(1.0, []pyjson.Value{"x", one}) || PyIn("1", []pyjson.Value{one}) {
		t.Error("PyIn does not follow PyEq")
	}
}

func TestPyKeyPart(t *testing.T) {
	same := [][]pyjson.Value{
		{big.NewInt(1), 1.0, true},
		{big.NewInt(0), false, 0.0, math.Copysign(0, -1)},
	}
	for _, group := range same {
		first, _, ok := PyKeyPart(group[0])
		for _, v := range group {
			part, unique, ok2 := PyKeyPart(v)
			if !ok || !ok2 || unique || part != first {
				t.Errorf("%v and %v are one Python key, got %q and %q", group[0], v, first, part)
			}
		}
	}
	distinct := []pyjson.Value{nil, "", "1", "n", big.NewInt(1), 2.5, math.Inf(1), math.Inf(-1), "i1"}
	seen := map[string]pyjson.Value{}
	for _, v := range distinct {
		part, unique, ok := PyKeyPart(v)
		if !ok || unique {
			t.Fatalf("%v: ok=%v unique=%v", v, ok, unique)
		}
		if prev, dup := seen[part]; dup {
			t.Errorf("%v and %v share the key part %q", prev, v, part)
		}
		seen[part] = v
	}
	if _, unique, ok := PyKeyPart(math.NaN()); !ok || !unique {
		t.Error("NaN must be a key of its own")
	}
	for _, v := range []pyjson.Value{[]pyjson.Value{}, pyjson.NewObject()} {
		if _, _, ok := PyKeyPart(v); ok {
			t.Errorf("%T is unhashable in Python and was accepted", v)
		}
	}
}

func TestPyOrder(t *testing.T) {
	one, two := big.NewInt(1), big.NewInt(2)
	big53 := new(big.Int).Lsh(big.NewInt(1), 53)
	above := new(big.Int).Add(big53, big.NewInt(1))
	huge := new(big.Int).Exp(big.NewInt(10), big.NewInt(400), nil)
	cases := []struct {
		name string
		a, b pyjson.Value
		want int
		ok   bool
	}{
		{"text by code point", "2024-05-01T10:00:00Z", "2024-05-01T10:00:01Z", -1, true},
		{"equal text", "a", "a", 0, true},
		{"a longer text is later", "ab", "a", 1, true},
		{"upper case sorts before lower", "Z", "a", -1, true},
		{"beyond ASCII, by code point", "\u00e9", "z", 1, true},
		{"ints", one, two, -1, true},
		{"int and float", two, 1.5, 1, true},
		{"float and int", 1.5, two, -1, true},
		{"equal int and float", one, 1.0, 0, true},
		{"bool is a number", true, two, -1, true},
		{"false is zero", false, 0.0, 0, true},
		{"a large int against the float just below it", above, float64(1 << 53), 1, true},
		{"the float against a large int", float64(1 << 53), above, -1, true},
		{"large ints one apart", big53, above, -1, true},
		{"an int no float can hold", huge, math.MaxFloat64, 1, true},
		{"infinity is above any int", math.Inf(1), huge, 1, true},
		{"minus infinity is below any int", huge, math.Inf(-1), 1, true},
		{"floats", 1.25, 1.5, -1, true},
		{"infinities", math.Inf(-1), math.Inf(1), -1, true},
		{"NaN is unordered", math.NaN(), 1.0, 0, false},
		{"NaN against an int", one, math.NaN(), 0, false},
		{"NaN against itself", math.NaN(), math.NaN(), 0, false},
		{"text and number", "1", one, 0, false},
		{"number and text", one, "1", 0, false},
		{"None", nil, nil, 0, false},
		{"None and text", nil, "", 0, false},
		{"lists", []pyjson.Value{one}, []pyjson.Value{two}, 0, false},
		{"objects", obj("a", one), obj("a", two), 0, false},
	}
	for _, c := range cases {
		got, ok := PyOrder(c.a, c.b)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: PyOrder = %d, %v; want %d, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}
