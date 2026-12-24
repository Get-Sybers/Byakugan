package record

import (
	"math"
	"math/big"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// PyEq is Python's == over pyjson values: numbers compare by value across
// bool, int and float (True == 1 == 1.0), lists element by element, dicts by
// their items whatever the order, and values of different kinds are unequal.
func PyEq(a, b pyjson.Value) bool {
	if na, ok := number(a); ok {
		nb, ok := number(b)
		return ok && na.equal(nb)
	}
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, ok := b.(string)
		return ok && x == y
	case []pyjson.Value:
		y, ok := b.([]pyjson.Value)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !PyEq(x[i], y[i]) {
				return false
			}
		}
		return true
	case *pyjson.Object:
		y, ok := b.(*pyjson.Object)
		if !ok || x.Len() != y.Len() {
			return false
		}
		for _, k := range x.Keys() {
			xv, _ := x.Get(k)
			yv, has := y.Get(k)
			if !has || !PyEq(xv, yv) {
				return false
			}
		}
		return true
	}
	return false
}

// PyIn is Python's `v in items`: equal to one of them.
func PyIn(v pyjson.Value, items []pyjson.Value) bool {
	for _, item := range items {
		if PyEq(v, item) {
			return true
		}
	}
	return false
}

// num is a Python number: an exact integer, or a float that is not one.
type num struct {
	i *big.Int
	f float64
}

func (n num) equal(o num) bool {
	if n.i != nil || o.i != nil {
		return n.i != nil && o.i != nil && n.i.Cmp(o.i) == 0
	}
	return n.f == o.f // NaN is equal to nothing, itself included
}

// order compares two numbers exactly. ok is false when either is a NaN, which
// Python leaves unordered.
func (n num) order(o num) (c int, ok bool) {
	switch {
	case n.i != nil && o.i != nil:
		return n.i.Cmp(o.i), true
	case math.IsNaN(n.f) || math.IsNaN(o.f):
		return 0, false
	case n.i != nil:
		return -floatOrder(o.f, n.i), true
	case o.i != nil:
		return floatOrder(n.f, o.i), true
	case n.f < o.f:
		return -1, true
	case n.f > o.f:
		return 1, true
	}
	return 0, true
}

// floatOrder compares a float that is not a NaN with an integer, exactly.
func floatOrder(f float64, i *big.Int) int {
	if math.IsInf(f, 0) {
		if f > 0 {
			return 1
		}
		return -1
	}
	return new(big.Float).SetFloat64(f).Cmp(new(big.Float).SetInt(i))
}

// PyOrder orders two values the way Python's < and <= do, for the pairs they
// order here: two strings by code point, two numbers by value. ok is false
// for any other pair, which Python refuses, and for a NaN.
func PyOrder(a, b pyjson.Value) (c int, ok bool) {
	if x, isStr := a.(string); isStr {
		y, isStr := b.(string)
		return strings.Compare(x, y), isStr
	}
	x, okx := number(a)
	y, oky := number(b)
	if !okx || !oky {
		return 0, false
	}
	return x.order(y)
}

// number reads a bool, an int or a float as a Python number. A float with an
// integral value becomes that exact integer, so 1.0 equals 1 and a large
// integer never equals the float that merely rounds to it.
func number(v pyjson.Value) (num, bool) {
	switch x := v.(type) {
	case bool:
		if x {
			return num{i: big.NewInt(1)}, true
		}
		return num{i: new(big.Int)}, true
	case *big.Int:
		return num{i: x}, true
	case float64:
		if !math.IsInf(x, 0) && !math.IsNaN(x) && x == math.Trunc(x) {
			i, _ := new(big.Float).SetFloat64(x).Int(nil)
			return num{i: i}, true
		}
		return num{f: x}, true
	}
	return num{}, false
}

// PyKeyPart renders one element of a Python dict key so that two values are
// the same key exactly when Python hashes and compares them as equal. Lists
// and dicts are unhashable (ok is false). A NaN is equal to no key, not even
// to itself, so the caller must treat it as unique (unique is true).
func PyKeyPart(v pyjson.Value) (part string, unique, ok bool) {
	if n, isNum := number(v); isNum {
		switch {
		case n.i != nil:
			return "i" + n.i.Text(10), false, true
		case math.IsNaN(n.f):
			return "", true, true
		default:
			return "f" + new(big.Float).SetFloat64(n.f).Text('g', -1), false, true
		}
	}
	switch x := v.(type) {
	case nil:
		return "n", false, true
	case string:
		return "s" + x, false, true
	}
	return "", false, false
}
