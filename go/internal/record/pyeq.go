package record

import (
	"math"
	"math/big"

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
