// Package event holds what every stage after parsing shares when it reads an
// event the way the Python engine does: a dict lookup, the blank test, the
// native record, a tuple used as a dict key, and an ordering. Where Python
// would raise, these return an error.
package event

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// Get is Python's ev.get(key): the value, or nil when the key is absent.
func Get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

// Missing is Python's `v in (None, "")`.
func Missing(v pyjson.Value) bool {
	return v == nil || v == ""
}

// Native is Python's `ev.get("_native") or {}` followed by a dict method: a
// falsy value reads as empty, and anything else must be an object.
func Native(ev *pyjson.Object) (*pyjson.Object, error) {
	v := Get(ev, "_native")
	if !record.Truthy(v) {
		return pyjson.NewObject(), nil
	}
	if o, ok := v.(*pyjson.Object); ok {
		return o, nil
	}
	return nil, errors.New("_native is not an object")
}

// SetdefaultNative is Python's `ev.setdefault("_native", {})` followed by a
// dict method: an absent key gets an empty object, and a present one must
// hold an object.
func SetdefaultNative(ev *pyjson.Object) (*pyjson.Object, error) {
	v, ok := ev.Get("_native")
	if !ok {
		o := pyjson.NewObject()
		ev.Set("_native", o)
		return o, nil
	}
	if o, isObj := v.(*pyjson.Object); isObj {
		return o, nil
	}
	return nil, errors.New("_native is not an object")
}

// ErrNoKey marks a key that can match nothing: Python's NaN is equal to no
// dict key, itself included.
var ErrNoKey = errors.New("a key that matches nothing")

// Key renders a Python tuple as a map key: two tuples of the same length get
// the same key exactly when Python hashes and compares them as equal. A list
// or an object in it is an error, as it is unhashable; a NaN gives ErrNoKey.
func Key(parts ...pyjson.Value) (string, error) {
	var b strings.Builder
	for _, v := range parts {
		p, unique, ok := record.PyKeyPart(v)
		if !ok {
			return "", fmt.Errorf("%s cannot be part of a key", record.PyStr(v))
		}
		if unique {
			return "", ErrNoKey
		}
		b.WriteString(strconv.Itoa(len(p)))
		b.WriteByte(':')
		b.WriteString(p)
	}
	return b.String(), nil
}

// Order compares two values the way Python's < and <= do: two strings by code
// point, two numbers by value. Python raises for a pair of unlike kinds. A
// NaN, which Python leaves unordered, is refused here too.
func Order(a, b pyjson.Value) (int, error) {
	c, ok := record.PyOrder(a, b)
	if !ok {
		return 0, fmt.Errorf("%s and %s cannot be ordered", record.PyStr(a), record.PyStr(b))
	}
	return c, nil
}

// OrEmpty is Python's `v or ""`: the sort key of a value that may be absent.
func OrEmpty(v pyjson.Value) pyjson.Value {
	if record.Truthy(v) {
		return v
	}
	return ""
}

// SortStable is Python's stable list.sort(key=...): it fails when two keys
// cannot be ordered.
func SortStable[T any](items []T, key func(T) pyjson.Value) error {
	var failed error
	sort.SliceStable(items, func(i, j int) bool {
		c, err := Order(key(items[i]), key(items[j]))
		if err != nil && failed == nil {
			failed = err
		}
		return c < 0
	})
	return failed
}
