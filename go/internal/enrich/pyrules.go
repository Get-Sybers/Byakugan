package enrich

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// This file holds the Python behaviours the links depend on: the keys of its
// dicts, its ordering of timestamps, its int() and its iteration. Where
// Python would raise, these return an error.

// errNoKey marks a key that can match nothing: Python's NaN is equal to no
// dict key, itself included.
var errNoKey = errors.New("a key that matches nothing")

// hostKey is the Python tuple (host, part) as a map key. part is already
// rendered: the callers pass text, or an integer in decimal.
func hostKey(host pyjson.Value, part string) (string, error) {
	h, unique, ok := record.PyKeyPart(host)
	if !ok {
		return "", errors.New("source_host is a list or an object, which cannot be part of a key")
	}
	if unique {
		return "", errNoKey
	}
	return strconv.Itoa(len(h)) + ":" + h + "|" + part, nil
}

// lower is Python's str(v).lower().
func lower(v pyjson.Value) string {
	return strings.ToLower(record.PyStr(v))
}

// toInt is enrich._to_int: int(v), and failing that int(str(v), 16), because
// Windows PIDs arrive as hex text. ok is false where Python returns None.
func toInt(v pyjson.Value) (n *big.Int, ok bool, err error) {
	if v == nil {
		return nil, false, nil
	}
	if f, isFloat := v.(float64); isFloat && math.IsInf(f, 0) {
		return nil, false, errors.New("cannot convert an infinite float to an integer")
	}
	if n, ok := record.PyInt(v); ok {
		return n, true, nil
	}
	n, ok = record.PyIntParse(record.PyStr(v), 16)
	return n, ok, nil
}

// compare orders two timestamps the way Python orders them: two strings by
// code point, two numbers by value. Python raises for a pair of unlike kinds.
// A NaN, which Python leaves unordered, is refused here too.
func compare(a, b pyjson.Value) (int, error) {
	c, ok := record.PyOrder(a, b)
	if !ok {
		return 0, fmt.Errorf("timestamps %s and %s cannot be ordered", record.PyStr(a), record.PyStr(b))
	}
	return c, nil
}

// timestampOrEmpty is Python's `ev.get("timestamp") or ""`.
func timestampOrEmpty(ev *pyjson.Object) pyjson.Value {
	if ts := get(ev, "timestamp"); record.Truthy(ts) {
		return ts
	}
	return ""
}

// sortByTimestamp is Python's stable list.sort on `timestamp or ""`.
func sortByTimestamp(rows []*pyjson.Object) error {
	var failed error
	sort.SliceStable(rows, func(i, j int) bool {
		c, err := compare(timestampOrEmpty(rows[i]), timestampOrEmpty(rows[j]))
		if err != nil && failed == nil {
			failed = err
		}
		return c < 0
	})
	return failed
}

// each is Python's `for x in v or []`: the items of a list, the characters of
// a string, the keys of a dict. A falsy value yields nothing, and any other
// value is not iterable.
func each(v pyjson.Value) ([]pyjson.Value, error) {
	if !record.Truthy(v) {
		return nil, nil
	}
	switch x := v.(type) {
	case []pyjson.Value:
		return x, nil
	case string:
		out := make([]pyjson.Value, 0, len(x))
		for _, r := range x {
			out = append(out, string(r))
		}
		return out, nil
	case *pyjson.Object:
		out := make([]pyjson.Value, 0, x.Len())
		for _, k := range x.Keys() {
			out = append(out, k)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s is not iterable", record.PyStr(v))
}

// isIP is enrich._is_ip: ipaddress.ip_address(str(v)) succeeds.
func isIP(v pyjson.Value) bool {
	s := record.PyStr(v)
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	// Python refuses a scope id that holds a '%'.
	return !strings.Contains(addr.Zone(), "%")
}
