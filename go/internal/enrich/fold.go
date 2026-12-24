// Package enrich is the engine's relationship and inheritance stage, the Go
// port of byakugan/enrich.py. This file is its first step, the fold: rows that
// are the same event become one row. The vectors under testdata/ were recorded
// from the Python module, and the port gives the same rows in the same order.
package enrich

import (
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/rules"
)

// The fold vocabulary (relationships.yml dedupe.fold).
const (
	FoldAdditive      = "additive"
	FoldMostPopulated = "most_populated"
)

const (
	contributorsCap = 64 // contributed_by entries kept on a folded row
	nativeRef       = "spindle_ref"
)

// foldNative is the native keys the fold writes itself, and the per-record
// provenance. They are never merged as evidence and are never a conflict.
var foldNative = map[string]bool{
	"coalesced_sources": true, "coalesced_conflicts": true, "contributions": true,
	"contributed_by": true, nativeRef: true,
}

// missing is Python's `v in (None, "")`.
func missing(v pyjson.Value) bool {
	return v == nil || v == ""
}

func get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

// nativeOrEmpty is Python's `ev.get("_native") or {}` followed by a dict
// method: a falsy value reads as empty, and anything else must be an object.
func nativeOrEmpty(ev *pyjson.Object) (*pyjson.Object, error) {
	v := get(ev, "_native")
	if !record.Truthy(v) {
		return pyjson.NewObject(), nil
	}
	if o, ok := v.(*pyjson.Object); ok {
		return o, nil
	}
	return nil, errors.New("_native is not an object")
}

// setdefaultNative is Python's `ev.setdefault("_native", {})` followed by a
// dict method: an absent key gets an empty object, and a present one must
// hold an object.
func setdefaultNative(ev *pyjson.Object) (*pyjson.Object, error) {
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

// Fold returns the events with every group of same-event rows folded into one,
// in first-seen order. The key is relationships.yml dedupe.key, and a row with
// no guid has no identity and never folds. mode is FoldAdditive (the first row
// takes in every later one and counts its contributors) or FoldMostPopulated
// (the fullest row survives); empty means what the rules say. Rows are folded
// in place: the returned rows are the given ones.
func Fold(events []*pyjson.Object, mode string) ([]*pyjson.Object, error) {
	doc, err := rules.Load()
	if err != nil {
		return nil, err
	}
	if mode == "" {
		if m, _ := rules.Get(doc, "dedupe", "fold").(string); m != "" {
			mode = m
		} else {
			mode = FoldAdditive
		}
	}
	if mode != FoldAdditive && mode != FoldMostPopulated {
		return nil, fmt.Errorf("enrich: unknown dedupe fold %q: one of %s, %s", mode, FoldAdditive, FoldMostPopulated)
	}
	fields, err := rules.Strings(doc, "dedupe", "key")
	if err != nil {
		return nil, err
	}
	groups := map[string][]*pyjson.Object{}
	var order []string
	for i, ev := range events {
		k, err := sameEventKey(ev, fields, i)
		if err != nil {
			return nil, fmt.Errorf("enrich: event %d: %w", i, err)
		}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], ev)
	}
	out := make([]*pyjson.Object, 0, len(order))
	for _, k := range order {
		rows := groups[k]
		switch {
		case len(rows) == 1:
			out = append(out, rows[0])
		case mode == FoldMostPopulated:
			out = append(out, mostPopulated(rows))
		default:
			if err := foldInto(rows); err != nil {
				return nil, fmt.Errorf("enrich: folding %s: %w", record.PyStr(get(rows[0], "guid")), err)
			}
			out = append(out, rows[0])
		}
	}
	return out, nil
}

// sameEventKey is the key two rows of one event share. A row with no guid, or
// with a NaN in its key, gets a key of its own.
func sameEventKey(ev *pyjson.Object, fields []string, index int) (string, error) {
	if _, ok := ev.Get("car_object"); !ok {
		return "", errors.New("no car_object")
	}
	var b strings.Builder
	alone := get(ev, "guid") == nil
	for _, f := range fields {
		part, unique, ok := record.PyKeyPart(get(ev, f))
		if !ok {
			return "", fmt.Errorf("%s is a list or an object, which cannot be part of a key", f)
		}
		alone = alone || unique
		b.WriteString(strconv.Itoa(len(part)))
		b.WriteByte(':')
		b.WriteString(part)
	}
	if alone {
		return "row " + strconv.Itoa(index), nil
	}
	return b.String(), nil
}

// mostPopulated is the row with the most populated properties, the first of
// equals.
func mostPopulated(rows []*pyjson.Object) *pyjson.Object {
	best, most := rows[0], -1
	for _, r := range rows {
		n := 0
		for _, k := range r.Keys() {
			if !strings.HasPrefix(k, "_") && !missing(get(r, k)) {
				n++
			}
		}
		if n > most {
			best, most = r, n
		}
	}
	return best
}

// foldInto folds rows[1:] into rows[0] and records who contributed.
func foldInto(rows []*pyjson.Object) error {
	base := rows[0]
	for _, other := range rows[1:] {
		if err := mergeInto(base, other); err != nil {
			return err
		}
	}
	nat, err := setdefaultNative(base)
	if err != nil {
		return err
	}
	total := new(big.Int)
	var by []pyjson.Value
	for _, r := range rows {
		rn, err := nativeOrEmpty(r)
		if err != nil {
			return err
		}
		n := big.NewInt(1)
		if c := get(rn, "contributions"); record.Truthy(c) {
			ci, ok := c.(*big.Int)
			if !ok {
				return errors.New("native.contributions is not an integer")
			}
			n = ci
		}
		total.Add(total, n)
		if prior := get(rn, "contributed_by"); record.Truthy(prior) {
			list, ok := prior.([]pyjson.Value)
			if !ok {
				return errors.New("native.contributed_by is not a list")
			}
			by = append(by, list...)
		} else {
			by = append(by, contributor(r, rn))
		}
	}
	if len(by) > contributorsCap {
		by = by[:contributorsCap]
	}
	nat.Set("contributions", total)
	nat.Set("contributed_by", by)
	return nil
}

// contributor is one contributed_by entry: the artefact and, for a minted row,
// the container and record index it came from.
func contributor(ev, native *pyjson.Object) *pyjson.Object {
	c := pyjson.NewObject()
	c.Set("source_artefact", get(ev, "source_artefact"))
	if ref := get(native, nativeRef); record.Truthy(ref) {
		c.Set(nativeRef, ref)
	}
	return c
}

// mergeInto folds other, a second row of the same event, into base. Every
// property base lacks is filled. A value that disagrees is kept in native
// under coalesced_conflicts, never overwritten and never dropped. The
// contributing artefacts are listed in coalesced_sources. Native fills the
// same way, apart from the fold's own keys.
func mergeInto(base, other *pyjson.Object) error {
	nat, err := setdefaultNative(base)
	if err != nil {
		return err
	}
	artefact := get(other, "source_artefact")
	sources := []pyjson.Value{get(base, "source_artefact")}
	if prior := get(nat, "coalesced_sources"); record.Truthy(prior) {
		list, ok := prior.([]pyjson.Value)
		if !ok {
			return errors.New("native.coalesced_sources is not a list")
		}
		sources = list
	}
	if !record.PyIn(artefact, sources) {
		sources = append(sources, artefact)
	}
	nat.Set("coalesced_sources", sources)

	conflicts := pyjson.NewObject()
	if prior := get(nat, "coalesced_conflicts"); record.Truthy(prior) {
		o, ok := prior.(*pyjson.Object)
		if !ok {
			return errors.New("native.coalesced_conflicts is not an object")
		}
		conflicts = o
	}
	disagree := func(name string, v pyjson.Value) error {
		entry := pyjson.NewObject()
		entry.Set("source_artefact", artefact)
		entry.Set("value", v)
		prior, has := conflicts.Get(name)
		list, ok := prior.([]pyjson.Value)
		if has && !ok {
			return fmt.Errorf("native.coalesced_conflicts.%s is not a list", name)
		}
		conflicts.Set(name, append(list, entry))
		return nil
	}
	for _, f := range other.Keys() {
		v := get(other, f)
		if strings.HasPrefix(f, "_") || f == "source_artefact" || missing(v) {
			continue
		}
		cur := get(base, f)
		if missing(cur) {
			base.Set(f, v)
		} else if record.PyStr(cur) != record.PyStr(v) {
			if err := disagree(f, v); err != nil {
				return err
			}
		}
	}
	otherNat, err := nativeOrEmpty(other)
	if err != nil {
		return err
	}
	for _, k := range otherNat.Keys() {
		v := get(otherNat, k)
		if foldNative[k] || missing(v) {
			continue
		}
		cur := get(nat, k)
		if missing(cur) {
			nat.Set(k, v)
		} else if !record.PyEq(cur, v) && record.PyStr(cur) != record.PyStr(v) {
			if err := disagree("native."+k, v); err != nil {
				return err
			}
		}
	}
	if conflicts.Len() > 0 {
		nat.Set("coalesced_conflicts", conflicts)
	}
	return nil
}
