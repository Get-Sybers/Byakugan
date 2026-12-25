// Package kinds gives every value of an event the one kind its column holds.
// A source writes a process id as 100, as "100" or as "0x64", and a truth value
// as true, as "True" or, out of SQLite, as 1. A row holds 100, and true.
//
// The kind of a column is the range the schema gives the field
// (SSOT/model/car/objects/), as it is in the embedded model. It is applied
// once, where an event is made: to what a map gives and to what a car.db holds.
// Every stage after that, and every reader of a stored row, meets one kind. The
// two process ids that enrichment links an event by go through it too.
package kinds

import (
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// Unconverted is the key of an event's native record that holds, by column,
// each value its column cannot: "N/A" for a process id, say. The column is then
// empty, and what the source said is kept as it said it.
const Unconverted = "unconverted"

// Apply gives the event's columns their kinds, in place. It goes last, after
// the event has its guid: an identity is made from the values as they arrived.
func Apply(ev *pyjson.Object) error {
	model, err := carmodel.Load()
	if err != nil {
		return err
	}
	object, _ := event.Get(ev, "car_object").(string)
	columns := model.Kinds(object)
	refused := pyjson.NewObject()
	for _, column := range ev.Keys() {
		kind, ok := columns[column]
		if !ok {
			continue // not a column: the native record, or a key of the engine's own
		}
		v := event.Get(ev, column)
		converted, ok := Convert(kind, v)
		if !ok {
			refused.Set(column, v)
		}
		ev.Set(column, converted)
	}
	if refused.Len() == 0 {
		return nil
	}
	native, err := event.SetdefaultNative(ev)
	if err != nil {
		return fmt.Errorf("a value of the wrong kind cannot be kept: %w", err)
	}
	native.Set(Unconverted, refused)
	return nil
}

// Convert is a value as the kind. ok is false, and the value nil, for one that
// is not of the kind however it is read. An empty value is of every kind.
func Convert(kind carmodel.Kind, v pyjson.Value) (converted pyjson.Value, ok bool) {
	if v == nil {
		return nil, true
	}
	switch kind {
	case carmodel.Integer:
		return integer(v)
	case carmodel.Boolean:
		return boolean(v)
	case carmodel.List:
		return list(v)
	}
	return text(v)
}

// text is the value itself when it is text, and otherwise what a number or a
// truth value reads as.
func text(v pyjson.Value) (pyjson.Value, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case *big.Int, float64:
		return record.PyStr(x), true
	}
	return nil, false
}

// integer is a whole number that fits in 64 bits, signed, which is what every
// reader of a row holds it in. In text it may be decimal, or hex after 0x, as
// Windows writes a process id.
func integer(v pyjson.Value) (pyjson.Value, bool) {
	switch x := v.(type) {
	case *big.Int:
		return whole(x, true)
	case float64:
		if x != math.Trunc(x) || math.IsInf(x, 0) {
			return nil, false // a fraction, or no number at all
		}
		n, _ := big.NewFloat(x).Int(nil)
		return whole(n, true)
	case string:
		s := record.Strip(x)
		if record.Blank(s) {
			return nil, true
		}
		n, ok := record.PyIntParse(s, 10)
		if !ok && len(s) > 2 && strings.EqualFold(s[:2], "0x") {
			n, ok = record.PyIntParse(s, 16)
		}
		return whole(n, ok)
	}
	return nil, false
}

func whole(n *big.Int, ok bool) (pyjson.Value, bool) {
	if !ok || !n.IsInt64() {
		return nil, false
	}
	return n, true
}

// boolean reads the words, in any case, and 1 and 0: SQLite has no truth value,
// so a car.db holds one as a number.
func boolean(v pyjson.Value) (pyjson.Value, bool) {
	if b, ok := v.(bool); ok {
		return b, true
	}
	said, ok := text(v)
	if !ok {
		return nil, false
	}
	s := record.Strip(said.(string))
	switch {
	case record.Blank(s):
		return nil, true
	case s == "1" || strings.EqualFold(s, "true"):
		return true, true
	case s == "0" || strings.EqualFold(s, "false"):
		return false, true
	}
	return nil, false
}

// list is a list of texts: one text on its own is a list of one.
func list(v pyjson.Value) (pyjson.Value, bool) {
	items, ok := v.([]pyjson.Value)
	if !ok {
		items = []pyjson.Value{v}
	}
	out := make([]pyjson.Value, len(items))
	for i, item := range items {
		if out[i], ok = text(item); !ok {
			return nil, false
		}
	}
	return out, true
}
