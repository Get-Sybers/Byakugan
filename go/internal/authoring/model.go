package authoring

import (
	"fmt"
	"slices"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// problems is what the authored maps name that the model does not have: an
// object, an action of the object, or a field of it. The model is generated
// from the schema (SSOT/model/), so a field that is renamed or removed there
// fails the next build of the IR, with every map that still names it.
func problems(m *carmodel.Model) []string {
	var found []string
	for _, key := range Keys() {
		e, _ := Lookup(key)
		leaves := make([]*Leaf, 0, len(e.Variants)+1)
		for _, v := range e.Variants {
			leaves = append(leaves, v.Leaf)
		}
		for _, l := range append(leaves, e.Default) {
			if l != nil {
				found = append(found, l.problems(key, m)...)
			}
		}
	}
	return found
}

func (l *Leaf) problems(key string, m *carmodel.Model) []string {
	object, ok := m.Get(l.Object)
	if !ok {
		return []string{fmt.Sprintf("%s: the model has no object %q", key, l.Object)}
	}
	var found []string
	actions, known := outcomes(l.Action)
	if !known {
		found = append(found, fmt.Sprintf("%s: the action of its %s rows comes from the record as it is: map its values to the model's", key, l.Object))
	}
	for _, a := range actions {
		if !slices.Contains(object.Actions, a) {
			found = append(found, fmt.Sprintf("%s: %s has no action %q", key, l.Object, a))
		}
	}
	for _, p := range l.Props {
		if !slices.Contains(object.Fields, p.Car) {
			found = append(found, fmt.Sprintf("%s: %s has no field %q", key, l.Object, p.Car))
		}
	}
	return found
}

// outcomes is every value a source can give, when it can give only values the
// map itself writes: a literal, the results of a lookup table, or the first of
// several such. known is false for a source that passes on what the record has.
func outcomes(s Src) (values []string, known bool) {
	if literal, ok := s.(string); ok {
		return []string{literal}, true
	}
	marker, ok := s.(*pyjson.Object)
	if !ok {
		return nil, false
	}
	envelope, _ := marker.Get("!")
	parts, _ := envelope.([]pyjson.Value)
	if len(parts) < 2 {
		return nil, false
	}
	switch parts[0] {
	case "const":
		literal, ok := parts[1].(string)
		return []string{literal}, ok
	case "map_value":
		table, ok := parts[2].(*pyjson.Object)
		if !ok {
			return nil, false
		}
		for _, from := range table.Keys() {
			to, _ := table.Get(from)
			literal, ok := to.(string)
			if !ok {
				return nil, false
			}
			values = append(values, literal)
		}
		return values, true
	case "first":
		for _, arg := range parts[1:] {
			// a bare string inside a marker is a field of the record, not a literal
			if _, field := arg.(string); field {
				return nil, false
			}
			v, ok := outcomes(arg)
			if !ok {
				return nil, false
			}
			values = append(values, v...)
		}
		return values, true
	}
	return nil, false
}
