// Package carmodel is Byakugan's data model, for a program outside the engine
// that writes or reads CAR rows: the header every row carries, the CAR objects
// with their fields and actions, and the columns of the rows that are not an
// object's (a relationship, an inferred node, a content node).
//
// The model is generated. car_model.json is written from the schema in
// SSOT/model/ by `python -m SSOT.utils.generator.build`, and `make drift` fails
// if it differs. Nothing in this package names a column, an object, a field or
// an action of its own, so a program that imports it at a pinned version has
// the model of that version and cannot drift from it.
//
// It is its own module, with no dependency, so that importing it brings in
// nothing else. The engine at ../ embeds the same generated file.
package carmodel

import (
	_ "embed"
	"encoding/json"
	"sync"
)

//go:embed car_model.json
var raw []byte

type object struct {
	Name    string   `json:"name"`
	Fields  []string `json:"fields"`
	Actions []string `json:"actions"`
}

type model struct {
	Version string              `json:"version"`
	Header  []string            `json:"header"`
	Objects []object            `json:"objects"`
	Rows    map[string][]string `json:"rows"`

	byName map[string]int
}

// load decodes the embedded model once. The file is generated and this
// module's tests read it, so one that does not decode is a broken build: it
// stops here rather than hand out an empty model.
var load = sync.OnceValue(func() *model {
	m := new(model)
	if err := json.Unmarshal(raw, m); err != nil {
		panic("carmodel: the embedded model does not decode: " + err.Error())
	}
	m.byName = make(map[string]int, len(m.Objects))
	for i, o := range m.Objects {
		m.byName[o.Name] = i
	}
	return m
})

// clone returns a copy, so that no caller can change the model for another.
func clone(s []string) []string {
	if s == nil {
		return nil
	}
	return append([]string{}, s...)
}

// Version is the version of the schema the model was generated from.
func Version() string { return load().Version }

// Header returns the columns every CAR row carries, in stored order.
func Header() []string { return clone(load().Header) }

// Objects returns the names of the CAR objects, in model order.
func Objects() []string {
	m := load()
	out := make([]string, len(m.Objects))
	for i, o := range m.Objects {
		out[i] = o.Name
	}
	return out
}

// Has reports whether the model has the object.
func Has(object string) bool {
	_, ok := load().byName[object]
	return ok
}

// Fields returns the fields the object declares, in model order. It is nil for
// a name the model does not have. An object may declare a field that is also a
// header column (a process has its own guid): a store keeps one column.
func Fields(object string) []string {
	m := load()
	i, ok := m.byName[object]
	if !ok {
		return nil
	}
	return clone(m.Objects[i].Fields)
}

// Actions returns the actions a row of the object may carry, in model order.
// It is nil for a name the model does not have.
func Actions(object string) []string {
	m := load()
	i, ok := m.byName[object]
	if !ok {
		return nil
	}
	return clone(m.Objects[i].Actions)
}

// Rows returns the columns, in stored order, of the named rows that are not an
// object's: "relationships", "inferred" or "content", as in the name of the
// file they are written to. It is nil for a name the model does not have.
func Rows(name string) []string { return clone(load().Rows[name]) }
