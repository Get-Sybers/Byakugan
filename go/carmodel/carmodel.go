// Package carmodel is Byakugan's data model, for a program outside the engine
// that writes or reads CAR rows: the header every row carries, the CAR objects
// with their fields and actions, the columns of the rows that are not an
// object's (a relationship, an inferred node, a content node), the shape of a
// car.db, the SQLite file in which another producer hands over finished CAR,
// what a row takes from the process it is linked to, and the names of the
// accounts Windows runs its own services under.
//
// The model is generated. car_model.json is written from the schema in
// SSOT/model/ by `python -m SSOT.utils.generator.build`, and `make drift` fails
// if it differs. Nothing in this package names a column, an object, a field or
// an action of its own, so a program that imports it at a pinned version has
// the model of that version and cannot drift from it.
//
// types.go has the same classes as Go types, for a program that handles rows: a
// struct for each, and constants for each closed set of values. A column holds
// one kind of value, whatever the source of a row wrote: a process id is a
// number, and an address, which can be too large for one, is a text.
//
// It is its own module, with no dependency, so that importing it brings in
// nothing else. The engine at ../ embeds the same generated file.
package carmodel

import (
	_ "embed"
	"encoding/json"
	"maps"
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
	CarDB   struct {
		Key    string              `json:"key"`
		Header []string            `json:"header"`
		Tables map[string][]string `json:"tables"`
	} `json:"car_db"`
	Inherits struct {
		FromOwner []string `json:"from_owning_process"`
	} `json:"inherits"`
	ServiceAccounts map[string]string `json:"service_accounts"`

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

// InheritedFromOwner returns the columns a row takes from the process it is
// linked to, where its object has them and they are empty
// (SSOT/model/relationships/relationships.yml). A producer that links rows
// itself fills them by the same list as the engine.
func InheritedFromOwner() []string { return clone(load().Inherits.FromOwner) }

// ServiceAccounts returns the accounts that Windows runs its own services under,
// S-1-5-18 and its like: the name that a row's `user` has for each, by its SID
// (SSOT/model/spindle/accounts.yml).
func ServiceAccounts() map[string]string { return maps.Clone(load().ServiceAccounts) }

// CarDBKey returns the key of a row in an object's table of a car.db. It is
// SQLite's own number for the row, not a value of the event.
func CarDBKey() string { return load().CarDB.Key }

// CarDBHeader returns the columns every object's table of a car.db has after
// the key and before the object's own fields, in stored order. A table does not
// repeat a field the header already has.
func CarDBHeader() []string { return clone(load().CarDB.Header) }

// CarDBTable returns the columns, in stored order, of the named table of a
// car.db that is not an object's: "image_context". It is nil for a name the
// model does not have.
func CarDBTable(name string) []string { return clone(load().CarDB.Tables[name]) }
