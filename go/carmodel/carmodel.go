package carmodel

import (
	"maps"
	"slices"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
)

// model is the embedded model. It is generated, so one that does not decode is
// a broken build: it stops here rather than hand out an empty model.
func model() *carmodel.Model {
	m, err := carmodel.Load()
	if err != nil {
		panic(err.Error())
	}
	return m
}

// Version is the version of the schema the model was generated from.
func Version() string { return model().Version() }

// Header returns the columns every CAR row carries, in stored order.
func Header() []string { return slices.Clone(model().Header()) }

// Objects returns the names of the CAR objects, in model order.
func Objects() []string { return model().Names() }

// Has reports whether the model has the object.
func Has(object string) bool {
	_, ok := model().Get(object)
	return ok
}

// Fields returns the fields the object declares, in model order, or nil for a name the
// model does not have. One may be a header column too (a process has its own guid).
func Fields(object string) []string {
	o, _ := model().Get(object)
	return slices.Clone(o.Fields)
}

// Actions returns the actions a row of the object may carry, in model order, or nil.
func Actions(object string) []string {
	o, _ := model().Get(object)
	return slices.Clone(o.Actions)
}

// Written returns a value as a row has it in a column: a hash in small letters, HKLM for
// HKEY_LOCAL_MACHINE. ok is false for a value that the column cannot hold however it is
// read. A column whose values have no form of their own holds any text as it is.
func Written(column, value string) (written string, ok bool) {
	form := model().FormOf(column)
	if form == nil {
		return value, true
	}
	return form.Written(value)
}

// Rows returns the columns, in stored order, of the rows that are not an object's, by the
// name in their file's name: "relationships", "inferred" or "content". Nil for another.
func Rows(name string) []string { return slices.Clone(model().Rows(name)) }

// InheritedFromOwner returns the columns a row takes from the process it is linked to,
// where its object has them and they are empty.
func InheritedFromOwner() []string { return slices.Clone(model().InheritedFromOwner()) }

// ServiceAccounts returns what a row's `user` is called for each account that Windows
// runs its own services under, by SID (S-1-5-18 and its like).
func ServiceAccounts() map[string]string { return maps.Clone(model().ServiceAccounts()) }

// CarDBKey returns the key of a row in an object's table of a car.db: SQLite's number for it.
func CarDBKey() string { return model().CarDB().Key }

// CarDBHeader returns the columns every object's table of a car.db has after the key and
// before the object's own fields, in stored order. A table repeats none of them.
func CarDBHeader() []string { return slices.Clone(model().CarDB().Header) }

// CarDBTable returns the columns, in stored order, of a table of a car.db that is not an
// object's ("image_context"), or nil for a name the model does not have.
func CarDBTable(name string) []string { return slices.Clone(model().CarDB().Tables[name]) }
