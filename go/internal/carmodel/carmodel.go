// Package carmodel is the model the engine stores rows by: the row header,
// the CAR objects in model order, each with its fields and its actions, how
// the values of a column are written, the columns of the rows that are not an
// object's (a relationship, an inferred node, a content node), and the shape
// of a car.db (finished CAR from another producer). A program outside the
// engine takes the same model from the package go/carmodel, which also gives it
// what the engine has elsewhere: what a row inherits, and the names of the
// service accounts.
//
// car_model.json is generated from the schema in SSOT/model/
// (`python -m SSOT.utils.generator.build`), and `make drift` fails if it
// differs. Nothing in this module writes a header column, an object, a field
// name or a column of those rows of its own.
package carmodel

import (
	_ "embed"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

//go:embed car_model.json
var raw []byte

// Kind is what a column holds. It is one thing for each column, whatever the
// source of a row wrote.
type Kind string

// The kinds. A List is of texts.
const (
	Text    Kind = "text"
	Integer Kind = "integer"
	Boolean Kind = "boolean"
	List    Kind = "list"
)

// Object is one CAR object: its name, its fields in model order and the
// actions an event of it may carry.
type Object struct {
	Name    string
	Fields  []string
	Actions []string
	kinds   map[string]Kind
}

// Model is the loaded CAR model.
type Model struct {
	version  string
	header   []string
	objects  []Object
	index    map[string]int
	rows     map[string][]string
	carDB    CarDB
	inherits []string
	accounts map[string]string
	forms    map[string]*Form // by name
	written  map[string]*Form // by the column whose values are of it
}

// CarDB is the shape of a car.db: a table for each object, each row starting
// with Key and then Header, and the other tables, by name.
type CarDB struct {
	Key    string
	Header []string
	Tables map[string][]string
	kinds  map[string]Kind // of the process ids an event is linked by
}

var (
	loadOnce  sync.Once
	loadModel *Model
	errLoad   error
)

// Load decodes (once) the embedded model.
func Load() (*Model, error) {
	loadOnce.Do(func() {
		loadModel, errLoad = parse(raw)
	})
	return loadModel, errLoad
}

// parse reads the model with the engine's own decoder, like the IR: the
// engine module does not use encoding/json.
func parse(data []byte) (*Model, error) {
	v, err := pyjson.Decode(data)
	if err != nil {
		return nil, fmt.Errorf("carmodel: %w", err)
	}
	doc, ok := v.(*pyjson.Object)
	if !ok {
		return nil, fmt.Errorf("carmodel: the model is not an object")
	}
	listed, _ := doc.Get("objects")
	list, _ := listed.([]pyjson.Value)
	if len(list) == 0 {
		return nil, fmt.Errorf("carmodel: the model has no objects")
	}
	header, err := names(doc, "header")
	if err != nil {
		return nil, fmt.Errorf("carmodel: %w", err)
	}
	if len(header) == 0 {
		return nil, fmt.Errorf("carmodel: the model has no header")
	}
	rows, err := rowColumns(doc)
	if err != nil {
		return nil, fmt.Errorf("carmodel: %w", err)
	}
	carDB, err := carDBShape(doc)
	if err != nil {
		return nil, fmt.Errorf("carmodel: %w", err)
	}
	inherits, accounts, err := forProducers(doc)
	if err != nil {
		return nil, fmt.Errorf("carmodel: %w", err)
	}
	forms, written, err := allForms(doc)
	if err != nil {
		return nil, fmt.Errorf("carmodel: %w", err)
	}
	said, _ := doc.Get("version")
	version, _ := said.(string)
	m := &Model{version: version, header: header, index: make(map[string]int, len(list)), rows: rows, carDB: carDB,
		inherits: inherits, accounts: accounts, forms: forms, written: written}
	for i, ov := range list {
		o, ok := ov.(*pyjson.Object)
		if !ok {
			return nil, fmt.Errorf("carmodel: object %d is not an object", i)
		}
		named, _ := o.Get("name")
		name, _ := named.(string)
		if name == "" {
			return nil, fmt.Errorf("carmodel: object %d has no name", i)
		}
		if _, dup := m.index[name]; dup {
			return nil, fmt.Errorf("carmodel: object %q is listed twice", name)
		}
		fields, err := names(o, "fields")
		if err != nil {
			return nil, fmt.Errorf("carmodel: object %q: %w", name, err)
		}
		actions, err := names(o, "actions")
		if err != nil {
			return nil, fmt.Errorf("carmodel: object %q: %w", name, err)
		}
		listed, err := listedKinds(o, fields)
		if err != nil {
			return nil, fmt.Errorf("carmodel: object %q: %w", name, err)
		}
		kinds := maps.Clone(carDB.kinds)
		for _, column := range slices.Concat(header, fields) {
			if column != native {
				kinds[column] = Text
			}
		}
		maps.Copy(kinds, listed)
		m.objects = append(m.objects, Object{Name: name, Fields: fields, Actions: actions, kinds: kinds})
		m.index[name] = i
	}
	return m, nil
}

// native is the one column that is not of a kind: the source's own record.
const native = "native"

// listedKinds is the kinds o lists: those of its columns that are not text.
func listedKinds(o *pyjson.Object, columns []string) (map[string]Kind, error) {
	v, _ := o.Get("kinds")
	listed, ok := v.(*pyjson.Object)
	if !ok {
		return nil, fmt.Errorf("it does not say which of its columns are not text")
	}
	kinds := make(map[string]Kind, listed.Len())
	for _, column := range listed.Keys() {
		v, _ := listed.Get(column)
		s, _ := v.(string)
		kind := Kind(s)
		if !slices.Contains(columns, column) || (kind != Integer && kind != Boolean && kind != List) {
			return nil, fmt.Errorf("kinds: %s is %q", column, s)
		}
		kinds[column] = kind
	}
	return kinds, nil
}

// rowColumns reads the columns of each kind of row that is not an object's,
// by the name in its file's name.
func rowColumns(doc *pyjson.Object) (map[string][]string, error) {
	listed, _ := doc.Get("rows")
	byName, ok := listed.(*pyjson.Object)
	if !ok || byName.Len() == 0 {
		return nil, fmt.Errorf("the model has no rows")
	}
	return columnsByName("rows", byName)
}

// carDBShape reads the shape of a car.db.
func carDBShape(doc *pyjson.Object) (CarDB, error) {
	listed, _ := doc.Get("car_db")
	o, ok := listed.(*pyjson.Object)
	if !ok {
		return CarDB{}, fmt.Errorf("the model has no car_db")
	}
	keyed, _ := o.Get("key")
	key, _ := keyed.(string)
	header, err := names(o, "header")
	if err != nil {
		return CarDB{}, fmt.Errorf("car_db: %w", err)
	}
	if key == "" || len(header) == 0 {
		return CarDB{}, fmt.Errorf("car_db: a row has a key and a header")
	}
	var tables map[string][]string
	if listed, ok := o.Get("tables"); ok {
		byName, ok := listed.(*pyjson.Object)
		if !ok {
			return CarDB{}, fmt.Errorf("car_db: tables is not an object")
		}
		if tables, err = columnsByName("car_db tables", byName); err != nil {
			return CarDB{}, err
		}
	}
	kinds, err := listedKinds(o, header)
	if err != nil {
		return CarDB{}, fmt.Errorf("car_db: %w", err)
	}
	return CarDB{Key: key, Header: header, Tables: tables, kinds: kinds}, nil
}

// forProducers reads what the model says for a program that makes rows itself:
// what a row takes from the process it is linked to, and the name of each
// service account, by its SID.
func forProducers(doc *pyjson.Object) ([]string, map[string]string, error) {
	listed, _ := doc.Get("inherits")
	from, ok := listed.(*pyjson.Object)
	if !ok {
		return nil, nil, fmt.Errorf("the model does not say what a row inherits")
	}
	inherits, err := names(from, "from_owning_process")
	if err != nil {
		return nil, nil, fmt.Errorf("inherits: %w", err)
	}
	listed, _ = doc.Get("service_accounts")
	named, ok := listed.(*pyjson.Object)
	if !ok {
		return nil, nil, fmt.Errorf("the model has no service accounts")
	}
	accounts := make(map[string]string, named.Len())
	for _, sid := range named.Keys() {
		v, _ := named.Get(sid)
		name, ok := v.(string)
		if !ok {
			return nil, nil, fmt.Errorf("service_accounts: %s has no name", sid)
		}
		accounts[sid] = name
	}
	return inherits, accounts, nil
}

// columnsByName reads an object of column lists; what says of what, in an error.
func columnsByName(what string, byName *pyjson.Object) (map[string][]string, error) {
	out := make(map[string][]string, byName.Len())
	for _, name := range byName.Keys() {
		columns, err := names(byName, name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		if len(columns) == 0 {
			return nil, fmt.Errorf("%s: %s has no columns", what, name)
		}
		out[name] = columns
	}
	return out, nil
}

// names returns the list of strings under key; an absent key is an empty list.
func names(o *pyjson.Object, key string) ([]string, error) {
	v, ok := o.Get(key)
	if !ok || v == nil {
		return nil, nil
	}
	list, ok := v.([]pyjson.Value)
	if !ok {
		return nil, fmt.Errorf("%s is not a list", key)
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] is not a string", key, i)
		}
		out[i] = s
	}
	return out, nil
}

// Version returns the version of the schema the model was generated from.
func (m *Model) Version() string { return m.version }

// InheritedFromOwner returns the columns a row takes from the process it is
// linked to (the caller must not mutate). The engine itself goes by the rules
// (internal/rules), which this list is generated from.
func (m *Model) InheritedFromOwner() []string { return m.inherits }

// ServiceAccounts returns the name a row has for each account that Windows
// runs its own services under, by SID (the caller must not mutate).
func (m *Model) ServiceAccounts() map[string]string { return m.accounts }

// Header returns the columns every row carries, in stored order (the caller
// must not mutate).
func (m *Model) Header() []string { return m.header }

// InHeader reports whether name is a header column.
func (m *Model) InHeader(name string) bool {
	for _, h := range m.header {
		if h == name {
			return true
		}
	}
	return false
}

// Rows returns the columns, in stored order, of the named rows that are not
// an object's: "relationships", "inferred" or "content", as in the name of the
// file they are written to. It is nil for a name the model does not have (the
// caller must not mutate).
func (m *Model) Rows(name string) []string { return m.rows[name] }

// CarDB returns the shape of a car.db (the caller must not mutate).
func (m *Model) CarDB() CarDB { return m.carDB }

// Objects returns every object in model order (the caller must not mutate).
func (m *Model) Objects() []Object { return m.objects }

// Names returns the object names in model order.
func (m *Model) Names() []string {
	out := make([]string, len(m.objects))
	for i, o := range m.objects {
		out[i] = o.Name
	}
	return out
}

// Kinds returns the kind of each column of a row of the named object, the
// header's columns among them, and of the process ids an event is linked by: a
// car.db hands those over, a map gives an event the same, and no row stores
// them. `native` has none: it holds the source's own record as it is. The map is
// nil for a name the model does not have (the caller must not mutate).
func (m *Model) Kinds(object string) map[string]Kind {
	o, _ := m.Get(object)
	return o.kinds
}

// Get returns the named object and whether the model has it.
func (m *Model) Get(name string) (Object, bool) {
	i, ok := m.index[name]
	if !ok {
		return Object{}, false
	}
	return m.objects[i], true
}
