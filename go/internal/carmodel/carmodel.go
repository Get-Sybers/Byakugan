// Package carmodel is the CAR object model the engine stores rows by: the row
// header, and the objects in model order, each with its fields and its
// actions.
//
// car_model.json is generated from the schema in SSOT/model/
// (`python -m SSOT.utils.generator.build`), and `make drift` fails if it
// differs. Nothing in this module writes a header column, an object or a
// field name of its own.
package carmodel

import (
	_ "embed"
	"fmt"
	"sync"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

//go:embed car_model.json
var raw []byte

// Object is one CAR object: its name, its fields in model order and the
// actions an event of it may carry.
type Object struct {
	Name    string
	Fields  []string
	Actions []string
}

// Model is the loaded CAR model.
type Model struct {
	header  []string
	objects []Object
	index   map[string]int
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
	m := &Model{header: header, index: make(map[string]int, len(list))}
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
		m.objects = append(m.objects, Object{Name: name, Fields: fields, Actions: actions})
		m.index[name] = i
	}
	return m, nil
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

// Get returns the named object and whether the model has it.
func (m *Model) Get(name string) (Object, bool) {
	i, ok := m.index[name]
	if !ok {
		return Object{}, false
	}
	return m.objects[i], true
}
