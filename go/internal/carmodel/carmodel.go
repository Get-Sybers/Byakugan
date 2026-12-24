// Package carmodel is the CAR object model the engine stores rows by: the
// objects in model order, each with its fields and its actions.
//
// car_model.json is generated from the pinned CAR sources
// (`python -m byakugan.build_data_model --write-go-model`) and `make drift`
// holds it in step with them. It is the same model carmodel.load() gives the
// Python engine.
package carmodel

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"
)

//go:embed car_model.json
var raw []byte

// Object is one CAR object: its name, its fields in model order and the
// actions an event of it may carry.
type Object struct {
	Name    string   `json:"name"`
	Fields  []string `json:"fields"`
	Actions []string `json:"actions"`
}

// Model is the loaded CAR model.
type Model struct {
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

func parse(data []byte) (*Model, error) {
	var doc struct {
		Objects []Object `json:"objects"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("carmodel: %w", err)
	}
	if len(doc.Objects) == 0 {
		return nil, fmt.Errorf("carmodel: the model has no objects")
	}
	m := &Model{objects: doc.Objects, index: make(map[string]int, len(doc.Objects))}
	for i, o := range doc.Objects {
		if o.Name == "" {
			return nil, fmt.Errorf("carmodel: object %d has no name", i)
		}
		if _, dup := m.index[o.Name]; dup {
			return nil, fmt.Errorf("carmodel: object %q is listed twice", o.Name)
		}
		m.index[o.Name] = i
	}
	return m, nil
}

// Objects returns every object in model order (the caller must not mutate).
func (m *Model) Objects() []Object { return m.objects }

// Names returns the object names in model order.
func (m *Model) Names() []string {
	names := make([]string, len(m.objects))
	for i, o := range m.objects {
		names[i] = o.Name
	}
	return names
}

// Get returns the named object and whether the model has it.
func (m *Model) Get(name string) (Object, bool) {
	i, ok := m.index[name]
	if !ok {
		return Object{}, false
	}
	return m.objects[i], true
}
