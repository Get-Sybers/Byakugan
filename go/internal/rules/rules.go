// Package rules is the relationship and inheritance rules the engine applies:
// what folds, what a row inherits, which accounts are well known. They are
// data, declared in SSOT/model/relationships/relationships.yml.
//
// relationships.json is that file as JSON, written by
// `python SSOT/utils/generator/go_inputs.py` and held in step by `make drift`:
// the engine module has no YAML reader.
package rules

import (
	_ "embed"
	"fmt"
	"sync"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

//go:embed relationships.json
var raw []byte

var (
	loadOnce sync.Once
	loadDoc  *pyjson.Object
	errLoad  error
)

// Load decodes (once) the embedded rules.
func Load() (*pyjson.Object, error) {
	loadOnce.Do(func() {
		v, err := pyjson.Decode(raw)
		if err != nil {
			errLoad = fmt.Errorf("rules: %w", err)
			return
		}
		doc, ok := v.(*pyjson.Object)
		if !ok {
			errLoad = fmt.Errorf("rules: the document is not an object")
			return
		}
		loadDoc = doc
	})
	return loadDoc, errLoad
}

// Get walks path through nested objects and returns what it finds, or nil
// where a step is absent or is not an object.
func Get(v pyjson.Value, path ...string) pyjson.Value {
	for _, key := range path {
		o, ok := v.(*pyjson.Object)
		if !ok {
			return nil
		}
		v, _ = o.Get(key)
	}
	return v
}

// Strings returns the list of strings at path, or an error naming the path
// when it is absent or holds anything else.
func Strings(doc *pyjson.Object, path ...string) ([]string, error) {
	list, ok := Get(doc, path...).([]pyjson.Value)
	if !ok {
		return nil, fmt.Errorf("rules: %v is not a list", path)
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("rules: %v[%d] is not a string", path, i)
		}
		out[i] = s
	}
	return out, nil
}
