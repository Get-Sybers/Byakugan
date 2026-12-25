// Package rules is the relationship and inheritance rules the engine applies.
// They are data, declared in two files under SSOT/model/relationships/:
//
//   - relationships.yml: what folds, what a row inherits, which accounts are
//     well known, and the derived links;
//   - cascade_relationships.yml: the verb each declared edge takes, and the
//     properties an edge carries.
//
// The schema says what a rule is made of (rules.yaml, in the same folder), and
// `python -m SSOT.utils.generator.build` holds both files to it. It also writes
// the .json files here, which are the two as JSON: the engine module has no YAML
// reader. `make drift` holds them in step.
package rules

import (
	_ "embed"
	"fmt"
	"sync"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

//go:embed relationships.json
var rawRelationships []byte

//go:embed cascade_relationships.json
var rawCascade []byte

// document is one embedded rule file, decoded on first use.
type document struct {
	name string
	raw  []byte
	once sync.Once
	doc  *pyjson.Object
	err  error
}

func (d *document) load() (*pyjson.Object, error) {
	d.once.Do(func() {
		v, err := pyjson.Decode(d.raw)
		if err != nil {
			d.err = fmt.Errorf("rules: %s: %w", d.name, err)
			return
		}
		doc, ok := v.(*pyjson.Object)
		if !ok {
			d.err = fmt.Errorf("rules: %s is not an object", d.name)
			return
		}
		d.doc = doc
	})
	return d.doc, d.err
}

var (
	relationships = &document{name: "relationships.json", raw: rawRelationships}
	cascade       = &document{name: "cascade_relationships.json", raw: rawCascade}
)

// Load decodes (once) the embedded relationships.yml.
func Load() (*pyjson.Object, error) { return relationships.load() }

// Cascade decodes (once) the embedded cascade_relationships.yml.
func Cascade() (*pyjson.Object, error) { return cascade.load() }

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
