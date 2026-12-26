package authoring

import (
	_ "embed"
	"fmt"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// The sections of the IR that the model has: `python -m SSOT.utils.generator.build`
// holds its files to the schema and writes these copies, because the engine
// module has no YAML reader.
var (
	// rawIdentity is which fields identify a row, the recorded guids, and the
	// names of the well-known accounts (SSOT/model/spindle/spindle.yml and
	// accounts.yml).
	//
	//go:embed identity.json
	rawIdentity []byte
	// rawParsers is which maps read a file, by what is in its name, and the maps
	// for event logs (SSOT/model/schema/profiles.yml). A file with no map is
	// known, and its rows stay as they are. The longest name comes first, so the
	// first one that a file's name has in it is the right one.
	//
	//go:embed parsers.json
	rawParsers []byte
)

// modelFile is one of those files, read.
type modelFile struct {
	name     string
	sections *pyjson.Object
}

func readModelFile(name string, raw []byte) (*modelFile, error) {
	doc, err := pyjson.Decode(raw)
	if err != nil {
		return nil, fmt.Errorf("authoring: %s: %w", name, err)
	}
	sections, ok := doc.(*pyjson.Object)
	if !ok {
		return nil, fmt.Errorf("authoring: %s is %T, want an object", name, doc)
	}
	return &modelFile{name, sections}, nil
}

// section is one section of the file.
func (f *modelFile) section(name string) (pyjson.Value, error) {
	section, ok := f.sections.Get(name)
	if !ok {
		return nil, fmt.Errorf("authoring: %s has no %s section", f.name, name)
	}
	return section, nil
}

// addTo puts sections of the file into the IR, under their names.
func (f *modelFile) addTo(ir *pyjson.Object, names ...string) error {
	for _, name := range names {
		section, err := f.section(name)
		if err != nil {
			return err
		}
		ir.Set(name, section)
	}
	return nil
}
