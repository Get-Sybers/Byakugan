package authoring

import (
	_ "embed"
	"fmt"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// rawIdentity is the sections of the IR that are the model's: `spindle`, which
// fields identify a row, `golden`, the vectors that hold the engine to it, and
// `canon_user`, the accounts every Windows has. They are written in
// SSOT/model/spindle/. `python -m SSOT.utils.generator.build` holds the files
// there to the schema and writes this copy, because the engine module has no
// YAML reader.
//
//go:embed identity.json
var rawIdentity []byte

// identitySections returns those sections, by name.
func identitySections() (*pyjson.Object, error) {
	doc, err := pyjson.Decode(rawIdentity)
	if err != nil {
		return nil, fmt.Errorf("authoring: identity.json: %w", err)
	}
	sections, ok := doc.(*pyjson.Object)
	if !ok {
		return nil, fmt.Errorf("authoring: identity.json is %T, want an object", doc)
	}
	return sections, nil
}

// setIdentity puts one of the sections into the IR.
func setIdentity(doc, sections *pyjson.Object, name string) error {
	section, ok := sections.Get(name)
	if !ok {
		return fmt.Errorf("authoring: identity.json has no %s section", name)
	}
	doc.Set(name, section)
	return nil
}
