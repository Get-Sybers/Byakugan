package authoring

import (
	_ "embed"
	"fmt"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// rawIdentity is the row-identity registry and its golden vectors, as the IR
// carries them. They are written in SSOT/model/spindle/spindle.yml.
// `python -m SSOT.utils.generator.build` holds that file to the schema and
// writes this copy, because the engine module has no YAML reader.
//
//go:embed identity.json
var rawIdentity []byte

// identitySections returns the IR's `spindle` section, which fields identify a
// row, and its `golden` one, the vectors that hold the engine to it.
func identitySections() (spindle, golden pyjson.Value, err error) {
	doc, err := pyjson.Decode(rawIdentity)
	if err != nil {
		return nil, nil, fmt.Errorf("authoring: identity.json: %w", err)
	}
	sections, ok := doc.(*pyjson.Object)
	if !ok {
		return nil, nil, fmt.Errorf("authoring: identity.json is %T, want an object", doc)
	}
	spindle, hasRules := sections.Get("spindle")
	golden, hasVectors := sections.Get("golden")
	if !hasRules || !hasVectors {
		return nil, nil, fmt.Errorf("authoring: identity.json has no spindle or no golden section")
	}
	return spindle, golden, nil
}
