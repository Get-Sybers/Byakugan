package pipeline

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// source_manifests.json is each source's manifest as the YAML document the
// Python pipeline writes for it, and the problems its model check reports. A
// manifest says how a source's rows were derived: the tool, the parser, and
// for each object and action the fields a map fills. It depends only on the
// maps, so `python -m SSOT.utils.generator.gen_sources --write-go` renders it when they
// change and `make drift` holds it in step: the engine has no YAML writer.
//
//go:embed source_manifests.json
var rawManifests []byte

type manifests struct {
	docs     map[string]string
	problems []string
}

var (
	manifestsOnce sync.Once
	manifestSet   *manifests
	errManifests  error
)

func loadManifests() (*manifests, error) {
	manifestsOnce.Do(func() { manifestSet, errManifests = readManifests() })
	return manifestSet, errManifests
}

func readManifests() (*manifests, error) {
	v, err := pyjson.Decode(rawManifests)
	if err != nil {
		return nil, fmt.Errorf("pipeline: source_manifests.json: %w", err)
	}
	doc, _ := v.(*pyjson.Object)
	if doc == nil {
		return nil, errors.New("pipeline: source_manifests.json is not an object")
	}
	held, _ := doc.Get("manifests")
	docs, _ := held.(*pyjson.Object)
	if docs == nil {
		return nil, errors.New("pipeline: source_manifests.json has no manifests")
	}
	m := &manifests{docs: map[string]string{}}
	for _, id := range docs.Keys() {
		text, _ := docs.Get(id)
		var ok bool
		if m.docs[id], ok = text.(string); !ok {
			return nil, fmt.Errorf("pipeline: the manifest of %s is not text", id)
		}
	}
	listed, _ := doc.Get("problems")
	problems, ok := strs(listed)
	if !ok {
		return nil, errors.New("pipeline: source_manifests.json has no problems list")
	}
	m.problems = problems
	return m, nil
}

// SourcesFile is the file a build writes its sources' manifests to.
const SourcesFile = "sources.yaml"

// writeManifests writes, as sources.yaml under outDir, the manifests of the
// sources that contributed to a build, and returns their ids and what the
// model check holds against them. used is the maps the build ran, and the
// memory passthrough's label, in the order they were first used. It is
// pipeline._write_source_manifests.
func writeManifests(outDir string, used []string) (ids, problems []string, err error) {
	m, err := loadManifests()
	if err != nil {
		return nil, nil, err
	}
	ids, problems = []string{}, []string{}
	var text strings.Builder
	for _, key := range used {
		if strings.HasPrefix(key, "memory") {
			key = "memory"
		}
		doc, known := m.docs[key]
		if !known {
			continue
		}
		if len(ids) > 0 {
			text.WriteString("---\n")
		}
		text.WriteString(doc)
		ids = append(ids, key)
	}
	if err := os.WriteFile(join(outDir, SourcesFile), []byte(text.String()), 0o666); err != nil {
		return nil, nil, fmt.Errorf("pipeline: %w", err)
	}
	for _, p := range m.problems {
		for _, id := range ids {
			if strings.HasPrefix(p, id+":") {
				problems = append(problems, p)
				break
			}
		}
	}
	return ids, problems, nil
}
