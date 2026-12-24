package pipeline

import (
	"bytes"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/derive"
	"github.com/Get-Sybers/Byakugan/go/internal/enrich"
	"github.com/Get-Sybers/Byakugan/go/internal/parse"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/split"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
	"github.com/Get-Sybers/Byakugan/go/internal/superset"
)

// Options are what a caller may say about the source it has built.
type Options struct {
	// Artefacts are the maps to run every file of the source through. With
	// none, each file is routed by its name.
	Artefacts []string
	// Host is the source_host of a row whose map derives none: nil for none,
	// or a string.
	Host pyjson.Value
	// Derive adds the derived pass: links on a shared identity, inferred
	// nodes and content nodes.
	Derive bool
}

// AnamnesisBinEnv names the car.db reader to run, where it is not beside this
// binary or on PATH.
const AnamnesisBinEnv = "BYAKUGAN_ANAMNESIS_BIN"

const anamnesisBin = "byakugan-anamnesis"

func executable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

// anamnesisBinary finds the car.db reader: $BYAKUGAN_ANAMNESIS_BIN, else the
// one beside this binary, else one on PATH. It is another module's binary,
// because it needs SQLite and this module has no dependencies.
func anamnesisBinary() (string, error) {
	if env := os.Getenv(AnamnesisBinEnv); env != "" {
		if executable(env) {
			return env, nil
		}
		return "", fmt.Errorf("%s=%q is not an executable file: build the reader with make -C go/anamnesis build, "+
			"or unset %s to use the one beside this binary or on PATH", AnamnesisBinEnv, env, AnamnesisBinEnv)
	}
	if self, err := os.Executable(); err == nil {
		if beside := filepath.Join(filepath.Dir(self), anamnesisBin); executable(beside) {
			return beside, nil
		}
	}
	if found, err := exec.LookPath(anamnesisBin); err == nil {
		return found, nil
	}
	return "", fmt.Errorf("%s (the car.db reader) not found: a memory image is read by it. Build it with "+
		"make -C go/anamnesis build, or set %s to an existing binary", anamnesisBin, AnamnesisBinEnv)
}

// memoryImage is the events of an Anamnesis car.db, which is finished CAR
// already: they are read, not mapped.
func memoryImage(carDB string) ([]*pyjson.Object, error) {
	bin, err := anamnesisBinary()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd := exec.Command(bin, "--in", carDB)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s --in %s: %w: %s", anamnesisBin, carDB, err, strings.TrimSpace(stderr.String()))
	}
	events := []*pyjson.Object{}
	for n, line := range bytes.Split(out, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		v, err := pyjson.Decode(line)
		ev, isObject := v.(*pyjson.Object)
		if err != nil || !isObject {
			return nil, fmt.Errorf("%s --in %s: line %d is not an event", anamnesisBin, carDB, n+1)
		}
		events = append(events, ev)
	}
	return events, nil
}

// collector gathers a source's events as its files are parsed, and the maps
// that were run, in the order each was first used.
type collector struct {
	host   pyjson.Value
	events []*pyjson.Object
	used   []string
}

func (c *collector) use(key string) {
	if !contains(c.used, key) {
		c.used = append(c.used, key)
	}
}

// consume parses one file with every map it is routed to. The file is read
// once: the maps are run over each record in turn. Two route keys are not
// maps but adapters: a jump-list record is flattened into its entries, and a
// Plaso winevt table is reshaped and run through every event-log map.
func (c *collector) consume(keys []string, path string) error {
	var maps []string
	for _, k := range keys {
		if k != "" {
			maps = append(maps, k)
		}
	}
	if len(maps) == 0 {
		return nil
	}
	for _, k := range maps {
		c.use(k)
	}
	adapter := parse.None
	switch {
	case len(maps) == 1 && maps[0] == "jlecmd_dest":
		adapter = parse.Jlecmd
	case len(maps) == 1 && maps[0] == "l2t_winevt":
		adapter = parse.Winevt
		family, err := EvtxMaps()
		if err != nil {
			return err
		}
		for _, k := range family {
			c.use(k)
		}
	}
	host, _ := c.host.(string)
	err := parse.File(path, maps, adapter, host, func(ev *pyjson.Object) error {
		// The Python pipeline reads each event from the parser as JSON, so
		// no two of its events share anything. Here they could share what
		// the record they came from holds.
		ev = pyjson.Clone(ev).(*pyjson.Object)
		if sh, _ := ev.Get("source_host"); !record.Truthy(sh) {
			ev.Set("source_host", c.host)
		}
		c.events = append(c.events, ev)
		return nil
	})
	if err != nil {
		return fmt.Errorf("pipeline: %s: %w", path, err)
	}
	return nil
}

// split parses a raw log2timeline container: it holds the output of many
// parsers, so it is split into one table for each, as the maps expect, and
// each table is routed by its name. The tables are written under the output
// directory, which is on disk: a large container overflows a memory-backed
// temporary directory.
func (c *collector) split(path, outDir string) (err error) {
	tmp, err := os.MkdirTemp(outDir, ".car_l2t_")
	if err != nil {
		return fmt.Errorf("pipeline: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	fh, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("pipeline: %w", err)
	}
	_ = fh.Close()
	base := filepath.Base(path)
	res, err := split.SplitL2t(path, base, tmp, base)
	if err != nil {
		return fmt.Errorf("pipeline: %s: %w", path, err)
	}
	for _, table := range res.Tables {
		keys, err := Route(table.Path)
		if err == nil {
			err = c.consume(keys, table.Path)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// collect is the events of one source, before enrichment, and what was used
// to make them.
func collect(inPath, outDir string, opts Options) ([]*pyjson.Object, []string, error) {
	if basename(strings.TrimRight(inPath, "/")) == "car.db" {
		events, err := memoryImage(inPath)
		return events, []string{"memory (passthrough)"}, err
	}
	c := &collector{host: opts.Host, events: []*pyjson.Object{}, used: []string{}}
	for _, file := range SourceFiles(inPath) {
		if len(opts.Artefacts) > 0 {
			if err := c.consume(opts.Artefacts, file); err != nil {
				return nil, nil, err
			}
			continue
		}
		raw, err := IsRawL2T(file)
		if err != nil {
			return nil, nil, err
		}
		if raw {
			err = c.split(file, outDir)
		} else {
			var keys []string
			if keys, err = Route(file); err == nil {
				err = c.consume(keys, file)
			}
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return c.events, c.used, nil
}

func texts(list []string) []pyjson.Value {
	out := make([]pyjson.Value, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func rowCounts(counts []store.Count) (*pyjson.Object, int) {
	out, total := pyjson.NewObject(), 0
	for _, c := range counts {
		out.Set(c.Object, big.NewInt(int64(c.Rows)))
		total += c.Rows
	}
	return out, total
}

// ProcessFile builds one source into outDir and returns what it did: the
// source's files are parsed by the maps they are routed to (or a car.db is
// read), the events are enriched against each other and no others, and the
// tree is written: a car_<object>.jsonl for each object that has rows, the
// manifests of the sources that contributed, and the relationships between
// the rows. Nothing but that tree is written. It is pipeline.process_file.
func ProcessFile(inPath, outDir string, opts Options) (*pyjson.Object, error) {
	if err := os.MkdirAll(outDir, 0o777); err != nil {
		return nil, fmt.Errorf("pipeline: %w", err)
	}
	events, used, err := collect(inPath, outDir, opts)
	if err != nil {
		return nil, err
	}
	if events, err = enrich.Enrich(events); err != nil {
		return nil, err
	}
	rows, err := store.New()
	if err != nil {
		return nil, err
	}
	if _, err := rows.InsertEvents(events); err != nil {
		return nil, err
	}
	objects, total := rowCounts(rows.Counts())
	written, err := rows.ExportJSONL(outDir)
	if err != nil {
		return nil, err
	}
	exported, _ := rowCounts(written)
	ids, issues, err := writeManifests(outDir, used)
	if err != nil {
		return nil, err
	}
	edges, err := superset.BuildFromEvents(outDir, events)
	if err != nil {
		return nil, err
	}
	declared, _ := edges.Counts().Get("relationships")

	result := pyjson.NewObject()
	result.Set("input", inPath)
	result.Set("artefacts", texts(used))
	result.Set("events", big.NewInt(int64(total)))
	result.Set("objects", objects)
	result.Set("exported", exported)
	result.Set("car_dir", outDir)
	result.Set("sources", texts(ids))
	result.Set("source_manifests", join(outDir, SourcesFile))
	result.Set("source_issues", texts(issues))
	result.Set("relationships", declared)
	result.Set("relationships_exported", declared)
	if !opts.Derive {
		return result, nil
	}
	summary, err := derive.Derive(events, edges, outDir)
	if err != nil {
		return nil, err
	}
	for _, key := range summary.Keys() {
		v, _ := summary.Get(key)
		result.Set(key, v)
	}
	return result, nil
}

// Built reports whether dir holds a finished build: the relationships file is
// written last of the files every build writes, even when it is empty.
func Built(dir string) bool {
	st, err := os.Stat(join(dir, superset.RelationshipsFile))
	return err == nil && st.Mode().IsRegular()
}

// RunBatch builds every source under a processed tree into
// <outRoot>/<source name>, one after another, and returns one result for
// each. A source that is built already is passed over unless force is set,
// and a source that fails does not stop the rest: its result holds the
// error. opts.Derive applies to every source; each has its own host. It is
// pipeline.run_batch, without the STIX step, which is Python.
func RunBatch(processedDir, outRoot string, force bool, opts Options) ([]*pyjson.Object, error) {
	sources, err := DiscoverSources(processedDir)
	if err != nil {
		return nil, err
	}
	results := []*pyjson.Object{}
	for _, src := range sources {
		dst := join(outRoot, src.Name)
		result := pyjson.NewObject()
		switch {
		case !force && Built(dst):
			result.Set("source", src.Name)
			result.Set("skipped", "exists")
		default:
			built, err := ProcessFile(src.Path, dst, Options{Host: src.Host, Derive: opts.Derive})
			if err != nil {
				result.Set("source", src.Name)
				result.Set("error", err.Error())
				break
			}
			result = built
			result.Set("source", src.Name)
		}
		results = append(results, result)
	}
	return results, nil
}

// Failed reports whether a batch result is that of a source that failed.
func Failed(result *pyjson.Object) bool {
	_, failed := result.Get("error")
	return failed
}
