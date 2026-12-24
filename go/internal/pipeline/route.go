// Package pipeline is how the engine finds its inputs and what it does with
// each one, the Go port of byakugan/pipeline.py: which maps a file is routed
// to, which files make one source, and which sources a processed tree holds.
//
// One source is built on its own: its rows are enriched only against each
// other, so no source ever depends on another being present.
//
// The vectors under testdata/ were recorded from the Python module, and the
// port gives the same answers in the same order.
package pipeline

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/Get-Sybers/Byakugan/go/internal/ir"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/readers"
)

// The paths are POSIX paths, joined and split as Python's os.path does on the
// systems the engine runs on.

// join is os.path.join(a, b).
func join(a, b string) string {
	switch {
	case strings.HasPrefix(b, "/"):
		return b
	case a == "" || strings.HasSuffix(a, "/"):
		return a + b
	}
	return a + "/" + b
}

// basename is os.path.basename: what follows the last slash, which is nothing
// for a path that ends in one.
func basename(path string) string {
	return path[strings.LastIndexByte(path, '/')+1:]
}

// dirname is os.path.dirname: what precedes the last slash, without the
// slashes that end it unless it is nothing but slashes.
func dirname(path string) string {
	head := path[:strings.LastIndexByte(path, '/')+1]
	if trimmed := strings.TrimRight(head, "/"); trimmed != "" {
		return trimmed
	}
	return head
}

// A route sends the files whose name holds pattern to the maps named by keys.
// A pattern routed to no map is a file the engine knows and leaves unmapped.
type route struct {
	pattern string
	keys    []string
}

// goTools are the GoDFIR-toolz tools: each has an output directory of its
// name and a <tool>.jsonl route.
var goTools = map[string]bool{
	"gore": true, "gojle": true, "gole": true, "goamcache": true, "goappcompat": true, "gosbe": true,
	"gorb": true, "gomft": true, "goese": true, "goprefetch": true, "gowxt": true,
}

type tables struct {
	routes   []route
	evtxMaps []string
	subtools map[string]bool // the directory names of the flat lane layout
}

var (
	loadOnce sync.Once
	loaded   *tables
	errLoad  error
)

// load reads (once) the routing tables from the embedded IR, where they are
// authored beside the maps they route to.
func load() (*tables, error) {
	loadOnce.Do(func() { loaded, errLoad = readTables() })
	return loaded, errLoad
}

func strs(v pyjson.Value) ([]string, bool) {
	list, ok := v.([]pyjson.Value)
	if !ok {
		return nil, false
	}
	out := make([]string, len(list))
	for i, item := range list {
		if out[i], ok = item.(string); !ok {
			return nil, false
		}
	}
	return out, true
}

func readTables() (*tables, error) {
	doc, err := ir.Load()
	if err != nil {
		return nil, err
	}
	t := &tables{subtools: map[string]bool{}}
	list, _ := doc.Get("routes")
	entries, ok := list.([]pyjson.Value)
	if !ok {
		return nil, errors.New("pipeline: the IR has no routes")
	}
	for i, entry := range entries {
		pair, _ := entry.([]pyjson.Value)
		if len(pair) != 2 {
			return nil, fmt.Errorf("pipeline: route %d is not a pattern and its maps", i)
		}
		pattern, isText := pair[0].(string)
		keys, isList := strs(pair[1])
		if !isText || !isList {
			return nil, fmt.Errorf("pipeline: route %d is not a pattern and its maps", i)
		}
		t.routes = append(t.routes, route{pattern, keys})
		if name, isTool := strings.CutSuffix(pattern, ".jsonl"); isTool {
			t.subtools[name] = true
		}
	}
	maps, _ := doc.Get("evtx_maps")
	if t.evtxMaps, ok = strs(maps); !ok {
		return nil, errors.New("pipeline: the IR has no evtx_maps")
	}
	return t, nil
}

// EvtxMaps returns the map family every event-log file is routed to: the
// maps decide by channel and event id which rows are theirs.
func EvtxMaps() ([]string, error) {
	t, err := load()
	if err != nil {
		return nil, err
	}
	return t.evtxMaps, nil
}

func (t *tables) match(name string) ([]string, bool) {
	for _, r := range t.routes {
		if strings.Contains(name, r.pattern) {
			return r.keys, true
		}
	}
	return nil, false
}

// Route returns the maps a file is routed to, by its name: the first route
// whose pattern the name holds. A .jsonl file whose own name matches nothing
// is routed by its parent directory, as if it were named <directory>.jsonl:
// in the flat layout a file is named for the evidence it came from, and the
// directory names the tool. No match is no maps. It is pipeline.route.
func Route(path string) ([]string, error) {
	t, err := load()
	if err != nil {
		return nil, err
	}
	name := basename(path)
	if keys, ok := t.match(name); ok {
		return keys, nil
	}
	if strings.HasSuffix(name, ".jsonl") {
		if keys, ok := t.match(basename(dirname(path)) + ".jsonl"); ok {
			return keys, nil
		}
	}
	return []string{}, nil
}

// IsRawL2T reports whether path is a raw log2timeline json_line file: its
// first record is a bare Plaso event (a data_type and no Record), not a row
// of the per-parser tables the maps read. A file that cannot be read, or whose
// first record is not JSON, is not one. It is pipeline._is_raw_l2t.
func IsRawL2T(path string) (bool, error) {
	if !strings.HasSuffix(path, ".jsonl") {
		return false, nil
	}
	line, ok, err := readers.FirstRecordLine(path)
	if err != nil || !ok {
		return false, nil
	}
	v, err := pyjson.DecodeString(line)
	if errors.Is(err, pyjson.ErrTooDeep) {
		return false, fmt.Errorf("pipeline: %s: %w", path, err)
	}
	rec, isObject := v.(*pyjson.Object)
	if err != nil || !isObject {
		return false, nil
	}
	_, hasType := rec.Get("data_type")
	_, wrapped := rec.Get("Record")
	return hasType && !wrapped, nil
}
