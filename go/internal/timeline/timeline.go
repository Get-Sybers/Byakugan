// Package timeline is the port of byakugan/timeline.py: one time-ordered
// timeline from a written CAR tree. It joins the object events (every
// car_<object>.jsonl, with each field that is filled and the native record)
// and the relationship edges (car_relationships.jsonl) into one stream in
// time order, for one source's directory or for every source under a tree.
//
// The order, and so the bytes of timeline.jsonl, depend only on what each
// entry holds, never on the order the entries were read in: entries are
// sorted by the instant their timestamp names (one that cannot be read sorts
// last, by its text), an object before its edges, and entries that still tie
// by their own canonical JSON. That is what lets the same entries come from
// somewhere else than the tree (Elasticsearch, through the Python loader's
// inverse projection) and give the same file.
//
// What the Python module answered was recorded before it was retired
// (testdata/), and timeline_test.go replays it.
package timeline

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/markers"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
)

// File is the name a timeline is written under when no other is given.
const File = "timeline.jsonl"

// The window an event can fall in. Nothing the engine maps records an event
// before the DOS/FAT epoch, and none can postdate the run (a year of clock
// skew is allowed). A stamp outside it is a field that was unset or decoded
// wrongly: an epoch-zero value shifted by a time zone, a 32-bit counter at its
// maximum.
const (
	spanFloor = 315532800 // 1980-01-01T00:00:00Z
	spanSkew  = 366 * 86400
)

// instant is a point in time to the microsecond, as a Python datetime holds
// one.
type instant struct {
	sec int64
	us  int
}

func (a instant) compare(b instant) int {
	switch {
	case a.sec != b.sec:
		return sign(a.sec < b.sec)
	case a.us != b.us:
		return sign(a.us < b.us)
	}
	return 0
}

// sign is -1 when less holds and 1 when it does not.
func sign(less bool) int {
	if less {
		return -1
	}
	return 1
}

// parse is normalize.parse_ts: the instant a timestamp names.
func parse(v pyjson.Value) (instant, bool) {
	sec, us, ok := markers.ParseTs(v)
	return instant{sec, us}, ok
}

func get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

// InRange reports whether the entry's timestamp is an instant an event can
// fall on, for a run at now.
func InRange(entry *pyjson.Object, now time.Time) bool {
	at, ok := parse(get(entry, "timestamp"))
	ceiling := instant{now.Unix() + spanSkew, now.Nanosecond() / 1000}
	return ok && at.compare(instant{spanFloor, 0}) >= 0 && at.compare(ceiling) <= 0
}

// Extent is how far a timeline really reaches: the first and the last
// timestamp that are in range, as they were recorded, and how many entries
// are not. Those are counted and never dropped: each is evidence of a bad
// stamp.
type Extent struct {
	First, Last pyjson.Value
	OutOfRange  int
}

// Span returns the extent of rows, which are in timeline order.
func Span(rows []*pyjson.Object, now time.Time) Extent {
	var x Extent
	inside := 0
	for _, e := range rows {
		if !InRange(e, now) {
			continue
		}
		if inside == 0 {
			x.First = get(e, "timestamp")
		}
		x.Last = get(e, "timestamp")
		inside++
	}
	x.OutOfRange = len(rows) - inside
	return x
}

const prefix, suffix = "car_", ".jsonl"

// FindStores returns the directories of the trees under path: path itself
// when it holds a car_*.jsonl, and otherwise every directory below it that
// does, in order.
func FindStores(path string) []string {
	if len(pypath.Glob(path, prefix, suffix)) > 0 {
		return []string{path}
	}
	return pypath.GlobDirs(path, prefix, suffix)
}

// unset is Python's `v in (None, "")`: what an entry leaves out.
func unset(v pyjson.Value) bool {
	s, isStr := v.(string)
	return v == nil || (isStr && s == "")
}

// ObjectEntries returns one entry for each object event under carDir that has
// a timestamp, with every field that is filled and the native record. It
// reads whatever car_<object>.jsonl files are there, not a fixed list.
func ObjectEntries(carDir string) ([]*pyjson.Object, error) {
	var out []*pyjson.Object
	for _, path := range pypath.Glob(carDir, prefix, suffix) {
		name := pypath.Basename(path)
		name = name[len(prefix) : len(name)-len(suffix)]
		if name == "relationships" || name == "inferred" {
			continue // not a stream of objects
		}
		rows, err := store.ReadJSONL(path)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if get(row, "timestamp") == nil {
				continue
			}
			entry := pyjson.NewObject()
			entry.Set("timestamp", get(row, "timestamp"))
			entry.Set("kind", "object")
			entry.Set("object", name)
			if obj := get(row, "car_object"); record.Truthy(obj) {
				entry.Set("object", obj)
			}
			for _, k := range row.Keys() {
				if v := get(row, k); k != "timestamp" && k != "native" && k != "car_object" && !unset(v) {
					entry.Set(k, v)
				}
			}
			if native, ok := get(row, "native").(*pyjson.Object); ok {
				kept := pyjson.NewObject()
				for _, k := range native.Keys() {
					if v := get(native, k); !unset(v) {
						kept.Set(k, v)
					}
				}
				if kept.Len() > 0 {
					entry.Set("native", kept)
				}
			}
			out = append(out, entry)
		}
	}
	return out, nil
}

var edgeFields = []string{
	"source_host", "relationship", "source_object", "source_guid",
	"target_object", "target_guid", "confidence", "method",
}

// EdgeEntries returns one entry for each relationship under carDir that has a
// timestamp: source, verb and target, with the confidence and the method.
func EdgeEntries(carDir string) ([]*pyjson.Object, error) {
	rows, err := store.ReadJSONL(pypath.Join(carDir, "car_relationships.jsonl"))
	if err != nil {
		return nil, err
	}
	var out []*pyjson.Object
	for _, row := range rows {
		if get(row, "timestamp") == nil {
			continue
		}
		entry := pyjson.NewObject()
		entry.Set("timestamp", get(row, "timestamp"))
		entry.Set("kind", "relationship")
		for _, k := range edgeFields {
			entry.Set(k, get(row, k))
		}
		out = append(out, entry)
	}
	return out, nil
}

// Options are the timeline's filters. A nil Host, After or Before is one that
// was not given.
type Options struct {
	Host, After, Before    *string
	ObjectsOnly, EdgesOnly bool
}

// NoTreeError is returned when a path holds no written tree.
type NoTreeError struct{ Path string }

func (e *NoTreeError) Error() string {
	return "no materialised CAR under " + record.StrRepr(e.Path)
}

// Build returns the timeline of the tree, or trees, under path: objects and
// edges, filtered and in order.
func Build(path string, o Options) ([]*pyjson.Object, error) {
	stores := FindStores(path)
	if len(stores) == 0 {
		return nil, &NoTreeError{path}
	}
	var rows []*pyjson.Object
	for _, dir := range stores {
		if !o.EdgesOnly {
			entries, err := ObjectEntries(dir)
			if err != nil {
				return nil, err
			}
			rows = append(rows, entries...)
		}
		if !o.ObjectsOnly {
			entries, err := EdgeEntries(dir)
			if err != nil {
				return nil, err
			}
			rows = append(rows, entries...)
		}
	}
	return FilterAndSort(rows, o)
}

// isEdge reports whether an entry is a relationship.
func isEdge(e *pyjson.Object) bool {
	kind, _ := get(e, "kind").(string)
	return kind == "relationship"
}

// FromEntries returns the timeline of entries that were made elsewhere, such
// as from Elasticsearch: the kinds asked for, filtered and in order. It gives
// what Build gives for the same entries, whatever order they come in.
func FromEntries(entries []*pyjson.Object, o Options) ([]*pyjson.Object, error) {
	var rows []*pyjson.Object
	for _, e := range entries {
		if edge := isEdge(e); (edge && o.ObjectsOnly) || (!edge && o.EdgesOnly) {
			continue
		}
		rows = append(rows, e)
	}
	return FilterAndSort(rows, o)
}

// ErrBound is the error of an --after or --before value that names no
// instant.
var ErrBound = errors.New("not an ISO-8601 timestamp")

// bound reads a --after or --before value, which has to name an instant.
func bound(flag string, value *string) (at instant, given bool, err error) {
	if value == nil {
		return instant{}, false, nil
	}
	at, ok := parse(*value)
	if !ok {
		return instant{}, false, fmt.Errorf("--%s: %w: %s", flag, ErrBound, record.StrRepr(*value))
	}
	return at, true, nil
}

// FilterAndSort applies the host and the time window to rows and puts them in
// timeline order. It is the same for every source of entries, so where they
// came from decides nothing about what is kept, the order or the bytes.
func FilterAndSort(rows []*pyjson.Object, o Options) ([]*pyjson.Object, error) {
	if o.Host != nil {
		kept := make([]*pyjson.Object, 0, len(rows))
		for _, e := range rows {
			if host, ok := get(e, "source_host").(string); ok && host == *o.Host {
				kept = append(kept, e)
			}
		}
		rows = kept
	}
	lo, hasLo, err := bound("after", o.After)
	if err != nil {
		return nil, err
	}
	hi, hasHi, err := bound("before", o.Before)
	if err != nil {
		return nil, err
	}
	if hasLo || hasHi {
		// A window compares instants. An entry whose timestamp cannot be read
		// cannot be placed, so it is left out, not sorted wrongly.
		kept := make([]*pyjson.Object, 0, len(rows))
		for _, e := range rows {
			at, ok := parse(get(e, "timestamp"))
			if ok && (!hasLo || at.compare(lo) >= 0) && (!hasHi || at.compare(hi) <= 0) {
				kept = append(kept, e)
			}
		}
		rows = kept
	}
	return sortRows(rows)
}

// A key is what an entry is ordered by before its own content: the instant
// (an entry whose timestamp cannot be read sorts after those that can, by the
// timestamp as written), and within one instant an object before its edges.
type key struct {
	read bool
	at   instant
	raw  pyjson.Value
	edge bool
}

func primary(e *pyjson.Object) key {
	at, ok := parse(get(e, "timestamp"))
	return key{read: ok, at: at, raw: event.OrEmpty(get(e, "timestamp")), edge: isEdge(e)}
}

// compare orders two keys as Python orders the tuples they stand for. It
// fails for two unread timestamps of unlike kinds, which Python cannot order
// either.
func (a key) compare(b key) (int, error) {
	if a.read != b.read {
		return sign(a.read), nil
	}
	c := a.at.compare(b.at)
	if !a.read && !record.PyEq(a.raw, b.raw) {
		var err error
		if c, err = event.Order(a.raw, b.raw); err != nil {
			return 0, fmt.Errorf("timeline: two timestamps cannot be ordered: %w", err)
		}
	}
	if c == 0 && a.edge != b.edge {
		c = sign(b.edge)
	}
	return c, nil
}

type keyed struct {
	key   key
	entry *pyjson.Object
	tie   string
}

// sortRows sorts by key, then puts each run of entries that tie on it in the
// order of their own canonical JSON, which is made only for those.
func sortRows(rows []*pyjson.Object) ([]*pyjson.Object, error) {
	items := make([]keyed, len(rows))
	for i, e := range rows {
		items[i] = keyed{key: primary(e), entry: e}
	}
	var failed error
	sort.SliceStable(items, func(i, j int) bool {
		c, err := items[i].key.compare(items[j].key)
		if err != nil && failed == nil {
			failed = err
		}
		return c < 0
	})
	if failed != nil {
		return nil, failed
	}
	out := make([]*pyjson.Object, 0, len(items))
	for i := 0; i < len(items); {
		j := i + 1
		for j < len(items) {
			c, err := items[j].key.compare(items[i].key)
			if err != nil {
				return nil, err
			}
			if c != 0 {
				break
			}
			j++
		}
		run := items[i:j]
		if len(run) > 1 {
			for k := range run {
				tie, err := pyjson.DumpsSorted(run[k].entry)
				if err != nil {
					return nil, fmt.Errorf("timeline: %w", err)
				}
				run[k].tie = tie
			}
			sort.SliceStable(run, func(a, b int) bool { return run[a].tie < run[b].tie })
		}
		for _, it := range run {
			out = append(out, it.entry)
		}
		i = j
	}
	return out, nil
}

// WriteJSONL writes the entries to out, one line of JSON each.
func WriteJSONL(rows []*pyjson.Object, out string) error {
	f, err := os.Create(out)
	if err != nil {
		return fmt.Errorf("timeline: %w", err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	for _, e := range rows {
		line, derr := pyjson.Dumps(e)
		if derr != nil {
			_ = f.Close()
			return fmt.Errorf("timeline: %w", derr)
		}
		_, _ = w.WriteString(line)
		_ = w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return fmt.Errorf("timeline: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("timeline: %w", err)
	}
	return nil
}
