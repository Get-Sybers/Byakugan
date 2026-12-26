// Package derive is the derived pass over one source's enriched events, the
// Go port of byakugan/derive.py.
//
// A declared edge is read off a link enrichment resolved by rule. A derived
// edge is inferred from the data: two records that carry the same strong
// identity (a guid the artefact wrote, a content hash, a real account SID, a
// memory offset) are linked one to one, and each edge names the identity it
// stands on, how it was found and the rows that corroborate it.
//
// A record can also refer to something no record is: the owner a row names
// after the log that would have shown it was cleared. That becomes an inferred
// node, flagged and written to its own file, never a row of an object. And
// what is identified by content (the same bytes, the same account) becomes a
// content node, with a reference from every record that carries it.
//
// The rules are data (relationships.yml derived). The vectors under testdata/
// were recorded from the Python module, and the port gives the same rows in
// the same order.
package derive

import (
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
	"github.com/Get-Sybers/Byakugan/go/internal/superset"
)

// propCap is how many values a content node keeps of one property: a hash can
// be seen at very many paths.
const propCap = 64

// at is a value off an event: a field, or native.<key>.
func at(ev *pyjson.Object, path string) (pyjson.Value, error) {
	key, isNative := strings.CutPrefix(path, "native.")
	if !isNative {
		return get(ev, path), nil
	}
	native, err := event.Native(ev)
	if err != nil {
		return nil, err
	}
	return get(native, key), nil
}

// values is a join value as a list: a list matches by any of its items, and
// a list written as JSON text is read as one. Text that is not JSON after all
// is one value; text nested too deep to read is an error, as it is in Python.
func values(v pyjson.Value) ([]pyjson.Value, error) {
	if event.Missing(v) {
		return nil, nil
	}
	if s, ok := v.(string); ok && strings.HasPrefix(s, "[") {
		decoded, err := pyjson.DecodeString(s)
		if errors.Is(err, pyjson.ErrTooDeep) {
			return nil, err
		}
		if err != nil {
			return []pyjson.Value{v}, nil
		}
		v = decoded
	}
	list, ok := v.([]pyjson.Value)
	if !ok {
		return []pyjson.Value{v}, nil
	}
	out := make([]pyjson.Value, 0, len(list))
	for _, x := range list {
		if !event.Missing(x) {
			out = append(out, x)
		}
	}
	return out, nil
}

// object is Python's ev["car_object"]: every event has one.
func object(ev *pyjson.Object) (pyjson.Value, error) {
	v, ok := ev.Get("car_object")
	if !ok {
		return nil, errors.New("the event has no car_object")
	}
	return v, nil
}

// table is a Python dict of rows: a key finds the row stored under it, and
// the rows keep the order they were first stored in.
type table struct {
	at   map[string]*pyjson.Object
	list []*pyjson.Object
}

func (t *table) find(key string) *pyjson.Object { return t.at[key] }

func (t *table) add(key string, row *pyjson.Object) {
	if t.at == nil {
		t.at = map[string]*pyjson.Object{}
	}
	if key != "" {
		t.at[key] = row
	}
	t.list = append(t.list, row)
}

// sightings are the two bounds a node keeps: the earliest time it was seen
// (a time below it moves it) and the latest (a time above it does).
var sightings = []struct {
	key  string
	sign int
}{{"first_seen", -1}, {"last_seen", 1}}

// seen widens a node's first and last sighting to take in ts.
func seen(node *pyjson.Object, ts pyjson.Value) error {
	if !record.Truthy(ts) {
		return nil
	}
	for _, bound := range sightings {
		cur := get(node, bound.key)
		if cur != nil {
			c, err := event.Order(ts, cur)
			if err != nil {
				return err
			}
			if c*bound.sign <= 0 {
				continue
			}
		}
		node.Set(bound.key, ts)
	}
	return nil
}

// ContentEntities returns one content node for each (kind, value) any record
// carries, with the context those records give it, and one entity reference
// for each record and node. It is derive.content_entities.
func ContentEntities(events []*pyjson.Object) (nodes, refs []*pyjson.Object, err error) {
	rs, err := load()
	if err != nil {
		return nil, nil, err
	}
	var found table
	refs = []*pyjson.Object{}
	for _, id := range rs.identities {
		if !id.content {
			continue
		}
		for i, ev := range events {
			for _, field := range id.fields {
				v := get(ev, field)
				if event.Missing(v) {
					continue
				}
				value, ok := id.value(v)
				if !ok {
					continue
				}
				ref, err := id.entity(&found, ev, field, value)
				if err != nil {
					return nil, nil, fmt.Errorf("derive: event %d: %w", i, err)
				}
				if ref != nil {
					refs = append(refs, ref)
				}
			}
		}
	}
	if found.list == nil {
		found.list = []*pyjson.Object{}
	}
	return found.list, refs, nil
}

// entity counts one record's carrying of a content value on that value's
// node, and returns the record's reference to it (nil when the record has no
// guid to be referred to by).
func (id *identity) entity(found *table, ev *pyjson.Object, field, val string) (*pyjson.Object, error) {
	prefix, isHash := strings.CutSuffix(field, "_hash")
	if !isHash {
		prefix = id.name
	}
	nid := prefix + ":" + val
	node := found.find(nid)
	if node == nil {
		node = pyjson.NewObject()
		node.Set("node_id", nid)
		node.Set("kind", id.node)
		node.Set("identity_key", field)
		node.Set("identity_value", val)
		node.Set("properties", pyjson.NewObject())
		node.Set("first_seen", nil)
		node.Set("last_seen", nil)
		node.Set("ref_count", new(big.Int))
		found.add(nid, node)
	}
	count, _ := get(node, "ref_count").(*big.Int)
	node.Set("ref_count", new(big.Int).Add(count, big.NewInt(1)))
	if err := seen(node, get(ev, "timestamp")); err != nil {
		return nil, err
	}
	props, _ := get(node, "properties").(*pyjson.Object)
	for _, p := range id.properties {
		pv := get(ev, p)
		if event.Missing(pv) {
			continue
		}
		kept, _ := get(props, p).([]pyjson.Value)
		if !record.PyIn(pv, kept) && len(kept) < propCap {
			props.Set(p, append(kept, pv))
		}
	}
	guid := get(ev, "guid")
	if guid == nil {
		return nil, nil
	}
	obj, err := object(ev)
	if err != nil {
		return nil, err
	}
	ref := pyjson.NewObject()
	ref.Set("source_host", get(ev, "source_host"))
	ref.Set("object", obj)
	ref.Set("guid", guid)
	ref.Set("node_id", nid)
	ref.Set("identity_key", field)
	ref.Set("timestamp", get(ev, "timestamp"))
	return ref, nil
}

// Observed makes the set Reconstruct takes of what is observed, from the
// (host, object, guid) of each thing: for a caller that knows what was
// observed some other way than from the events.
func Observed(triples [][3]pyjson.Value) (map[string]bool, error) {
	observed := map[string]bool{}
	for _, t := range triples {
		key, err := event.Key(t[0], record.PyStr(t[1]), record.PyStr(t[2]))
		if err != nil {
			return nil, fmt.Errorf("derive: observed %v: %w", t, err)
		}
		observed[key] = true
	}
	return observed, nil
}

// ObservedIn is every (host, object, guid) a record among the events carries.
func ObservedIn(events []*pyjson.Object) (map[string]bool, error) { return observedSet(events) }

// observedSet is every (host, object, guid) a record of the source carries:
// what is observed is never inferred.
func observedSet(events []*pyjson.Object) (map[string]bool, error) {
	observed := map[string]bool{}
	for i, ev := range events {
		guid := get(ev, "guid")
		if guid == nil {
			continue
		}
		obj, err := object(ev)
		if err != nil {
			return nil, fmt.Errorf("derive: event %d: %w", i, err)
		}
		key, err := event.Key(get(ev, "source_host"), obj, record.PyStr(guid))
		switch {
		case errors.Is(err, event.ErrNoKey):
		case err != nil:
			return nil, fmt.Errorf("derive: event %d: %w", i, err)
		default:
			observed[key] = true
		}
	}
	return observed, nil
}

// Derive runs the derived pass over one source's enriched events into st,
// which already holds the declared edges, and returns what the store then
// holds. With an outDir it writes the relationships again, now of both
// classes, and the inferred and content nodes, and adds how many rows of each
// it wrote. It is derive.derive.
func Derive(events []*pyjson.Object, st *superset.Store, outDir string) (*pyjson.Object, error) {
	observed, err := observedSet(events)
	if err != nil {
		return nil, err
	}
	edges, err := LinkEdges(events)
	if err != nil {
		return nil, err
	}
	actors, err := ActorEdges(events)
	if err != nil {
		return nil, err
	}
	nodes, inferred, err := Reconstruct(events, observed)
	if err != nil {
		return nil, err
	}
	content, refs, err := ContentEntities(events)
	if err != nil {
		return nil, err
	}
	st.InsertEdges(append(append(edges, actors...), inferred...))
	if _, err := st.InsertInferredNodes(nodes); err != nil {
		return nil, err
	}
	if _, err := st.InsertContentNodes(content); err != nil {
		return nil, err
	}
	if _, err := st.InsertEntityRefs(refs); err != nil {
		return nil, err
	}
	summary := st.Counts()
	if outDir == "" {
		return summary, nil
	}
	for _, out := range []struct {
		name  string
		write func(string) (int, error)
	}{
		{"relationships_exported", st.ExportJSONL},
		{"inferred_exported", st.ExportInferredJSONL},
		{"content_exported", st.ExportContentJSONL},
	} {
		n, err := out.write(outDir)
		if err != nil {
			return nil, err
		}
		summary.Set(out.name, big.NewInt(int64(n)))
	}
	return summary, nil
}

// ErrNoTree is returned by Run for a directory that holds no rows.
var ErrNoTree = errors.New("no materialised CAR")

// Run derives again over a written tree: it reads the rows back, works out
// both classes of edge afresh and writes the three files into carDir. It is
// derive.run, the body of `python -m byakugan.derive <car-dir>`.
func Run(carDir string) (*pyjson.Object, error) {
	events, err := store.ReadEvents(carDir, nil)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("derive: %w under %q", ErrNoTree, carDir)
	}
	declared, err := superset.EdgesFromEvents(events)
	if err != nil {
		return nil, err
	}
	st := superset.New()
	st.InsertEdges(declared)
	return Derive(events, st, carDir)
}
