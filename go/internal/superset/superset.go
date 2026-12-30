// Package superset is one source's relationship timeline: the edges between
// its events, and the nodes the derived pass adds. It is the Go port of
// byakugan/superset.py.
//
// The object rows say what happened to each thing. An edge says what one
// thing did to another (a process created a file, a parent created a child,
// an authentication created a session), is timed, and points at both rows by
// guid. Edges come in two classes: declared edges are read off the links
// enrichment resolved, and derived edges are inferred by internal/derive on a
// shared strong identity.
//
// The vectors under testdata/ were recorded from the Python module, and the
// port gives the same rows, in the same order, in the same files.
package superset

import (
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/notes"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/rules"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
)

// The two classes of relationship; every stored edge carries one.
const (
	Declared = "declared"
	Derived  = "derived"
)

// The files a source's relationship timeline is written to.
const (
	RelationshipsFile = "car_relationships.jsonl"
	InferredFile      = "car_inferred.jsonl"
	ContentFile       = "car_content.jsonl"
)

// The row shapes: the exporters write exactly these keys, in this order. They
// are the model's (SSOT/model/relationships/rows.yaml), as generated into the
// embedded car_model.json: no column name is written here.
var (
	RelColumns      = columns("relationships")
	InferredColumns = columns("inferred")
	ContentColumns  = columns("content")
)

// columns returns the model's columns for the named rows. The model is
// embedded and its own tests hold it readable, so a model that does not load,
// or has no such rows, is a build that cannot write a row: it stops here
// rather than write rows with no columns.
func columns(rows string) []string {
	model, err := carmodel.Load()
	if err != nil {
		panic(err)
	}
	cols := model.Rows(rows)
	if len(cols) == 0 {
		panic("superset: the model has no " + rows + " rows")
	}
	return cols
}

func get(o *pyjson.Object, key string) pyjson.Value { return event.Get(o, key) }

// hashable fails for a value Python cannot use as a dict key.
func hashable(v pyjson.Value) error {
	if _, _, ok := record.PyKeyPart(v); !ok {
		return fmt.Errorf("%s cannot be looked up: it is a list or an object", record.PyStr(v))
	}
	return nil
}

// SpokeVerb is the verb of the edge from a process to a row it owns: the one
// cascade_relationships.yml gives the row's object and action, or the default.
func SpokeVerb(object, action pyjson.Value) (pyjson.Value, error) {
	doc, err := rules.Cascade()
	if err != nil {
		return nil, err
	}
	for _, v := range []pyjson.Value{object, action} {
		if err := hashable(v); err != nil {
			return nil, err
		}
	}
	if name, ok := object.(string); ok {
		if act, ok := action.(string); ok {
			if verb := rules.Get(doc, "spoke_owner", name, act); record.Truthy(verb) {
				return verb, nil
			}
		}
	}
	return rules.Get(doc, "default_spoke_verb"), nil
}

// edgeVerb is the verb of a named edge. The names are the engine's own.
func edgeVerb(name string) (pyjson.Value, error) {
	doc, err := rules.Cascade()
	if err != nil {
		return nil, err
	}
	edges, _ := rules.Get(doc, "edges").(*pyjson.Object)
	if edges == nil {
		return nil, errors.New("superset: the cascade rules have no edges")
	}
	verb, ok := edges.Get(name)
	if !ok {
		return nil, fmt.Errorf("superset: the cascade rules name no %s edge", name)
	}
	return verb, nil
}

// method names how a link was found, from the confidence enrichment gave it.
func method(ev *pyjson.Object) (pyjson.Value, error) {
	c := get(ev, "link_confidence")
	if err := hashable(c); err != nil {
		return nil, err
	}
	switch c {
	case "definitive":
		return "native_guid", nil
	case "heuristic":
		return "pid_window", nil
	}
	return nil, nil
}

// edgeProperties is the facts an edge carries: facts of the relationship
// itself, not of either end (the access mask a handle was opened with). The
// registry is data, keyed "<object>/<action>" for an owner edge and
// "edge:<name>" for a named one. Each property lists where to read it on the
// row, a field or native.<key>, and the first that is present wins.
func edgeProperties(key string, ev, native *pyjson.Object) (pyjson.Value, error) {
	doc, err := rules.Cascade()
	if err != nil {
		return nil, err
	}
	spec, _ := rules.Get(doc, "association_properties", key).(*pyjson.Object)
	if spec == nil {
		return nil, nil
	}
	props := pyjson.NewObject()
	for _, name := range spec.Keys() {
		sources, ok := get(spec, name).([]pyjson.Value)
		if !ok {
			sources = []pyjson.Value{get(spec, name)}
		}
		for _, src := range sources {
			path, _ := src.(string)
			v := get(ev, path)
			if rest, isNative := strings.CutPrefix(path, "native."); isNative {
				v = get(native, rest)
			}
			if !event.Missing(v) {
				props.Set(name, v)
				break
			}
		}
	}
	if props.Len() == 0 {
		return nil, nil
	}
	return props, nil
}

// end is one side of an edge: an object and the guid of a row of it.
type end struct {
	object, guid pyjson.Value
}

func process(guid pyjson.Value) end { return end{"process", guid} }

// link is an edge before it is a row.
type link struct {
	verb       pyjson.Value
	from, to   end
	confidence pyjson.Value
	method     pyjson.Value
	properties pyjson.Value
}

func (l link) row(ev *pyjson.Object) *pyjson.Object {
	row := pyjson.NewObject()
	row.Set("timestamp", get(ev, "timestamp"))
	row.Set("source_host", get(ev, "source_host"))
	row.Set("relationship", l.verb)
	row.Set("source_object", l.from.object)
	row.Set("source_guid", l.from.guid)
	row.Set("target_object", l.to.object)
	row.Set("target_guid", l.to.guid)
	row.Set("confidence", l.confidence)
	row.Set("method", l.method)
	row.Set("class", Declared)
	row.Set("properties", l.properties)
	return row
}

// other is Python's `a and b and a != b`: both present, and not the same.
func other(a, b pyjson.Value) bool {
	return record.Truthy(a) && record.Truthy(b) && !record.PyEq(a, b)
}

// EdgesFromEvents returns the declared edges the enriched events imply: one
// for each link enrichment resolved. It is superset.edges_from_events.
func EdgesFromEvents(events []*pyjson.Object) ([]*pyjson.Object, error) {
	out := []*pyjson.Object{}
	for i, ev := range events {
		links, err := edgesOf(ev)
		if err != nil {
			return nil, fmt.Errorf("superset: event %d: %w", i, err)
		}
		for _, l := range links {
			out = append(out, l.row(ev))
		}
	}
	return out, nil
}

// finders are the kinds of edge an event can imply, in the order the Python
// module emits them.
var finders = []func(ev *pyjson.Object, object pyjson.Value, native *pyjson.Object) ([]link, error){
	ownerEdge, processEdges, nativeEdges, sessionEdges,
}

// edgesOf is the edges one event implies.
func edgesOf(ev *pyjson.Object) ([]link, error) {
	object, ok := ev.Get("car_object")
	if !ok {
		return nil, errors.New("the event has no car_object")
	}
	native, err := event.Native(ev)
	if err != nil {
		return nil, err
	}
	var links []link
	for _, find := range finders {
		found, err := find(ev, object, native)
		if err != nil {
			return nil, err
		}
		links = append(links, found...)
	}
	return links, nil
}

// ownerEdge is the edge from the owning process to a row that is not itself a
// process: a process event names itself as owner, which would be a loop.
func ownerEdge(ev *pyjson.Object, object pyjson.Value, native *pyjson.Object) ([]link, error) {
	guid, owner := get(ev, "guid"), get(ev, "owning_guid")
	if object == "process" || !other(owner, guid) {
		return nil, nil
	}
	action := get(ev, "car_action")
	verb, err := SpokeVerb(object, action)
	if err != nil {
		return nil, err
	}
	how, err := method(ev)
	if err != nil {
		return nil, err
	}
	props, err := edgeProperties(record.PyStr(object)+"/"+record.PyStr(action), ev, native)
	if err != nil {
		return nil, err
	}
	return []link{{verb, process(owner), end{object, guid}, get(ev, "link_confidence"), how, props}}, nil
}

// processEdges is the edges only a process event implies: from its parent
// when it is created, to the process it opened when it accesses one, and from
// the process a source names as having modified it.
func processEdges(ev *pyjson.Object, object pyjson.Value, native *pyjson.Object) ([]link, error) {
	if object != "process" {
		return nil, nil
	}
	guid, owner := get(ev, "guid"), get(ev, "owning_guid")
	var links []link
	switch get(ev, "car_action") {
	case "create":
		parent := get(ev, "parent_guid")
		if !record.Truthy(parent) || record.PyEq(parent, guid) {
			break
		}
		verb, how, err := named("parent_process", ev)
		if err != nil {
			return nil, err
		}
		links = append(links, link{verb, process(parent), process(guid), get(ev, "link_confidence"), how, nil})
	case "access":
		target := get(ev, "target_guid")
		if !other(owner, target) {
			break
		}
		verb, how, err := named("process_access", ev)
		if err != nil {
			return nil, err
		}
		props, err := edgeProperties("edge:process_access", ev, native)
		if err != nil {
			return nil, err
		}
		links = append(links, link{verb, process(owner), process(target), get(ev, "link_confidence"), how, props})
	case "modify":
		modifier := get(native, notes.ModifierProcessGUID)
		if !other(modifier, guid) {
			break
		}
		verb, err := edgeVerb("process_modify")
		if err != nil {
			return nil, err
		}
		links = append(links, link{verb, process(modifier), process(guid),
			get(native, notes.ModifierProcessLink), "native_guid", nil})
	}
	return links, nil
}

// named is the verb of a named edge and the method of the event's own link.
func named(name string, ev *pyjson.Object) (verb, how pyjson.Value, err error) {
	if verb, err = edgeVerb(name); err != nil {
		return nil, nil, err
	}
	how, err = method(ev)
	return verb, how, err
}

// nativeEdges is the edges enrichment left in the native record: the
// connection a Zeek row rides, the process that ran a file, and the process a
// remote thread was injected into.
func nativeEdges(ev *pyjson.Object, object pyjson.Value, native *pyjson.Object) ([]link, error) {
	guid, owner := get(ev, "guid"), get(ev, "owning_guid")
	var links []link
	if flow := get(native, notes.FlowGUID); object != "flow" && other(flow, guid) {
		verb, err := edgeVerb("flow_contains")
		if err != nil {
			return nil, err
		}
		links = append(links, link{verb, end{"flow", flow}, end{object, guid}, get(native, notes.FlowLink), "capture_uid", nil})
	}
	if ran := get(native, notes.ExecutedAsProcessGUID); other(ran, guid) {
		verb, err := edgeVerb("file_executed")
		if err != nil {
			return nil, err
		}
		links = append(links, link{verb, process(ran), end{"file", guid},
			get(native, notes.ExecutedAsProcessLink), "image_path", nil})
	}
	if target := get(native, notes.TargetProcessGUID); other(target, owner) {
		verb, err := edgeVerb("thread_injection")
		if err != nil {
			return nil, err
		}
		props, err := edgeProperties("edge:thread_injection", ev, native)
		if err != nil {
			return nil, err
		}
		links = append(links, link{verb, process(owner), process(target),
			get(native, notes.TargetProcessLink), "native_guid", props})
	}
	return links, nil
}

// sessionEdges is the edges from an authentication to the session it opened
// and the session it was asked from. When the two are one session, a service
// of the system starting another, there is one edge.
func sessionEdges(ev *pyjson.Object, object pyjson.Value, native *pyjson.Object) ([]link, error) {
	guid := get(ev, "guid")
	var links []link
	// the keys enrichment links the sessions under: the guid, and how sure
	for _, keys := range [][2]string{{notes.TargetSessionGUID, notes.TargetSessionLink}, {notes.SubjectSessionGUID, notes.SubjectSessionLink}} {
		session := get(native, keys[0])
		if !other(session, guid) || (len(links) > 0 && record.PyEq(session, links[0].to.guid)) {
			continue
		}
		verb, err := edgeVerb("auth_session")
		if err != nil {
			return nil, err
		}
		links = append(links, link{verb, end{object, guid}, end{"user_session", session},
			get(native, keys[1]), "luid", nil})
	}
	return links, nil
}

// rows is a Python dict of rows by one of their values: a later row with the
// same key replaces the earlier one where that one stood.
type rows struct {
	at   map[string]int
	list []*pyjson.Object
}

func (r *rows) put(key pyjson.Value, row *pyjson.Object) error {
	k, err := event.Key(key)
	if errors.Is(err, event.ErrNoKey) {
		r.list = append(r.list, row)
		return nil
	}
	if err != nil {
		return err
	}
	if i, has := r.at[k]; has {
		r.list[i] = row
		return nil
	}
	if r.at == nil {
		r.at = map[string]int{}
	}
	r.at[k] = len(r.list)
	r.list = append(r.list, row)
	return nil
}

// Store holds one source's edges, inferred nodes, content nodes and entity
// references for the length of a build. It is superset.SupersetStore.
type Store struct {
	relationships []*pyjson.Object
	inferred      rows
	content       rows
	entityRefs    []*pyjson.Object
	seenRefs      map[string]bool
}

// New returns an empty store.
func New() *Store { return &Store{seenRefs: map[string]bool{}} }

// project is Python's {c: row.get(c) for c in columns}.
func project(row *pyjson.Object, columns []string) *pyjson.Object {
	out := pyjson.NewObject()
	for _, c := range columns {
		out.Set(c, get(row, c))
	}
	return out
}

// InsertEdges stores edges as rows of RelColumns. An edge without a class is
// a declared one.
func (s *Store) InsertEdges(edges []*pyjson.Object) int {
	for _, e := range edges {
		row := project(e, RelColumns)
		if get(row, "class") == nil {
			row.Set("class", Declared)
		}
		s.relationships = append(s.relationships, row)
	}
	return len(edges)
}

// InsertInferredNodes stores nodes as rows of InferredColumns, by node_id: the
// last node with an id is the one kept.
func (s *Store) InsertInferredNodes(nodes []*pyjson.Object) (int, error) {
	for _, n := range nodes {
		row := project(n, InferredColumns)
		if err := s.inferred.put(get(row, "node_id"), row); err != nil {
			return 0, fmt.Errorf("superset: inferred node: %w", err)
		}
	}
	return len(nodes), nil
}

// InsertContentNodes stores a copy of each node by node_id, the last one kept.
func (s *Store) InsertContentNodes(nodes []*pyjson.Object) (int, error) {
	for _, n := range nodes {
		id, ok := n.Get("node_id")
		if !ok {
			return 0, errors.New("superset: a content node has no node_id")
		}
		if err := s.content.put(id, project(n, n.Keys())); err != nil {
			return 0, fmt.Errorf("superset: content node: %w", err)
		}
	}
	return len(nodes), nil
}

// InsertEntityRefs stores each reference once, and returns how many were new.
// A reference is the same when host, object, guid, node and identity key are.
func (s *Store) InsertEntityRefs(refs []*pyjson.Object) (int, error) {
	n := 0
	for _, r := range refs {
		for _, required := range []string{"object", "guid", "node_id"} {
			if _, ok := r.Get(required); !ok {
				return 0, fmt.Errorf("superset: an entity reference has no %s", required)
			}
		}
		key, err := event.Key(get(r, "source_host"), get(r, "object"), get(r, "guid"),
			get(r, "node_id"), get(r, "identity_key"))
		switch {
		case errors.Is(err, event.ErrNoKey):
		case err != nil:
			return 0, fmt.Errorf("superset: entity reference: %w", err)
		case s.seenRefs[key]:
			continue
		default:
			s.seenRefs[key] = true
		}
		s.entityRefs = append(s.entityRefs, r)
		n++
	}
	return n, nil
}

// Relationships returns the stored edges in insertion order (the caller must
// not mutate them).
func (s *Store) Relationships() []*pyjson.Object { return s.relationships }

// EntityRefs returns the stored references in insertion order.
func (s *Store) EntityRefs() []*pyjson.Object { return s.entityRefs }

// Counts is what the store holds, in the order the Python store reports it.
func (s *Store) Counts() *pyjson.Object {
	derived := 0
	for _, r := range s.relationships {
		if get(r, "class") == Derived {
			derived++
		}
	}
	out := pyjson.NewObject()
	for _, c := range []struct {
		name string
		n    int
	}{
		{"relationships", len(s.relationships)}, {"derived", derived},
		{"inferred_nodes", len(s.inferred.list)}, {"content_nodes", len(s.content.list)},
		{"entity_refs", len(s.entityRefs)},
	} {
		out.Set(c.name, big.NewInt(int64(c.n)))
	}
	return out
}

// export writes rows to a file of outDir, sorted by a key (a stable sort, so
// rows with one key keep their order), and returns how many it wrote.
func export(outDir, file string, rows []*pyjson.Object, key func(*pyjson.Object) pyjson.Value) (int, error) {
	ordered := append([]*pyjson.Object(nil), rows...)
	if err := event.SortStable(ordered, key); err != nil {
		return 0, fmt.Errorf("superset: %s: %w", file, err)
	}
	if err := os.MkdirAll(outDir, 0o777); err != nil {
		return 0, fmt.Errorf("superset: %w", err)
	}
	if err := store.WriteJSONL(filepath.Join(outDir, file), ordered); err != nil {
		return 0, err
	}
	return len(ordered), nil
}

func orEmpty(column string) func(*pyjson.Object) pyjson.Value {
	return func(row *pyjson.Object) pyjson.Value { return event.OrEmpty(get(row, column)) }
}

// ExportJSONL writes the edges, oldest first, as car_relationships.jsonl. The
// file is written even when there are none: it marks the source as built.
func (s *Store) ExportJSONL(outDir string) (int, error) {
	return export(outDir, RelationshipsFile, s.relationships, orEmpty("timestamp"))
}

// ExportInferredJSONL writes the inferred nodes, by when each was first seen,
// as car_inferred.jsonl. They are never written as rows of an object.
func (s *Store) ExportInferredJSONL(outDir string) (int, error) {
	return export(outDir, InferredFile, s.inferred.list, orEmpty("first_seen"))
}

// ExportContentJSONL writes the content nodes as car_content.jsonl, by
// node_id: a content node is global and may carry no time at all.
func (s *Store) ExportContentJSONL(outDir string) (int, error) {
	projected := make([]*pyjson.Object, len(s.content.list))
	for i, n := range s.content.list {
		projected[i] = project(n, ContentColumns)
	}
	return export(outDir, ContentFile, projected, func(row *pyjson.Object) pyjson.Value { return get(row, "node_id") })
}

// BuildFromEvents returns a store holding the declared edges of one source's
// enriched events, after writing them as car_relationships.jsonl under outDir.
// The derived pass adds to the same store before a second export.
func BuildFromEvents(outDir string, events []*pyjson.Object) (*Store, error) {
	edges, err := EdgesFromEvents(events)
	if err != nil {
		return nil, err
	}
	s := New()
	s.InsertEdges(edges)
	if _, err := s.ExportJSONL(outDir); err != nil {
		return nil, err
	}
	return s, nil
}
