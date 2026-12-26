package derive

import (
	"fmt"
	"slices"
	"sync"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pyre"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/rules"
)

// identity is one strong identity two records can share (relationships.yml
// derived.identities): a guid, a memory offset, a logon id, a content hash, an
// account SID.
type identity struct {
	name       string
	content    bool             // a content identity mints content nodes
	node       pyjson.Value     // the kind of node it mints
	fields     []string         // the fields that carry it, strongest first
	forms      []*carmodel.Form // how it is written: a value is of one of these; none means as it is
	accept     []*pyre.Regexp   // a value in its form must match one of these; none means any
	properties []string         // context a content node collects
	guidForm   string           // the guid a missing node would carry
}

// value is v as the identity has it, in the form two of its values are compared
// in. ok is false for one it does not take: a null or well-known value never
// joins.
func (id *identity) value(v pyjson.Value) (s string, ok bool) {
	s = record.Strip(record.PyStr(v))
	if len(id.forms) > 0 {
		if s, ok = id.written(s); !ok {
			return "", false
		}
	}
	if len(id.accept) == 0 {
		return s, true
	}
	for _, rx := range id.accept {
		if rx.MatchesAtStart(s) {
			return s, true
		}
	}
	return "", false
}

func (id *identity) written(s string) (string, bool) {
	for _, form := range id.forms {
		if in, ok := form.Written(s); ok {
			return in, true
		}
	}
	return "", false
}

// linkRule joins two observed records on an identity (derived.links).
type linkRule struct {
	name, source, target       string
	identity                   *identity
	relationship, method       pyjson.Value
	confidence                 pyjson.Value
	joinSource, joinTarget     string
	prefer                     bool
	preferSource, preferTarget string
}

// actorRule names the account that acted in a row (derived.actors).
type actorRule struct {
	prefix               string
	identity             *identity
	on                   pyjson.Value
	source, targetSource []string
	hasTarget            bool
	relationship, method pyjson.Value
	confidence           pyjson.Value
}

// reconstructRule infers a node a record refers to but no record is
// (derived.reconstruct).
type reconstructRule struct {
	name, identityName, reference, unlessLinked string
	identity                                    *identity
	on                                          pyjson.Value
	node                                        string
	end                                         string // which end of the edge the inferred node is
	observed                                    bool
	observedField                               string
	observedObject                              pyjson.Value
	relationship, method                        pyjson.Value
	properties                                  *pyjson.Object // node property -> where the record carries it
}

type ruleSet struct {
	identities  []*identity
	links       []linkRule
	actors      []actorRule
	reconstruct []reconstructRule
}

var (
	loadOnce sync.Once
	loaded   *ruleSet
	errLoad  error
)

// load reads (once) the derived block of the embedded relationships.yml.
func load() (*ruleSet, error) {
	loadOnce.Do(func() { loaded, errLoad = parse() })
	return loaded, errLoad
}

func get(o *pyjson.Object, key string) pyjson.Value { return event.Get(o, key) }

func str(o *pyjson.Object, key string) string {
	s, _ := get(o, key).(string)
	return s
}

func strs(v pyjson.Value) []string {
	list, _ := v.([]pyjson.Value)
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func objects(v pyjson.Value) []*pyjson.Object {
	list, _ := v.([]pyjson.Value)
	out := make([]*pyjson.Object, 0, len(list))
	for _, item := range list {
		if o, ok := item.(*pyjson.Object); ok {
			out = append(out, o)
		}
	}
	return out
}

// orDefinitive is Python's rule.get("confidence", "definitive").
func orDefinitive(rule *pyjson.Object) pyjson.Value {
	if v, ok := rule.Get("confidence"); ok {
		return v
	}
	return "definitive"
}

func parse() (*ruleSet, error) {
	doc, err := rules.Load()
	if err != nil {
		return nil, err
	}
	derived, _ := rules.Get(doc, "derived").(*pyjson.Object)
	if derived == nil {
		return nil, fmt.Errorf("derive: the rules have no derived block")
	}
	model, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	rs := &ruleSet{}
	byName := map[string]*identity{}
	idents, _ := get(derived, "identities").(*pyjson.Object)
	if idents == nil {
		return nil, fmt.Errorf("derive: the rules have no identities")
	}
	for _, name := range idents.Keys() {
		spec, _ := get(idents, name).(*pyjson.Object)
		if spec == nil {
			return nil, fmt.Errorf("derive: identity %s is not an object", name)
		}
		id := &identity{name: name, content: str(spec, "kind") == "content", node: get(spec, "node"),
			fields: strs(get(spec, "fields")), properties: strs(get(spec, "properties")), guidForm: str(spec, "guid_form")}
		if name := str(spec, "value"); name != "" {
			id.forms = append(id.forms, model.Form(name))
		}
		for _, field := range id.fields {
			id.forms = append(id.forms, model.FormOf(field))
		}
		if slices.Contains(id.forms, nil) {
			return nil, fmt.Errorf("derive: identity %s: the model does not say how it is written", name)
		}
		for _, p := range strs(get(spec, "accept")) {
			rx, err := pyre.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("derive: identity %s: %w", name, err)
			}
			id.accept = append(id.accept, rx)
		}
		rs.identities = append(rs.identities, id)
		byName[name] = id
	}
	identityOf := func(rule *pyjson.Object) (*identity, error) {
		id := byName[str(rule, "identity")]
		if id == nil {
			return nil, fmt.Errorf("derive: rule %s names no known identity", str(rule, "name"))
		}
		return id, nil
	}
	for _, r := range objects(get(derived, "links")) {
		id, err := identityOf(r)
		if err != nil {
			return nil, err
		}
		rule := linkRule{name: str(r, "name"), source: str(r, "source"), target: str(r, "target"), identity: id,
			relationship: get(r, "relationship"), method: get(r, "method"), confidence: orDefinitive(r)}
		if join, ok := get(r, "join").(*pyjson.Object); ok {
			rule.joinSource, rule.joinTarget = str(join, "source"), str(join, "target")
		} else if !id.content {
			return nil, fmt.Errorf("derive: link %s has no join", rule.name)
		}
		if prefer, ok := get(r, "prefer").(*pyjson.Object); ok && prefer.Len() > 0 {
			rule.prefer, rule.preferSource, rule.preferTarget = true, str(prefer, "source"), str(prefer, "target")
		}
		rs.links = append(rs.links, rule)
	}
	for _, r := range objects(get(derived, "actors")) {
		id, err := identityOf(r)
		if err != nil {
			return nil, err
		}
		_, hasTarget := r.Get("target_source")
		rs.actors = append(rs.actors, actorRule{prefix: str(r, "identity"), identity: id, on: get(r, "on"),
			source: strs(get(r, "source")), targetSource: strs(get(r, "target_source")), hasTarget: hasTarget,
			relationship: get(r, "relationship"), method: get(r, "method"), confidence: orDefinitive(r)})
	}
	for _, r := range objects(get(derived, "reconstruct")) {
		id, err := identityOf(r)
		if err != nil {
			return nil, err
		}
		rule := reconstructRule{name: str(r, "name"), identityName: str(r, "identity"), identity: id,
			reference: str(r, "reference"), unlessLinked: str(r, "unless_linked"), on: get(r, "on"),
			node: str(r, "node"), end: "source", relationship: get(r, "relationship"), method: get(r, "method"),
			properties: pyjson.NewObject()}
		if end, ok := r.Get("end"); ok {
			rule.end, _ = end.(string)
		}
		if obs, ok := get(r, "observed").(*pyjson.Object); ok && obs.Len() > 0 {
			rule.observed, rule.observedField, rule.observedObject = true, str(obs, "field"), get(obs, "object")
		}
		if props, ok := get(r, "properties").(*pyjson.Object); ok {
			rule.properties = props
		}
		rs.reconstruct = append(rs.reconstruct, rule)
	}
	return rs, nil
}
