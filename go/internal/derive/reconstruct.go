package derive

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/superset"
)

// asGuid is the guid the missing node would carry for an identity value: the
// value itself, the value as the identity has it in a pattern (a logon id becomes
// user_session-<id>), or the form the artefact mints for it (an offset
// becomes proc-<hex>). ok is false for a value that has no such guid.
func (id *identity) asGuid(v pyjson.Value) (guid string, ok bool, err error) {
	switch {
	case id.guidForm == "":
		return record.PyStr(v), true, nil
	case strings.Contains(id.guidForm, "{value}"):
		value, ok := id.value(v)
		return strings.ReplaceAll(id.guidForm, "{value}", value), ok, nil
	}
	if f, isFloat := v.(float64); isFloat && math.IsInf(f, 0) {
		return "", false, errors.New("cannot convert an infinite float to an integer")
	}
	n, ok := record.PyInt(v)
	if !ok {
		return "", false, nil
	}
	return strings.ReplaceAll(id.guidForm, "{hex}", n.Text(16)), true, nil
}

// inferred is the nodes being reconstructed, and the rules that inferred each.
type inferred struct {
	nodes table
	rules map[*pyjson.Object][]string
}

// node is the inferred node of a host and guid, made on first reference.
func (in *inferred) node(rule *reconstructRule, host pyjson.Value, guid string, ref pyjson.Value) (*pyjson.Object, error) {
	key, err := event.Key(host, guid)
	if err != nil && !errors.Is(err, event.ErrNoKey) {
		return nil, err
	}
	if err == nil {
		if n := in.nodes.find(key); n != nil {
			return n, nil
		}
	}
	n := pyjson.NewObject()
	n.Set("node_id", guid)
	n.Set("source_host", host)
	n.Set("object", rule.node)
	n.Set("identity_key", rule.identityName)
	n.Set("identity_value", record.PyStr(ref))
	n.Set("method", rule.method)
	n.Set("corroborated_by", []pyjson.Value{})
	n.Set("properties", pyjson.NewObject())
	n.Set("first_seen", nil)
	n.Set("last_seen", nil)
	in.nodes.add(key, n)
	return n, nil
}

// Reconstruct returns the inferred nodes and the derived edges that end on
// them (relationships.yml derived.reconstruct). observed is what the source's
// records are, from observedSet. It is derive.reconstruct.
func Reconstruct(events []*pyjson.Object, observed map[string]bool) (nodes, edges []*pyjson.Object, err error) {
	rs, err := load()
	if err != nil {
		return nil, nil, err
	}
	in := &inferred{rules: map[*pyjson.Object][]string{}}
	edges = []*pyjson.Object{}
	for r := range rs.reconstruct {
		rule := &rs.reconstruct[r]
		for i, ev := range events {
			edge, err := rule.infer(in, ev, observed)
			if err != nil {
				return nil, nil, fmt.Errorf("derive: %s: event %d: %w", rule.name, i, err)
			}
			if edge != nil {
				edges = append(edges, edge)
			}
		}
	}
	nodes = []*pyjson.Object{}
	for _, n := range in.nodes.list {
		by, _ := get(n, "corroborated_by").([]pyjson.Value)
		n.Set("reason", strings.Join(in.rules[n], "+")+": referenced by "+strconv.Itoa(len(by))+
			" observed record(s) via "+record.PyStr(get(n, "identity_key"))+"; no "+record.PyStr(get(n, "object"))+
			" event observed (reconstructed, not evidence)")
		nodes = append(nodes, n)
	}
	return nodes, edges, nil
}

// infer is one rule over one event: the edge to the node the event refers to,
// when no record is that node, or nil.
func (rule *reconstructRule) infer(in *inferred, ev *pyjson.Object, observed map[string]bool) (*pyjson.Object, error) {
	if scoped, err := inScope(rule.on, ev); err != nil || !scoped {
		return nil, err
	}
	ref, err := at(ev, rule.reference)
	if err != nil {
		return nil, err
	}
	guid := get(ev, "guid")
	if event.Missing(ref) || guid == nil {
		return nil, nil
	}
	if _, ok := rule.identity.value(ref); !ok {
		return nil, nil
	}
	if rule.unlessLinked != "" {
		linked, err := at(ev, rule.unlessLinked)
		if err != nil || !event.Missing(linked) {
			return nil, err // the cascade found it: it is observed
		}
	}
	host := get(ev, "source_host")
	missing, ok, err := rule.identity.asGuid(ref)
	if err != nil || !ok || missing == record.PyStr(guid) {
		return nil, err // unusable, or the event refers to itself
	}
	key, err := event.Key(host, rule.node, missing)
	if err != nil && !errors.Is(err, event.ErrNoKey) {
		return nil, err
	}
	if err == nil && observed[key] {
		return nil, nil
	}
	obj, err := object(ev)
	if err != nil {
		return nil, err
	}
	seenBy, seenAs := guid, obj
	if rule.observed {
		if seenBy, seenAs = get(ev, rule.observedField), rule.observedObject; event.Missing(seenBy) {
			return nil, nil
		}
	}
	node, err := in.node(rule, host, missing, ref)
	if err != nil {
		return nil, err
	}
	if names := in.rules[node]; !contains(names, rule.name) {
		in.rules[node] = append(names, rule.name)
	}
	if by, _ := get(node, "corroborated_by").([]pyjson.Value); !record.PyIn(seenBy, by) {
		node.Set("corroborated_by", append(by, seenBy))
	}
	if err := seen(node, get(ev, "timestamp")); err != nil {
		return nil, err
	}
	if err := rule.describe(node, ev); err != nil {
		return nil, err
	}
	verb := rule.relationship
	if verb == "spoke_owner" {
		if verb, err = superset.SpokeVerb(obj, get(ev, "car_action")); err != nil {
			return nil, err
		}
	}
	from, to := [2]pyjson.Value{rule.node, missing}, [2]pyjson.Value{seenAs, seenBy}
	if rule.end != "source" {
		from, to = to, from
	}
	e := derivedEdge(get(ev, "timestamp"), host, verb, from, to, "inferred", rule.method)
	return stands(e, rule.identityName, rule.end, seenBy), nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// describe gives an inferred node what the event says about it. The first
// value of a property is kept; a later one that differs is recorded as a
// conflict, never written over it.
func (rule *reconstructRule) describe(node, ev *pyjson.Object) error {
	props, _ := get(node, "properties").(*pyjson.Object)
	for _, name := range rule.properties.Keys() {
		path, _ := get(rule.properties, name).(string)
		v, err := at(ev, path)
		if err != nil {
			return err
		}
		if event.Missing(v) {
			continue
		}
		have := get(props, name)
		if event.Missing(have) {
			props.Set(name, v)
			continue
		}
		if record.PyStr(have) == record.PyStr(v) {
			continue
		}
		conflicts, ok := get(props, "conflicts").(*pyjson.Object)
		if !ok {
			if _, present := props.Get("conflicts"); present {
				return errors.New("the node's conflicts property is not an object")
			}
			conflicts = pyjson.NewObject()
			props.Set("conflicts", conflicts)
		}
		others, _ := get(conflicts, name).([]pyjson.Value)
		if _, present := conflicts.Get(name); !present {
			others = []pyjson.Value{}
			conflicts.Set(name, others)
		}
		if !record.PyIn(v, others) {
			conflicts.Set(name, append(others, v))
		}
	}
	return nil
}
