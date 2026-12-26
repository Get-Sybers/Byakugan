package derive

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/superset"
)

// derivedEdge is the part every derived edge shares: its verb, its ends, and
// how it was found. The caller adds what it stands on.
func derivedEdge(ts, host, verb pyjson.Value, from, to [2]pyjson.Value, confidence, method pyjson.Value) *pyjson.Object {
	e := pyjson.NewObject()
	e.Set("timestamp", ts)
	e.Set("source_host", host)
	e.Set("relationship", verb)
	e.Set("source_object", from[0])
	e.Set("source_guid", from[1])
	e.Set("target_object", to[0])
	e.Set("target_guid", to[1])
	e.Set("confidence", confidence)
	e.Set("method", method)
	e.Set("class", superset.Derived)
	return e
}

// stands records what a derived edge stands on: the identity, which end (if
// any) is inferred, and the rows that corroborate it.
func stands(e *pyjson.Object, identityKey, inferredEnd pyjson.Value, corroboratedBy ...pyjson.Value) *pyjson.Object {
	e.Set("identity_key", identityKey)
	e.Set("inferred_end", inferredEnd)
	e.Set("corroborated_by", corroboratedBy)
	return e
}

// byObject is the events that have a guid, by object.
func byObject(events []*pyjson.Object) (map[string][]*pyjson.Object, error) {
	out := map[string][]*pyjson.Object{}
	for i, ev := range events {
		if get(ev, "guid") == nil {
			continue
		}
		obj, err := object(ev)
		if err == nil {
			_, err = event.Key(obj)
		}
		if err != nil && !errors.Is(err, event.ErrNoKey) {
			return nil, fmt.Errorf("derive: event %d: %w", i, err)
		}
		if name, ok := obj.(string); ok {
			out[name] = append(out[name], ev)
		}
	}
	return out, nil
}

// LinkEdges returns the derived links both of whose ends are observed
// (relationships.yml derived.links). It is derive.link_edges.
func LinkEdges(events []*pyjson.Object) ([]*pyjson.Object, error) {
	rs, err := load()
	if err != nil {
		return nil, err
	}
	rows, err := byObject(events)
	if err != nil {
		return nil, err
	}
	out := []*pyjson.Object{}
	linked := map[string]bool{}
	for _, rule := range rs.links {
		sources, targets := rows[rule.source], rows[rule.target]
		if len(sources) == 0 || len(targets) == 0 {
			continue
		}
		pairs := [][2]string{{rule.joinSource, rule.joinTarget}}
		if rule.identity.content {
			pairs = pairs[:0]
			for _, f := range rule.identity.fields { // strongest first
				pairs = append(pairs, [2]string{f, f})
			}
		}
		for _, pair := range pairs {
			edges, err := rule.join(sources, targets, pair[0], pair[1], linked)
			if err != nil {
				return nil, fmt.Errorf("derive: link %s: %w", rule.name, err)
			}
			out = append(out, edges...)
		}
	}
	return out, nil
}

// join links each source to the one target that carries the same value of the
// rule's identity on the same host. linked holds the pairs a stronger field
// of the same rule has already linked.
func (rule *linkRule) join(sources, targets []*pyjson.Object, sf, tf string, linked map[string]bool) ([]*pyjson.Object, error) {
	id := rule.identity
	index := map[string][]*pyjson.Object{}
	indexed := 0
	for _, t := range targets {
		held, err := valuesAt(t, tf)
		if err != nil {
			return nil, err
		}
		for _, x := range held {
			value, ok := id.value(x)
			if !ok {
				continue
			}
			indexed++
			key, err := event.Key(get(t, "source_host"), value)
			if errors.Is(err, event.ErrNoKey) {
				continue
			}
			if err != nil {
				return nil, err
			}
			index[key] = append(index[key], t)
		}
	}
	if indexed == 0 {
		return nil, nil
	}
	var out []*pyjson.Object
	for _, s := range sources {
		held, err := valuesAt(s, sf)
		if err != nil {
			return nil, err
		}
		for _, x := range held {
			value, ok := id.value(x)
			if !ok {
				continue
			}
			key, err := event.Key(get(s, "source_host"), value)
			if errors.Is(err, event.ErrNoKey) {
				continue
			}
			if err != nil {
				return nil, err
			}
			found := index[key]
			if len(found) == 0 {
				continue
			}
			var candidates []*pyjson.Object
			for _, t := range found {
				if t != s && !record.PyEq(get(t, "guid"), get(s, "guid")) {
					candidates = append(candidates, t)
				}
			}
			for _, t := range rule.disambiguate(s, candidates) {
				pair, err := event.Key(rule.name, get(s, "guid"), get(t, "guid"))
				switch {
				case errors.Is(err, event.ErrNoKey):
				case err != nil:
					return nil, err
				case linked[pair]:
					continue // a stronger hash already linked this pair
				default:
					linked[pair] = true
				}
				out = append(out, rule.edge(s, t, sf))
			}
		}
	}
	return out, nil
}

// valuesAt is the join values an event holds at a path.
func valuesAt(ev *pyjson.Object, path string) ([]pyjson.Value, error) {
	v, err := at(ev, path)
	if err != nil {
		return nil, err
	}
	return values(v), nil
}

// disambiguate is the one-to-one rule: one candidate is the link. Several are
// narrowed by the preferred pair of fields (a process's image path against a
// file's path). Still several, or none, is no link: the content node carries
// the many-to-many.
func (rule *linkRule) disambiguate(s *pyjson.Object, candidates []*pyjson.Object) []*pyjson.Object {
	if len(candidates) == 1 {
		return candidates
	}
	if !rule.prefer {
		return nil
	}
	want := get(s, rule.preferSource)
	if event.Missing(want) {
		return nil
	}
	wanted := strings.ToLower(record.PyStr(want))
	var hit []*pyjson.Object
	for _, t := range candidates {
		have := get(t, rule.preferTarget)
		if !record.Truthy(have) {
			have = ""
		}
		if strings.ToLower(record.PyStr(have)) == wanted {
			hit = append(hit, t)
		}
	}
	if len(hit) == 1 {
		return hit
	}
	return nil
}

func (rule *linkRule) edge(s, t *pyjson.Object, identityKey string) *pyjson.Object {
	ts := get(s, "timestamp")
	if !record.Truthy(ts) {
		ts = get(t, "timestamp")
	}
	e := derivedEdge(ts, get(s, "source_host"), rule.relationship,
		[2]pyjson.Value{get(s, "car_object"), get(s, "guid")}, [2]pyjson.Value{get(t, "car_object"), get(t, "guid")},
		rule.confidence, rule.method)
	return stands(e, identityKey, nil, get(s, "guid"), get(t, "guid"))
}

// inScope is whether a rule's `on` takes an event: everything, every row that
// is not a process ("spokes"), an object, or an object and an action.
func inScope(on pyjson.Value, ev *pyjson.Object) (bool, error) {
	if on == nil || on == "*" {
		return true, nil
	}
	obj, err := object(ev)
	if err != nil {
		return false, err
	}
	if on == "spokes" {
		return obj != "process", nil
	}
	name, action, _ := strings.Cut(record.PyStr(on), "/")
	if obj != name {
		return false, nil
	}
	return action == "" || get(ev, "car_action") == action, nil
}

// firstAccepted is the first of fields whose value the identity takes, and that
// value as the identity has it.
func firstAccepted(ev *pyjson.Object, fields []string, id *identity) (field, value string, ok bool) {
	for _, f := range fields {
		v := get(ev, f)
		if event.Missing(v) {
			continue
		}
		if value, ok := id.value(v); ok {
			return f, value, true
		}
	}
	return "", "", false
}

// ActorEdges returns the actor edges (relationships.yml derived.actors): a row
// whose account field holds a real SID names who acted in it. The edge runs
// from that account's content node to the row, or from account to account for
// the subject and target of an authentication. There is one edge for each
// observing row: these are events on a timeline, not a summary. It is
// derive.actor_edges.
func ActorEdges(events []*pyjson.Object) ([]*pyjson.Object, error) {
	rs, err := load()
	if err != nil {
		return nil, err
	}
	out := []*pyjson.Object{}
	for _, rule := range rs.actors {
		for i, ev := range events {
			guid := get(ev, "guid")
			if guid == nil {
				continue
			}
			in, err := inScope(rule.on, ev)
			if err != nil {
				return nil, fmt.Errorf("derive: event %d: %w", i, err)
			}
			if !in {
				continue
			}
			field, actor, ok := firstAccepted(ev, rule.source, rule.identity)
			if !ok {
				continue
			}
			var to [2]pyjson.Value
			if rule.hasTarget {
				_, target, ok := firstAccepted(ev, rule.targetSource, rule.identity)
				if !ok || target == actor {
					continue // no real target account, or the same one
				}
				to = [2]pyjson.Value{"user_account", rule.prefix + ":" + target}
			} else {
				obj, err := object(ev)
				if err != nil {
					return nil, fmt.Errorf("derive: event %d: %w", i, err)
				}
				to = [2]pyjson.Value{obj, guid}
			}
			e := derivedEdge(get(ev, "timestamp"), get(ev, "source_host"), rule.relationship,
				[2]pyjson.Value{"user_account", rule.prefix + ":" + actor}, to, rule.confidence, rule.method)
			out = append(out, stands(e, field, nil, guid))
		}
	}
	return out, nil
}
