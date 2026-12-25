// Package verify is the port of byakugan/verify.py: the run-through over a
// written CAR tree. It reads what a build wrote, one car_<object>.jsonl for
// each object and car_relationships.jsonl, and checks it: every object that
// has rows has its key fields filled, its values are sane (an IP is an IP, a
// port is a port, a SID is a SID, an action is one the model gives the
// object), every row names the one artefact it came from, and every edge
// names both its ends and a verb the model declares.
//
// The report, its tally and the exit code are the Python module's, line for
// line. They were recorded before that module was retired (testdata/), and
// verify_test.go replays them.
package verify

import (
	"fmt"
	"math/big"
	"net/netip"
	"sort"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/readers"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/rules"
)

// Objects are the model's CAR objects, in model order: one
// car_<object>.jsonl each, for each source. The model is embedded and its own
// tests hold it readable, so a model that does not load is no object here and
// an error where a check asks for it (modelActions).
func Objects() []string {
	model, err := carmodel.Load()
	if err != nil {
		return nil
	}
	return model.Names()
}

// Relationships names the edges' file, car_relationships.jsonl.
const Relationships = "relationships"

// all stands for the rows of every object together.
const all = "*"

// CarFiles returns every car_<obj>.jsonl under carDir, one for each source
// that produced the object, in order.
func CarFiles(carDir, obj string) []string {
	name := "car_" + obj + ".jsonl"
	var out []string
	pypath.Walk(carDir, func(dir string, files []string) {
		for _, f := range files {
			if f == name {
				out = append(out, pypath.Join(dir, name))
			}
		}
	})
	sort.Strings(out)
	return out
}

// LoadRows returns the rows of one object across every source: one for each
// line that holds a JSON object. A blank line, a line that does not parse and
// a file that cannot be opened are passed over, and bytes that are not UTF-8
// are read as U+FFFD.
func LoadRows(carDir, obj string) []*pyjson.Object {
	var rows []*pyjson.Object
	for _, path := range CarFiles(carDir, obj) {
		_ = readers.Lines(path, func(line string) error {
			text := record.Strip(line)
			if text == "" {
				return nil
			}
			if v, err := pyjson.DecodeString(text); err == nil {
				if row, ok := v.(*pyjson.Object); ok {
					rows = append(rows, row)
				}
			}
			return nil
		})
	}
	return rows
}

// Present reports whether carDir holds a written tree: a file of any object,
// or of the relationships.
func Present(carDir string) bool {
	for _, obj := range append(Objects(), Relationships) {
		if len(CarFiles(carDir, obj)) > 0 {
			return true
		}
	}
	return false
}

// get is row.get(field): nil for a field the row does not have.
func get(row *pyjson.Object, field string) pyjson.Value {
	v, _ := row.Get(field)
	return v
}

// Empty is CAR's notion of unset: null or a blank string. A number-like field
// is a string, the value as it was recorded, so "0" is a value.
func Empty(v pyjson.Value) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && record.Strip(s) == ""
}

// Int reads a numeric field in either of the encodings a Windows pid comes
// in, decimal and 0x-hex. ok is false for anything else.
func Int(v pyjson.Value) (n *big.Int, ok bool) {
	s := record.Strip(record.PyStr(v))
	if n, ok = record.PyIntParse(s, 10); ok {
		return n, true
	}
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		return record.PyIntParse(s, 16)
	}
	return nil, false
}

// PortOutOfRange reports whether v is a number that no port can be.
func PortOutOfRange(v pyjson.Value) bool {
	n, ok := Int(v)
	return ok && (n.Sign() < 0 || n.Cmp(maxPort) > 0)
}

var maxPort = big.NewInt(65535)

// asLetter is the lower-case ASCII letter or digit that r is under Python's
// re.IGNORECASE, or 0: beyond ASCII that is the dotted and the dotless i, the
// long s and the Kelvin sign.
func asLetter(r rune) byte {
	switch {
	case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		return byte(r)
	case r >= 'A' && r <= 'Z':
		return byte(r) + 'a' - 'A'
	case r == 0x130, r == 0x131:
		return 'i'
	case r == 0x17f:
		return 's'
	case r == 0x212a:
		return 'k'
	}
	return 0
}

// HasTerm reports whether text holds term as a whole term, whatever its case:
// with no letter or digit against either end of it. "memory" is in
// "anamnesis_memory_pslist" and not in "memoryless". term is lower-case
// ASCII.
func HasTerm(text, term string) bool {
	rs := []rune(text)
	for i := 0; i+len(term) <= len(rs); i++ {
		if i > 0 && asLetter(rs[i-1]) != 0 {
			continue
		}
		j := 0
		for j < len(term) && asLetter(rs[i+j]) == term[j] {
			j++
		}
		if j == len(term) && (i+j == len(rs) || asLetter(rs[i+j]) == 0) {
			return true
		}
	}
	return false
}

// IsIPLiteral reports whether v is an IPv4 or IPv6 address as Python's
// ipaddress reads one: parsed, not matched against a set of characters, so
// 999.999.999.999 and 12345 are not addresses.
func IsIPLiteral(v pyjson.Value) bool {
	s := record.Strip(record.PyStr(v))
	// ipaddress takes a zone only without a second percent sign, and no
	// slash anywhere; netip takes both in a zone.
	if _, zone, zoned := strings.Cut(s, "%"); strings.Contains(s, "/") || (zoned && strings.Contains(zone, "%")) {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// A Checker runs the checks over one tree and keeps the tally.
type Checker struct {
	CarDir                             string
	Passed, Failed, Skipped            int
	Lines                              []string
	OSFamiliesCovered, OSFamiliesTotal int

	rows map[string][]*pyjson.Object
}

type pred func(row *pyjson.Object) (bool, error)

func (c *Checker) objectRows(obj string) []*pyjson.Object {
	if obj == all {
		var out []*pyjson.Object
		for _, o := range Objects() {
			out = append(out, c.objectRows(o)...)
		}
		return out
	}
	rows, ok := c.rows[obj]
	if !ok {
		rows = LoadRows(c.CarDir, obj)
		c.rows[obj] = rows
	}
	return rows
}

// RowCount is how many rows the run-through read: those of every object.
func (c *Checker) RowCount() int { return len(c.objectRows(all)) }

func (c *Checker) count(obj string, p pred) (int, error) {
	n := 0
	for _, row := range c.objectRows(obj) {
		if p == nil {
			n++
			continue
		}
		hit, err := p(row)
		if err != nil {
			return 0, err
		}
		if hit {
			n++
		}
	}
	return n, nil
}

func (c *Checker) pass(desc string) {
	c.Passed++
	c.Lines = append(c.Lines, "    ✓ "+desc)
}

func (c *Checker) fail(desc string) {
	c.Failed++
	c.Lines = append(c.Lines, "    ✗ "+desc)
}

func (c *Checker) skip(desc string) {
	c.Skipped++
	c.Lines = append(c.Lines, "    ○ "+desc+" (object not exercised)")
}

func (c *Checker) section(title string) { c.Lines = append(c.Lines, "\n── "+title) }

func (c *Checker) check(ok bool, desc string) {
	if ok {
		c.pass(desc)
	} else {
		c.fail(desc)
	}
}

// has passes when at least one row of obj meets p.
func (c *Checker) has(obj string, p pred, desc string) error {
	got, err := c.count(obj, p)
	if err != nil {
		return err
	}
	if got >= 1 {
		c.pass(fmt.Sprintf("%s (%d >= 1)", desc, got))
	} else {
		c.fail(fmt.Sprintf("%s (got %d, wanted >= 1)", desc, got))
	}
	return nil
}

// zero passes when no row of obj meets p.
func (c *Checker) zero(obj string, p pred, desc string) error {
	got, err := c.count(obj, p)
	if err != nil {
		return err
	}
	if got == 0 {
		c.pass(desc + " (0)")
	} else {
		c.fail(fmt.Sprintf("%s (got %d, wanted 0)", desc, got))
	}
	return nil
}

func (c *Checker) hasRows(obj string, p pred) (bool, error) {
	n, err := c.count(obj, p)
	return n >= 1, err
}

// plain turns a test that cannot fail into a pred.
func plain(test func(row *pyjson.Object) bool) pred {
	return func(row *pyjson.Object) (bool, error) { return test(row), nil }
}

// isStr is Python's v == s for a string s: only that string equals it.
func isStr(v pyjson.Value, s string) bool {
	x, ok := v.(string)
	return ok && x == s
}

// inSet is Python's `v in set_of_strings`, which hashes v: a list or an
// object cannot be hashed, and Python raises.
func inSet(v pyjson.Value, set map[string]bool) (bool, error) {
	switch x := v.(type) {
	case string:
		return set[x], nil
	case []pyjson.Value:
		return false, fmt.Errorf("unhashable type: 'list'")
	case *pyjson.Object:
		return false, fmt.Errorf("unhashable type: 'dict'")
	}
	return false, nil
}

// modelActions is the actions the model gives each object.
func modelActions() (map[string]map[string]bool, error) {
	model, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]bool{}
	for _, obj := range model.Objects() {
		set := map[string]bool{}
		for _, a := range obj.Actions {
			set[a] = true
		}
		out[obj.Name] = set
	}
	return out, nil
}

// members is the values of v when it is a mapping, and nothing otherwise:
// Python's `(v or {}).values()` where v is a mapping or absent.
func members(v pyjson.Value) []pyjson.Value {
	o, ok := v.(*pyjson.Object)
	if !ok {
		return nil
	}
	out := make([]pyjson.Value, 0, o.Len())
	for _, k := range o.Keys() {
		out = append(out, get(o, k))
	}
	return out
}

// relationshipVocab is the verbs the model can emit and the names its
// registry gives association properties, read from the rules the engine
// reads: the spoke owners, the default verb and the edges of the cascade, and
// the derived links, reconstructions and actors.
func relationshipVocab() (verbs, props map[string]bool, err error) {
	cascade, err := rules.Cascade()
	if err != nil {
		return nil, nil, err
	}
	declared, err := rules.Load()
	if err != nil {
		return nil, nil, err
	}
	verbs, props = map[string]bool{}, map[string]bool{}
	add := func(v pyjson.Value) {
		if s, ok := v.(string); ok && s != "" {
			verbs[s] = true
		}
	}
	for _, owners := range members(get(cascade, "spoke_owner")) {
		for _, v := range members(owners) {
			add(v)
		}
	}
	add(get(cascade, "default_spoke_verb"))
	for _, v := range members(get(cascade, "edges")) {
		add(v)
	}
	derived, _ := get(declared, "derived").(*pyjson.Object)
	if derived == nil {
		derived = pyjson.NewObject()
	}
	for _, group := range []string{"links", "reconstruct", "actors"} {
		list, _ := get(derived, group).([]pyjson.Value)
		for _, item := range list {
			if rule, ok := item.(*pyjson.Object); ok && !isStr(get(rule, "relationship"), "spoke_owner") {
				add(get(rule, "relationship"))
			}
		}
	}
	for _, spec := range members(get(cascade, "association_properties")) {
		switch x := spec.(type) {
		case *pyjson.Object:
			for _, k := range x.Keys() {
				props[k] = true
			}
		case []pyjson.Value:
			for _, k := range x {
				if s, ok := k.(string); ok {
					props[s] = true
				}
			}
		}
	}
	return verbs, props, nil
}

// class is the edge's class, declared when it names none.
func class(row *pyjson.Object) pyjson.Value {
	if v := get(row, "class"); record.Truthy(v) {
		return v
	}
	return "declared"
}

// Run runs the whole run-through over the tree at carDir. It fails only where
// the Python module raises: on an action or a verb that is a list or an
// object.
func Run(carDir string) (*Checker, error) {
	c := &Checker{CarDir: pypath.Realpath(carDir), rows: map[string][]*pyjson.Object{}}
	steps := []func(*Checker) error{preflight, objects, values, relationships, coverage}
	for _, step := range steps {
		if err := step(c); err != nil {
			return nil, fmt.Errorf("verify: %w", err)
		}
	}
	return c, nil
}

func preflight(c *Checker) error {
	c.section("Preflight")
	files := 0
	for _, obj := range Objects() {
		files += len(CarFiles(c.CarDir, obj))
	}
	c.check(files >= 1, fmt.Sprintf("materialised CAR present under %s (%d car_<object>.jsonl file(s))", c.CarDir, files))
	return c.has(all, nil, "the cross-object CAR timeline (union of the objects) has rows")
}

// objects checks, for each object that has rows, that every row names its
// artefact and carries an action the model gives the object.
func objects(c *Checker) error {
	actions, err := modelActions()
	if err != nil {
		return err
	}
	for _, obj := range Objects() {
		if exercised, _ := c.hasRows(obj, nil); !exercised {
			c.skip(obj)
			continue
		}
		c.section(fmt.Sprintf("%s (car_%s.jsonl)", obj, obj))
		// source_host is not asked for: an artefact with no host identity, a
		// Linux utmp or a network capture, honestly has none.
		if err := c.zero(obj, plain(func(r *pyjson.Object) bool { return Empty(get(r, "source_artefact")) }),
			obj+": every row traces to one artefact (source_artefact)"); err != nil {
			return err
		}
		if err := c.zero(obj, plain(func(r *pyjson.Object) bool { return Empty(get(r, "car_action")) }),
			obj+": every row has a car_action"); err != nil {
			return err
		}
		vocab := actions[obj]
		if len(vocab) == 0 {
			continue
		}
		// an empty action is counted above, not twice
		if err := c.zero(obj, func(r *pyjson.Object) (bool, error) {
			action := get(r, "car_action")
			if Empty(action) {
				return false, nil
			}
			known, err := inSet(action, vocab)
			return !known, err
		}, fmt.Sprintf("%s: car_action in the model's %s vocabulary", obj, obj)); err != nil {
			return err
		}
	}
	return nil
}

// filled is a test for rows whose field is not empty.
func filled(field string) pred {
	return plain(func(r *pyjson.Object) bool { return !Empty(get(r, field)) })
}

// values checks the values of the objects that have rows.
func values(c *Checker) error {
	type check struct {
		zero bool
		p    pred
		desc string
	}
	badIP := func(field string) pred {
		return plain(func(r *pyjson.Object) bool { return !Empty(get(r, field)) && !IsIPLiteral(get(r, field)) })
	}
	for _, group := range []struct {
		obj    string
		checks []check
	}{
		{"process", []check{
			{false, plain(func(r *pyjson.Object) bool {
				return isStr(get(r, "car_action"), "create") && !Empty(get(r, "command_line"))
			}), "process: command_line populated on create"},
			{true, plain(func(r *pyjson.Object) bool {
				return !Empty(get(r, "sid")) && !strings.HasPrefix(record.PyStr(get(r, "sid")), "S-1-")
			}), "process: sid is a Windows SID (S-1-...)"},
			{true, plain(func(r *pyjson.Object) bool {
				_, numeric := Int(get(r, "pid"))
				return !Empty(get(r, "pid")) && !numeric
			}), "process: pid is numeric where present"},
		}},
		{"flow", []check{
			{true, badIP("src_ip"), "flow: src_ip is a valid IP literal"},
			{true, badIP("dest_ip"), "flow: dest_ip is a valid IP literal"},
			{true, plain(func(r *pyjson.Object) bool {
				return !Empty(get(r, "dest_port")) && PortOutOfRange(get(r, "dest_port"))
			}), "flow: dest_port within 0..65535"},
		}},
		{"registry", []check{{false, filled("key"), "registry: key populated"}}},
		{"user_session", []check{{false, filled("user"), "user_session: user populated"}}},
		{"file", []check{{false, filled("file_path"), "file: file_path populated"}}},
	} {
		if exercised, _ := c.hasRows(group.obj, nil); !exercised {
			continue
		}
		c.section(group.obj + " — value sanity")
		for _, ch := range group.checks {
			run := c.has
			if ch.zero {
				run = c.zero
			}
			if err := run(group.obj, ch.p, ch.desc); err != nil {
				return err
			}
		}
	}
	return nil
}

// relationships checks the edges: both ends, a verb the model declares, a
// class, a confidence word that fits the class, and properties the registry
// names.
func relationships(c *Checker) error {
	if exercised, _ := c.hasRows(Relationships, nil); !exercised {
		c.skip("relationships (car_relationships empty)")
		return nil
	}
	verbs, props, err := relationshipVocab()
	if err != nil {
		return err
	}
	c.section("relationships (superset edges)")
	for _, ch := range []struct {
		p    pred
		desc string
	}{
		{plain(func(r *pyjson.Object) bool {
			return Empty(get(r, "source_guid")) || Empty(get(r, "target_guid"))
		}), "relationships: every edge names a source and target guid"},
		{plain(func(r *pyjson.Object) bool { return Empty(get(r, "relationship")) }),
			"relationships: every edge has a verb"},
		{plain(func(r *pyjson.Object) bool {
			return !isStr(class(r), "declared") && !isStr(class(r), "derived")
		}), "relationships: class in {declared, derived}"},
		// The declared cascade's confidence words are a closed set. A derived
		// edge's word is its rule's own, but never missing.
		{plain(func(r *pyjson.Object) bool {
			word := get(r, "confidence")
			return isStr(class(r), "declared") && record.Truthy(word) &&
				!isStr(word, "definitive") && !isStr(word, "heuristic")
		}), "relationships: declared confidence in {definitive, heuristic}"},
		{plain(func(r *pyjson.Object) bool {
			return isStr(get(r, "class"), "derived") && Empty(get(r, "confidence"))
		}), "relationships: a derived edge names its confidence word"},
		{func(r *pyjson.Object) (bool, error) {
			verb := get(r, "relationship")
			if Empty(verb) {
				return false, nil
			}
			known, err := inSet(verb, verbs)
			return !known, err
		}, "relationships: every verb is one the model declares"},
		{plain(func(r *pyjson.Object) bool {
			p := get(r, "properties")
			_, mapping := p.(*pyjson.Object)
			return p != nil && !isStr(p, "") && !mapping
		}), "relationships: properties is a mapping or null"},
		{plain(func(r *pyjson.Object) bool {
			p, mapping := get(r, "properties").(*pyjson.Object)
			if !mapping {
				return false
			}
			for _, k := range p.Keys() {
				if !props[k] {
					return true
				}
			}
			return false
		}), "relationships: association property names are registry-declared"},
	} {
		if err := c.zero(Relationships, ch.p, ch.desc); err != nil {
			return err
		}
	}
	return nil
}

// coverage lists the OS families the tree's rows come from.
func coverage(c *Checker) error {
	c.section("OS-family coverage (what this run actually exercised)")
	artefact := func(r *pyjson.Object) string {
		if v := get(r, "source_artefact"); record.Truthy(v) {
			return record.PyStr(v)
		}
		return ""
	}
	oneOf := func(names ...string) pred {
		return plain(func(r *pyjson.Object) bool {
			a := artefact(r)
			for _, n := range names {
				if a == n {
					return true
				}
			}
			return false
		})
	}
	for _, family := range []struct {
		name string
		p    pred
	}{
		{"Windows (event logs: Sysmon/Security)",
			oneOf("evtx_sysmon", "evtx_security", "evtx_process", "evtx_services", "evtx_bits", "evtx_rdp")},
		{"Windows (memory: Anamnesis)", plain(func(r *pyjson.Object) bool {
			return HasTerm(artefact(r), "memory") || HasTerm(artefact(r), "anamnesis")
		})},
		{"Linux/Unix (utmp/ssh/cron)", oneOf("l2t_utmp", "l2t_text")},
		{"macOS (utmpx/fseventsd)", oneOf("l2t_utmpx", "plaso_fseventsd")},
		{"Network capture (Zeek)", plain(func(r *pyjson.Object) bool { return strings.HasPrefix(artefact(r), "zeek") })},
	} {
		covered, _ := c.hasRows(all, family.p)
		mark := "○"
		if covered {
			mark = "●"
			c.OSFamiliesCovered++
		}
		c.OSFamiliesTotal++
		c.Lines = append(c.Lines, "    "+mark+" "+family.name)
	}
	return nil
}

// Failures returns the descriptions of the checks that failed, in report
// order.
func Failures(c *Checker) []string {
	var out []string
	for _, line := range c.Lines {
		if text := record.Strip(line); strings.HasPrefix(text, "✗") {
			out = append(out, text[len("✗ "):])
		}
	}
	return out
}

// Report is the report of one run: every check's line, the tally and the
// verdict.
func Report(c *Checker) string {
	bar := strings.Repeat("=", 43)
	lines := append(append([]string{}, c.Lines...),
		"\n"+bar,
		fmt.Sprintf("  passed: %-4d failed: %-4d not-exercised: %d", c.Passed, c.Failed, c.Skipped),
		bar)
	if c.Failed > 0 {
		lines = append(lines, "  ❌ CAR run-through FAILED — a CAR field held a wrong/unpopulated/out-of-vocabulary value.")
	} else {
		lines = append(lines, "  ✅ CAR run-through passed — populated, value-sane, traceable materialised CAR.")
	}
	return strings.Join(lines, "\n") + "\n"
}
