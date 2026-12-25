// Package sigma is the port of byakugan/sigma.py: Sigma detection over CAR
// rows. A Sigma rule is written against the events of one log source. Here
// its `logsource.category` names the CAR object it runs over
// (`process_creation` is the `process` table), its `detection` fields name
// CAR columns, through the map the engine's own artefact maps give
// (`CommandLine` is `command_line`), and its `tags` (`attack.t1059.001`) are
// its ATT&CK coverage.
//
// A rule compiles to an analytics.Analytic, the shape the pinned MITRE CAR
// analytics compile to, so both corpora run through one behaviour engine. A
// rule whose category is not a CAR object, that names no technique, or whose
// condition does not read is put off and counted, with the reason: never run
// in part.
//
// What compiles: named selections of `field|modifier: value` (contains,
// startswith, endswith, re, or the whole value; a list of values is any of
// them, and all of them with `|all`), and a condition of and, or, not,
// parentheses, `N of sel*` and `all of them`. A modifier that transforms the
// value in a way CAR text cannot answer (base64, cidr, utf16) makes its test
// fail: never a loose match.
//
// Sigma rules are YAML and this module reads none. They arrive as JSON, one
// rule a line, from SSOT/utils/import/detections_sigma/rules.py.
//
// What the Python module answered was recorded before it was retired
// (testdata/), and sigma_test.go replays it.
package sigma

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/Get-Sybers/Byakugan/go/internal/analytics"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pyre"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

//go:embed sigma_fields.json
var rawFields []byte

// logsource is the CAR object and action a Sigma category runs over. Only a
// category listed here can run.
var logsource = map[string][2]string{
	"process_creation": {"process", "create"}, "process_access": {"process", "access"},
	"process_termination": {"process", "terminate"}, "network_connection": {"flow", "start"},
	"dns_query": {"flow", "message"}, "image_load": {"module", "load"}, "driver_load": {"driver", "load"},
	"file_event": {"file", "create"}, "create_stream_hash": {"file", "create"}, "file_change": {"file", "modify"},
	"file_delete": {"file", "delete"}, "registry_set": {"registry", "modify"}, "registry_add": {"registry", "create"},
	"registry_event": {"registry", "modify"}, "registry_delete": {"registry", "delete"},
	"create_remote_thread": {"thread", "remote_create"},
}

// supplement is the fields no map reads directly: Sysmon's one `Hashes`
// string is split into the hash columns, so a rule over a digest tests all
// three.
var supplement = map[string][]string{
	"Hashes": {"sha256_hash", "sha1_hash", "md5_hash"}, "Hash": {"sha256_hash", "sha1_hash", "md5_hash"},
	"md5": {"md5_hash"}, "sha1": {"sha1_hash"}, "sha256": {"sha256_hash"}, "Imphash": {"imphash"},
}

// gateOnly are the fields that only say which log a record came from. Over
// CAR they mean nothing, and a selection of nothing else holds.
var gateOnly = set("eventid", "channel", "provider", "provider_name", "computer", "eventrecordid", "task", "opcode", "level", "keywords")

// unsupported are the modifiers whose transform CAR text cannot answer.
var unsupported = set("base64", "base64offset", "cidr", "utf16", "utf16le", "utf16be", "wide", "gzip")

// tactics is the ATT&CK tactic id of each tactic name a rule can be tagged
// with.
var tactics = map[string]string{
	"reconnaissance": "TA0043", "resource-development": "TA0042", "initial-access": "TA0001", "execution": "TA0002",
	"persistence": "TA0003", "privilege-escalation": "TA0004", "defense-evasion": "TA0005", "credential-access": "TA0006",
	"discovery": "TA0007", "lateral-movement": "TA0008", "collection": "TA0009", "command-and-control": "TA0011",
	"exfiltration": "TA0010", "impact": "TA0040",
}

func set(names ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out
}

func get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

var (
	fieldsOnce sync.Once
	fields     map[string]map[string][]string
	errFields  error
)

// fieldMap is, for each object, the CAR columns each source field lands in.
func fieldMap() (map[string]map[string][]string, error) {
	fieldsOnce.Do(func() {
		v, err := pyjson.Decode(rawFields)
		if err != nil {
			errFields = fmt.Errorf("sigma: the embedded field map does not read: %w", err)
			return
		}
		doc, _ := v.(*pyjson.Object)
		if doc == nil {
			errFields = fmt.Errorf("sigma: the embedded field map is not an object")
			return
		}
		byObject, ok := get(doc, "fields").(*pyjson.Object)
		if !ok {
			errFields = fmt.Errorf("sigma: the embedded field map has no fields")
			return
		}
		fields = map[string]map[string][]string{}
		for _, obj := range byObject.Keys() {
			table, _ := get(byObject, obj).(*pyjson.Object)
			fields[obj] = map[string][]string{}
			for _, field := range table.Keys() {
				for _, c := range get(table, field).([]pyjson.Value) {
					fields[obj][field] = append(fields[obj][field], c.(string))
				}
			}
		}
	})
	return fields, errFields
}

// columns is the CAR columns a rule's field is read from over obj, with the
// field's own name last: a field a map kept only in the native record is
// still found there.
func columns(field, obj string) []string {
	out := append([]string{}, fields[obj][field]...)
	for _, c := range supplement[field] {
		known := false
		for _, have := range out {
			known = known || have == c
		}
		if !known {
			out = append(out, c)
		}
	}
	return append(out, field)
}

func unset(v pyjson.Value) bool {
	s, isStr := v.(string)
	return v == nil || (isStr && s == "")
}

// value is the first value a rule's field has on a row, or nil.
func value(row *pyjson.Object, field, obj string) pyjson.Value {
	for _, c := range columns(field, obj) {
		if v := analytics.Field(row, c); !unset(v) {
			return v
		}
	}
	return nil
}

// body is a Sigma value as the body of a pattern. Only Sigma's own stars and
// question marks are wildcards, and a backslash before one makes it itself.
// Everything else is the character it is, a percent sign included: a value
// such as `%windir:~-1,1%` is text to find.
func body(value string) string {
	var b strings.Builder
	rs := []rune(analytics.Fold(value))
	for i := 0; i < len(rs); i++ {
		switch c := rs[i]; {
		case c == '\\' && i+1 < len(rs) && (rs[i+1] == '*' || rs[i+1] == '?'):
			i++
			b.WriteString(regexp.QuoteMeta(string(rs[i])))
		case c == '*':
			b.WriteString(".*")
		case c == '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String()
}

// pythonRejects are the constructs Go's patterns have and Python's do not.
// Python refuses a rule's pattern that holds one, and the rule's test then
// never holds.
var pythonRejects = regexp.MustCompile(`\\[zCQEpP]|\\x\{|\(\?<[^=!]`)

// Unreadable reports whether a rule's pattern cannot run in this engine: one
// Python's re reads and Go's does not, such as a lookaround or a
// backreference. A pattern neither reads is not one: no engine runs it.
func Unreadable(pattern string) bool {
	if pythonRejects.MatchString(pattern) {
		return false
	}
	_, err := pyre.Compile("(?i)" + analytics.Fold(pattern))
	return err != nil && pythonOnly.MatchString(pattern)
}

// unread holds the patterns of compiled rules that cannot run here.
var unread = map[string]bool{}

// UnreadablePatterns returns the patterns met while compiling rules that this
// engine cannot run, in order. A rule that tests one is less than it was
// written to be, so whoever runs a corpus is told.
func UnreadablePatterns() []string {
	out := make([]string, 0, len(unread))
	for p := range unread {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// pythonOnly are the constructs Python's patterns have and Go's do not.
var pythonOnly = regexp.MustCompile(`\(\?(?:[=!>#(]|<[=!]|P=|[a-zA-Z]*x)|\\[1-9]|[+*?}]\+`)

type matcher func(text string) bool

func never(string) bool { return false }

// matcherFor is the test of one value under a modifier.
func matcherFor(mode, value string) matcher {
	if mode == "re" {
		if pythonRejects.MatchString(value) {
			return never
		}
		rx, err := pyre.Compile("(?i)" + analytics.Fold(value))
		if err != nil { // a pattern that does not compile matches nothing
			if pythonOnly.MatchString(value) {
				unread[value] = true
			}
			return never
		}
		return func(text string) bool { return rx.Matches(analytics.Fold(text)) }
	}
	pattern := map[string]string{
		"contains": `(?i)` + body(value), "startswith": `(?i)\A(?:` + body(value) + `)`, "endswith": `(?i)(?:` + body(value) + `)\z`,
	}[mode]
	if pattern == "" {
		// The whole value. A value with no path separator is also tried
		// against the name alone, as the analytics try it: the engine fills
		// a name's column with the full path.
		whole, err := analytics.Anchored(body(value), false)
		if err != nil {
			return never
		}
		bare := !strings.ContainsAny(value, `\/`)
		return func(text string) bool {
			text = analytics.Fold(text)
			return whole.MatchString(text) || (bare && whole.MatchString(analytics.Basename(text)))
		}
	}
	rx, err := regexp.Compile(pattern)
	if err != nil {
		return never
	}
	return func(text string) bool { return rx.MatchString(analytics.Fold(text)) }
}

type pred func(row *pyjson.Object) bool

func no(*pyjson.Object) bool { return false }

// leaf is one `field|modifiers: value` of a selection.
func leaf(field string, mods []string, wanted pyjson.Value, obj string) pred {
	has := map[string]bool{}
	for _, m := range mods {
		if has[strings.ToLower(m)] = true; unsupported[strings.ToLower(m)] {
			return no
		}
	}
	mode := "exact"
	switch {
	case has["re"] || has["regex"]:
		mode = "re"
	case has["contains"] || has["windash"]: // windash is read as contains
		mode = "contains"
	case has["startswith"]:
		mode = "startswith"
	case has["endswith"]:
		mode = "endswith"
	}
	wants, isList := wanted.([]pyjson.Value)
	if !isList {
		wants = []pyjson.Value{wanted}
	}
	var matchers []matcher
	for _, w := range wants {
		if w != nil {
			matchers = append(matchers, matcherFor(mode, record.PyStr(w)))
		}
	}
	if len(matchers) == 0 {
		return no
	}
	all := has["all"]
	return func(row *pyjson.Object) bool {
		v := value(row, field, obj)
		if v == nil {
			return false
		}
		text := record.PyStr(v)
		for _, m := range matchers {
			if m(text) != all {
				return !all
			}
		}
		return all
	}
}

// selection is one named block of a rule's detection: a mapping holds when
// every field of it does, a list when any of its blocks does.
func selection(block pyjson.Value, obj string) pred {
	switch b := block.(type) {
	case []pyjson.Value:
		parts := make([]pred, len(b))
		for i, sub := range b {
			parts[i] = selection(sub, obj)
		}
		return func(row *pyjson.Object) bool {
			for _, p := range parts {
				if p(row) {
					return true
				}
			}
			return false
		}
	case *pyjson.Object:
		var leaves []pred
		for _, key := range b.Keys() {
			parts := strings.Split(key, "|")
			if len(parts) == 1 && gateOnly[record.PyLower(parts[0])] {
				continue // only says which log: nothing to test over CAR
			}
			leaves = append(leaves, leaf(parts[0], parts[1:], get(b, key), obj))
		}
		return func(row *pyjson.Object) bool {
			for _, p := range leaves {
				if !p(row) {
					return false
				}
			}
			return true
		}
	}
	return no
}

// A node of a rule's condition.
type node struct {
	kind        string // "sel", "not", "and", "or", "quant"
	name        string // the selection, or what a quantifier ranges over
	all         bool
	left, right *node
}

var keywords = set("and", "or", "not", "all", "any", "of", "them")

// nameRune reports whether r can be part of a selection's name in a
// condition. Beyond ASCII that is the four letters a case-blind pattern
// takes for an ASCII one.
func nameRune(r rune) bool {
	return r == '_' || r == '*' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
		r == 0x130 || r == 0x131 || r == 0x17f || r == 0x212a
}

// wordRune is what a word boundary of a Python pattern counts as part of a
// word.
func wordRune(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// tokenize splits a condition into parentheses, keywords and names. What is
// neither is passed over.
func tokenize(cond string) []string {
	var out []string
	rs := []rune(cond)
	for i := 0; i < len(rs); {
		if rs[i] == '(' || rs[i] == ')' {
			out = append(out, string(rs[i]))
			i++
			continue
		}
		if !nameRune(rs[i]) {
			i++
			continue
		}
		j := i
		for j < len(rs) && nameRune(rs[j]) {
			j++
		}
		// a keyword ends where the word does, so `all*` is `all` and a star
		if i == 0 || !wordRune(rs[i-1]) {
			for k := i + 1; k <= j; k++ {
				if keywords[strings.ToLower(string(rs[i:k]))] && (k == len(rs) || !wordRune(rs[k])) {
					j = k
					break
				}
			}
		}
		out = append(out, string(rs[i:j]))
		i = j
	}
	return out
}

type condParser struct {
	tokens []string
	at     int
}

func (p *condParser) peek() (string, bool) {
	if p.at < len(p.tokens) {
		return strings.ToLower(p.tokens[p.at]), true
	}
	return "", false
}

func (p *condParser) is(word string) bool {
	tok, ok := p.peek()
	return ok && tok == word
}

func (p *condParser) or() (*node, bool) {
	left, ok := p.and()
	for ok && p.is("or") {
		p.at++
		var right *node
		if right, ok = p.and(); ok {
			left = &node{kind: "or", left: left, right: right}
		}
	}
	return left, ok
}

func (p *condParser) and() (*node, bool) {
	left, ok := p.not()
	for ok && p.is("and") {
		p.at++
		var right *node
		if right, ok = p.not(); ok {
			left = &node{kind: "and", left: left, right: right}
		}
	}
	return left, ok
}

func (p *condParser) not() (*node, bool) {
	if p.is("not") {
		p.at++
		inner, ok := p.not()
		return &node{kind: "not", left: inner}, ok
	}
	tok, ok := p.peek()
	if !ok {
		return nil, false
	}
	p.at++
	switch tok {
	case "(":
		inner, ok := p.or()
		if !ok || !p.is(")") {
			return nil, false
		}
		p.at++
		return inner, true
	case "all", "any", "1":
		if !p.is("of") {
			return &node{kind: "sel", name: tok}, true // a bare quantifier: a selection of that name
		}
		p.at++
		target := "them"
		if next, more := p.peek(); more {
			target = next
			p.at++
		}
		return &node{kind: "quant", name: target, all: tok == "all"}, true
	}
	return &node{kind: "sel", name: p.tokens[p.at-1]}, true
}

// parse reads a condition. ok is false for one that does not read.
func parse(cond string) (*node, bool) {
	p := &condParser{tokens: tokenize(cond)}
	tree, ok := p.or()
	return tree, ok && p.at == len(p.tokens)
}

// eval is what a condition says of a row, given what each selection says.
func (n *node) eval(names []string, results map[string]bool) bool {
	switch n.kind {
	case "sel":
		return results[n.name]
	case "not":
		return !n.left.eval(names, results)
	case "and":
		return n.left.eval(names, results) && n.right.eval(names, results)
	case "or":
		return n.left.eval(names, results) || n.right.eval(names, results)
	}
	prefix, wild := strings.CutSuffix(n.name, "*")
	matched := 0
	for _, name := range names {
		if n.name != "them" && (wild && !strings.HasPrefix(name, prefix) || !wild && name != n.name) {
			continue
		}
		matched++
		if results[name] != n.all {
			return !n.all
		}
	}
	return matched > 0 && n.all
}

// isTechnique reports whether a tag names a technique: attack.t1059 or
// attack.t1059.001, in any case.
func isTechnique(tag string) bool {
	rs := []rune(tag)
	digits := func(from, n int) bool {
		for i := from; i < from+n; i++ {
			if i >= len(rs) || !unicode.IsDigit(rs[i]) {
				return false
			}
		}
		return true
	}
	if len(rs) < 12 || !strings.EqualFold(string(rs[:8]), "attack.t") || !digits(8, 4) {
		return false
	}
	return len(rs) == 12 || (len(rs) == 16 && rs[12] == '.' && digits(13, 3))
}

// TechniqueTags is the techniques (T1059, T1059.001) and the tactics (as
// their TA ids) a rule's tags name: the forms MITRE's coverage uses, so that
// a rule's hit and an analytic's read alike. A tactic name that is not one of
// ATT&CK's is dropped.
func TechniqueTags(tags pyjson.Value) (techniques, found []pyjson.Value) {
	techniques, found = []pyjson.Value{}, []pyjson.Value{}
	list, _ := tags.([]pyjson.Value)
	for _, t := range list {
		tag := record.PyStr(t)
		if isTechnique(tag) {
			if id := strings.ToUpper(string([]rune(tag)[len("attack."):])); !record.PyIn(id, techniques) {
				techniques = append(techniques, id)
			}
			continue
		}
		low := record.PyLower(tag)
		if !strings.HasPrefix(low, "attack.") {
			continue
		}
		_, name, _ := strings.Cut(tag, ".")
		if ta, ok := tactics[record.PyLower(name)]; ok && !record.PyIn(ta, found) {
			found = append(found, ta)
		}
	}
	return techniques, found
}

// text is str(v or ""): the text of a value a rule may leave out.
func text(v pyjson.Value) string {
	if !record.Truthy(v) {
		return ""
	}
	return record.PyStr(v)
}

// Options are how a corpus is compiled. SkipIDs are the rules hayabusa does
// not run itself; with IncludeNoisy they run, and so do deprecated rules.
type Options struct {
	SkipIDs      map[string]bool
	IncludeNoisy bool
}

// Compile compiles one rule. ok is false for a document that is not a rule.
// A rule that cannot run is returned with its reason.
func Compile(v pyjson.Value, o Options) (an *analytics.Analytic, ok bool, err error) {
	if _, err := fieldMap(); err != nil {
		return nil, false, err
	}
	doc, isObject := v.(*pyjson.Object)
	if !isObject {
		return nil, false, nil
	}
	var category pyjson.Value
	switch source := get(doc, "logsource").(type) {
	case *pyjson.Object:
		category = get(source, "category")
	default:
		if record.Truthy(source) {
			return nil, false, fmt.Errorf("sigma: a rule's logsource is %s, not a mapping", record.PyStr(source))
		}
	}
	switch category.(type) {
	case []pyjson.Value, *pyjson.Object: // Python cannot look these up, and stops
		return nil, false, fmt.Errorf("sigma: a rule's logsource category is %s, not a name", record.PyStr(category))
	}
	id := get(doc, "id")
	if !record.Truthy(id) {
		if id = get(doc, "title"); !record.Truthy(id) {
			id = "sigma"
		}
	}
	title := text(get(doc, "title"))
	if title == "" {
		title = record.PyStr(id)
	}
	techniques, found := TechniqueTags(get(doc, "tags"))
	an = &analytics.Analytic{ID: record.PyStr(id), Title: title, AnyAction: true}
	for _, t := range techniques {
		an.Coverage = append(an.Coverage, analytics.Coverage{Technique: t, Subtechniques: []pyjson.Value{}, Tactics: found})
	}
	if level := text(get(doc, "level")); level != "" {
		an.Severity = level
	}
	name, isName := category.(string)
	mapped, known := logsource[name]
	switch {
	case !o.IncludeNoisy && record.PyLower(text(get(doc, "status"))) == "deprecated":
		an.SkipReason = "rule status is deprecated"
	case !o.IncludeNoisy && o.SkipIDs[text(get(doc, "id"))]:
		an.SkipReason = "in hayabusa noisy/exclude rule list"
	case !isName || !known:
		an.SkipReason = fmt.Sprintf("logsource category %s is not a CAR object", record.PyRepr(category))
	case len(an.Coverage) == 0:
		an.SkipReason = "no ATT&CK technique tag to flag"
	default:
		compile(an, doc, mapped)
	}
	return an, true, nil
}

// compile gives a rule that maps and is tagged its test, or the reason it has
// none.
func compile(an *analytics.Analytic, doc *pyjson.Object, mapped [2]string) {
	detection, ok := get(doc, "detection").(*pyjson.Object)
	if !ok {
		an.SkipReason = "no detection/condition"
		return
	}
	condition, has := detection.Get("condition")
	if !has {
		an.SkipReason = "no detection/condition"
		return
	}
	source := record.PyStr(condition)
	if list, isList := condition.([]pyjson.Value); isList { // a list of conditions is any of them
		parts := make([]string, len(list))
		for i, c := range list {
			parts[i] = "(" + record.PyStr(c) + ")"
		}
		source = strings.Join(parts, " or ")
	}
	var names []string
	selections := map[string]pred{}
	for _, k := range detection.Keys() {
		if k != "condition" {
			names = append(names, k)
			selections[k] = selection(get(detection, k), mapped[0])
		}
	}
	if len(names) == 0 {
		an.SkipReason = "no selections"
		return
	}
	tree, ok := parse(source)
	if !ok {
		an.SkipReason = "condition did not parse"
		return
	}
	an.CarObject, an.CarAction, an.Runnable = mapped[0], mapped[1], true
	an.Clauses = []analytics.Clause{{Name: "sigma", Source: source, Match: func(row *pyjson.Object) bool {
		results := make(map[string]bool, len(names))
		for _, n := range names {
			results[n] = selections[n](row)
		}
		return tree.eval(names, results)
	}}}
}

// Load compiles a corpus from the lines the rule reader writes: a line of
// `skip_ids`, and a line of `path` and `doc` for each rule.
func Load(lines []*pyjson.Object, includeNoisy bool) ([]*analytics.Analytic, error) {
	o := Options{SkipIDs: map[string]bool{}, IncludeNoisy: includeNoisy}
	for _, line := range lines {
		ids, _ := get(line, "skip_ids").([]pyjson.Value)
		for _, id := range ids {
			o.SkipIDs[record.PyStr(id)] = true
		}
	}
	var out []*analytics.Analytic
	for _, line := range lines {
		doc, has := line.Get("doc")
		if !has {
			continue
		}
		an, ok, err := Compile(doc, o)
		if err != nil {
			return nil, fmt.Errorf("%w (%s)", err, record.PyStr(get(line, "path")))
		}
		if ok {
			out = append(out, an)
		}
	}
	return out, nil
}

// Runnable is the rules of a corpus that can run.
func Runnable(corpus []*analytics.Analytic) []*analytics.Analytic {
	var out []*analytics.Analytic
	for _, an := range corpus {
		if an.Runnable {
			out = append(out, an)
		}
	}
	return out
}

// counted is names with their counts as an object: by name when byName is
// set, and otherwise the most counted first, ties in the order first seen.
func counted(names []string, byName bool) *pyjson.Object {
	counts := map[string]int64{}
	var order []string
	for _, n := range names {
		if _, known := counts[n]; !known {
			order = append(order, n)
		}
		counts[n]++
	}
	if byName {
		sort.Strings(order)
	} else {
		sort.SliceStable(order, func(i, j int) bool { return counts[order[i]] > counts[order[j]] })
	}
	out := pyjson.NewObject()
	for _, n := range order {
		out.Set(n, pyjson.Int(counts[n]))
	}
	return out
}

// CoverageReport says what compiled, what was put off and why, and which
// objects the rules that run cover.
func CoverageReport(corpus []*analytics.Analytic) *pyjson.Object {
	var objects, reasons []string
	for _, an := range corpus {
		switch {
		case an.Runnable:
			objects = append(objects, an.CarObject)
		case an.SkipReason == "":
			reasons = append(reasons, "?")
		default:
			reasons = append(reasons, an.SkipReason)
		}
	}
	out := pyjson.NewObject()
	out.Set("rules", pyjson.Int(int64(len(corpus))))
	out.Set("runnable", pyjson.Int(int64(len(objects))))
	out.Set("by_object", counted(objects, true))
	out.Set("deferred", counted(reasons, false))
	return out
}

// AddHits adds to a report what a run over a tree scored: how many hits, how
// many rules fired, how many entities they fired on, and the techniques.
func AddHits(report *pyjson.Object, hits []analytics.Hit) error {
	fired, entities := map[string]bool{}, map[string]bool{}
	var techniques []string
	for _, h := range hits {
		fired[record.PyStr(h.Analytic.ID)] = true
		entity, err := pyjson.Dumps([]pyjson.Value{h.Analytic.CarObject, h.GUID})
		if err != nil {
			return fmt.Errorf("sigma: %w", err)
		}
		entities[entity] = true
		for _, c := range h.Analytic.Coverage {
			techniques = append(techniques, record.PyStr(c.Technique))
		}
	}
	report.Set("hits", pyjson.Int(int64(len(hits))))
	report.Set("rules_fired", pyjson.Int(int64(len(fired))))
	report.Set("entities", pyjson.Int(int64(len(entities))))
	report.Set("techniques", counted(techniques, false))
	return nil
}
