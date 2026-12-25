// Package analytics is the port of byakugan/analytics.py: the behaviour
// layer. The stages before it say what was logged. This one reads the rows
// they wrote and asks each MITRE CAR analytic whether a row shows its
// behaviour, which turns a timeline of artefacts into a timeline of what was
// done.
//
// The analytics are data: the pinned MITRE CAR repository, rendered by
// SSOT/utils/generator/go_inputs.py into car_analytics.json, which is
// embedded. What is here is the mechanism, a compiler from an analytic's
// CAR-native pseudocode to a test of a row:
//
//	process = search Process:Create
//	wsmprovhost = filter process where (exe == "wsmprovhost.exe"
//	                                    and parent_exe == "svchost.exe")
//
// is the rows of `process` whose action is `create` and which meet the
// filter. A row that does is a Hit: the row's guid, which ties the behaviour
// to its evidence, and the analytic's ATT&CK coverage.
//
// Only one `search` with its filters compiles. An analytic that needs a
// join, an aggregation or an object the model lacks, or whose pseudocode does
// not parse, is recognised and not run, with the reason kept: never dropped
// silently and never forced into a wrong match.
//
// What the Python module answered was recorded before it was retired
// (testdata/), and analytics_test.go replays it.
package analytics

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
)

//go:embed car_analytics.json
var raw []byte

// Coverage is one ATT&CK mapping of an analytic. Grade is MITRE's confidence
// in the coverage.
type Coverage struct {
	Technique     pyjson.Value
	Subtechniques []pyjson.Value
	Tactics       []pyjson.Value
	Grade         pyjson.Value
}

// A Clause is one test of an analytic over a row: its name and the expression
// it was compiled from.
type Clause struct {
	Name   string
	Source string
	Match  func(row *pyjson.Object) bool
}

// An Analytic is a detection: an analytic of the pinned corpus, or a rule
// from elsewhere compiled to the same shape. It is runnable when it compiled
// to clauses over one object's rows, and otherwise carries the reason.
type Analytic struct {
	ID, Title            pyjson.Value
	Coverage             []Coverage
	CarObject, CarAction string
	Clauses              []Clause
	Runnable             bool
	SkipReason           string
	// Severity is a rule's own judgement of an alert, which is another thing
	// than a coverage's grade. The pinned analytics have none.
	Severity pyjson.Value
	// AnyAction makes the analytic run over every row of its object, not
	// only those of CarAction: a rule scoped by object alone.
	AnyAction bool
	// Pseudocode is the CAR-native implementation the analytic was compiled
	// from, as written: what the STIX indicator of the analytic gives as its
	// pattern. It is empty for an analytic that has none.
	Pseudocode string
}

// A Hit is one row showing one clause's behaviour: an entry of the behaviour
// timeline.
type Hit struct {
	Analytic  *Analytic
	Clause    string
	GUID      pyjson.Value
	Timestamp pyjson.Value
	Host      pyjson.Value
}

// An expression of a filter, as a tree.
type expr struct {
	op          string // "or", "and", "not" or "cmp"
	left, right *expr
	field, cmp  string
	rhs         pyjson.Value
}

func (e *expr) eval(row *pyjson.Object) bool {
	switch e.op {
	case "or":
		return e.left.eval(row) || e.right.eval(row)
	case "and":
		return e.left.eval(row) && e.right.eval(row)
	case "not":
		return !e.left.eval(row)
	}
	return Compare(Field(row, e.field), e.cmp, e.rhs)
}

type token struct{ kind, text string }

const wordChars = `_.%:$*\/-`

func isWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(wordChars, c) >= 0
}

var operators = []string{"==", "!=", ">=", "<=", "=", ">", "<"}

// lex splits a filter's expression into tokens. ok is false for text no token
// starts with.
func lex(text string) (tokens []token, ok bool) {
	for i := 0; i < len(text); {
		if r, size := utf8.DecodeRuneInString(text[i:]); record.IsSpace(r) {
			i += size
			continue
		}
		c := text[i]
		if kind, single := map[byte]string{'(': "lparen", ')': "rparen", '[': "lbrack", ']': "rbrack", ',': "comma"}[c]; single {
			tokens = append(tokens, token{kind, text[i : i+1]})
			i++
			continue
		}
		if op := operatorAt(text[i:]); op != "" {
			tokens = append(tokens, token{"op", op})
			i += len(op)
			continue
		}
		if c == '"' || c == '\'' {
			end := strings.IndexByte(text[i+1:], c)
			if end < 0 {
				return nil, false
			}
			tokens = append(tokens, token{"str", text[i : i+end+2]})
			i += end + 2
			continue
		}
		j := i
		for j < len(text) && isWord(text[j]) {
			j++
		}
		if j == i {
			return nil, false
		}
		tokens = append(tokens, token{"word", text[i:j]})
		i = j
	}
	return tokens, true
}

func operatorAt(text string) string {
	for _, op := range operators {
		if strings.HasPrefix(text, op) {
			return op
		}
	}
	return ""
}

// A parser reads the grammar of a filter:
//
//	expr  := and ('or' and)*
//	and   := unary ('and' unary)*
//	unary := 'not' unary | '(' expr ')' | field OP value | field 'match'|'in' value
type parser struct {
	tokens []token
	at     int
}

func (p *parser) peek() token {
	if p.at < len(p.tokens) {
		return p.tokens[p.at]
	}
	return token{}
}

func (p *parser) keyword(word string) bool {
	t := p.peek()
	return t.kind == "word" && strings.ToLower(t.text) == word
}

func (p *parser) or() (*expr, bool) {
	left, ok := p.and()
	for ok && p.keyword("or") {
		p.at++
		var right *expr
		if right, ok = p.and(); ok {
			left = &expr{op: "or", left: left, right: right}
		}
	}
	return left, ok
}

func (p *parser) and() (*expr, bool) {
	left, ok := p.unary()
	for ok && p.keyword("and") {
		p.at++
		var right *expr
		if right, ok = p.unary(); ok {
			left = &expr{op: "and", left: left, right: right}
		}
	}
	return left, ok
}

func (p *parser) unary() (*expr, bool) {
	if p.keyword("not") {
		p.at++
		inner, ok := p.unary()
		return &expr{op: "not", left: inner}, ok
	}
	if p.peek().kind == "lparen" {
		p.at++
		inner, ok := p.or()
		if !ok || p.peek().kind != "rparen" {
			return nil, false
		}
		p.at++
		return inner, true
	}
	return p.comparison()
}

func (p *parser) comparison() (*expr, bool) {
	field := p.peek()
	if field.kind != "word" {
		return nil, false
	}
	p.at++
	op := p.peek()
	switch low := strings.ToLower(op.text); {
	case op.kind == "op":
	case op.kind == "word" && (low == "match" || low == "in"):
		op.text = low
	default:
		return nil, false
	}
	p.at++
	rhs, ok := p.value()
	return &expr{op: "cmp", field: field.text, cmp: op.text, rhs: rhs}, ok
}

func unquote(t token) string {
	if t.kind == "str" {
		return t.text[1 : len(t.text)-1]
	}
	return t.text
}

func (p *parser) value() (pyjson.Value, bool) {
	t := p.peek()
	switch t.kind {
	case "str", "word":
		p.at++
		return unquote(t), true
	case "lbrack":
		p.at++
		items := []pyjson.Value{}
		for p.peek().kind != "rbrack" && p.peek().kind != "" {
			if item := p.peek(); item.kind != "comma" {
				items = append(items, unquote(item))
			}
			p.at++
		}
		if p.peek().kind != "rbrack" {
			return nil, false
		}
		p.at++
		return items, true
	}
	return nil, false
}

// compileExpr compiles a filter's expression. ok is false for one that does
// not read.
// CompileFilter compiles a filter expression of the pseudocode by itself, as
// what follows `where` in `filter x where (...)`: a test of a row. ok is false
// for text that is not one.
func CompileFilter(text string) (holds func(*pyjson.Object) bool, ok bool) { return compileExpr(text) }

func compileExpr(text string) (func(*pyjson.Object) bool, bool) {
	tokens, ok := lex(text)
	if !ok {
		return nil, false
	}
	p := &parser{tokens: tokens}
	tree, ok := p.or()
	if !ok || p.at != len(tokens) {
		return nil, false
	}
	return tree.eval, true
}

var (
	searchRE     = regexp.MustCompile(`(?:(\w+)\s*=\s*)?\bsearch\s+([A-Za-z_]+)\s*:\s*([A-Za-z_]+)`)
	filterRE     = regexp.MustCompile(`(?i)(?:(\w+)\s*=\s*)?filter\s+\w+\s+where\s*`)
	subjectRE    = regexp.MustCompile(`(?i)\bfilter\s+(\w+)`)
	aggregateRE  = regexp.MustCompile(`(?i)\bjoin\b|\bgroup\b|\bcount\b`)
	temporalRE   = regexp.MustCompile(`(?i)\bnow\b|\bhistoric|\bcurrent_|\b\w+\s*=\s*\w+\s*-\s*\w+`)
	nonAlnumRE   = regexp.MustCompile(`[^A-Za-z0-9]+`)
	nonLowerRE   = regexp.MustCompile(`[^a-z0-9]+`)
	camelRE      = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	objectAlias  = map[string]string{"usersession": "user_session"}
	pseudocodeIs = map[string]bool{"pseudocode": true, "psuedocode": true}
)

// balanced is what a pair of parentheses holds, from the one that opens at
// start. ok is false when it never closes.
func balanced(text string, start int) (string, bool) {
	depth := 0
	for i := start; i < len(text); i++ {
		switch text[i] {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return text[start+1 : i], true
			}
		}
	}
	return "", false
}

// CompilePseudocode compiles the pseudocode of an analytic that is one search
// with its filters: the object and action words it searches, and its clauses.
// Where it cannot, there are no clauses and reason says why.
func CompilePseudocode(code string) (object, action string, clauses []Clause, reason string) {
	found := searchRE.FindAllStringSubmatch(code, -1)
	if len(found) == 0 {
		return "", "", nil, "no `search Object:Action`"
	}
	if len(found) > 1 {
		return "", "", nil, "multi-search (join/correlation) — deferred"
	}
	variable, object, action := found[0][1], found[0][2], found[0][3]
	if aggregateRE.MatchString(code) {
		return object, action, nil, "join/aggregation — deferred"
	}
	// Logic that depends on an earlier result is beyond one filter, and the
	// whole analytic is put off: run in part it would mean something else. A
	// service-outlier analytic cut down to "parent is services.exe" flags
	// every service.
	if variable != "" {
		for _, m := range subjectRE.FindAllStringSubmatch(code, -1) {
			if m[1] != variable {
				return object, action, nil, "refinement over a derived set — deferred"
			}
		}
	}
	if temporalRE.MatchString(code) {
		return object, action, nil, "temporal/set-difference logic — deferred"
	}
	for _, m := range filterRE.FindAllStringSubmatchIndex(code, -1) {
		name := fmt.Sprintf("clause%d", len(clauses)+1)
		if m[2] >= 0 && m[3] > m[2] {
			name = code[m[2]:m[3]]
		}
		open := strings.IndexByte(code[m[1]:], '(')
		if open < 0 {
			continue
		}
		inner, ok := balanced(code, m[1]+open)
		if !ok {
			continue
		}
		source := record.Strip(inner)
		if match, ok := compileExpr(source); ok { // a clause that does not read is passed over
			clauses = append(clauses, Clause{Name: name, Source: source, Match: match})
		}
	}
	if len(clauses) == 0 {
		return object, action, nil, "no filter clause compiled"
	}
	return object, action, clauses, ""
}

// snake is a CamelCase or spaced word in snake_case: RemoteCreate is
// remote_create.
func snake(word string) string {
	s := strings.Trim(nonAlnumRE.ReplaceAllString(word, "_"), "_")
	for {
		next := camelRE.ReplaceAllString(s, "${1}_${2}")
		if next == s {
			return strings.ToLower(s)
		}
		s = next
	}
}

// carObject is the CAR object a search's object word names, if the model has
// one.
func carObject(model *carmodel.Model, word string) (string, bool) {
	low := nonLowerRE.ReplaceAllString(strings.ToLower(word), "")
	for _, name := range []string{low, objectAlias[low], snake(word)} {
		if _, ok := model.Get(name); ok && name != "" {
			return name, true
		}
	}
	return "", false
}

// carAction is the action of obj a search's action word names, if it has one.
func carAction(model *carmodel.Model, word, obj string) (string, bool) {
	o, _ := model.Get(obj)
	action := snake(word)
	for _, a := range o.Actions {
		if a == action {
			return action, true
		}
	}
	return "", false
}

func list(v pyjson.Value) []pyjson.Value {
	l, _ := v.([]pyjson.Value)
	return append([]pyjson.Value{}, l...)
}

func coverage(doc *pyjson.Object) []Coverage {
	var out []Coverage
	for _, v := range list(get(doc, "coverage")) {
		c, ok := v.(*pyjson.Object)
		if !ok || !record.Truthy(get(c, "technique")) {
			continue
		}
		out = append(out, Coverage{
			Technique: get(c, "technique"), Subtechniques: list(get(c, "subtechniques")),
			Tactics: list(get(c, "tactics")), Grade: get(c, "coverage"),
		})
	}
	return out
}

// pseudocode is the code of an analytic's CAR-native implementation.
func pseudocode(doc *pyjson.Object) (string, bool) {
	for _, v := range list(get(doc, "implementations")) {
		impl, ok := v.(*pyjson.Object)
		if !ok {
			continue
		}
		kind, _ := get(impl, "type").(string)
		if code := get(impl, "code"); pseudocodeIs[strings.ToLower(kind)] && record.Truthy(code) {
			return record.PyStr(code), true
		}
	}
	return "", false
}

// FromDoc compiles one analytic of the corpus. ok is false for a document
// that is not an analytic.
func FromDoc(model *carmodel.Model, v pyjson.Value) (an *Analytic, ok bool) {
	doc, isObject := v.(*pyjson.Object)
	if !isObject || !record.Truthy(get(doc, "id")) {
		return nil, false
	}
	an = &Analytic{ID: get(doc, "id"), Title: get(doc, "title"), Coverage: coverage(doc)}
	if !record.Truthy(an.Title) {
		an.Title = an.ID
	}
	code, has := pseudocode(doc)
	if !has {
		an.SkipReason = "no CAR-native pseudocode implementation"
		return an, true
	}
	an.Pseudocode = code
	objWord, actWord, clauses, reason := CompilePseudocode(code)
	if reason != "" {
		an.SkipReason = reason
		return an, true
	}
	obj, known := carObject(model, objWord)
	if !known {
		an.SkipReason = fmt.Sprintf("search object %s is not a CAR object", record.StrRepr(objWord))
		return an, true
	}
	act, known := carAction(model, actWord, obj)
	switch {
	case !known:
		an.SkipReason = fmt.Sprintf("action %s is not a %s action", record.StrRepr(actWord), obj)
	case len(an.Coverage) == 0:
		an.SkipReason = "no ATT&CK coverage to flag"
	default:
		an.CarObject, an.CarAction, an.Clauses, an.Runnable = obj, act, clauses, true
	}
	return an, true
}

var (
	loadOnce sync.Once
	loaded   []*Analytic
	errLoad  error
)

// Load returns every analytic of the pinned corpus, each compiled where it
// can be. The ones that cannot run are returned too, with their reason.
func Load() ([]*Analytic, error) {
	loadOnce.Do(func() {
		model, err := carmodel.Load()
		if err != nil {
			errLoad = err
			return
		}
		v, err := pyjson.Decode(raw)
		if err != nil {
			errLoad = fmt.Errorf("analytics: %w", err)
			return
		}
		doc, _ := v.(*pyjson.Object)
		entries, ok := get(doc, "analytics").([]pyjson.Value)
		if doc == nil || !ok {
			errLoad = fmt.Errorf("analytics: the embedded corpus has no analytics")
			return
		}
		for _, e := range entries {
			entry, _ := e.(*pyjson.Object)
			if entry == nil {
				continue
			}
			if an, ok := FromDoc(model, get(entry, "doc")); ok {
				loaded = append(loaded, an)
			}
		}
	})
	return loaded, errLoad
}

// Run returns the hits of one analytic over rows of its object: one for each
// clause a row meets.
func Run(an *Analytic, rows []*pyjson.Object) []Hit {
	var hits []Hit
	if !an.Runnable {
		return hits
	}
	for _, row := range rows {
		if action, isStr := get(row, "car_action").(string); !an.AnyAction && (!isStr || action != an.CarAction) {
			continue
		}
		for _, c := range an.Clauses {
			if c.Match(row) {
				hits = append(hits, Hit{
					Analytic: an, Clause: c.Name, GUID: get(row, "guid"),
					Timestamp: get(row, "timestamp"), Host: get(row, "source_host"),
				})
			}
		}
	}
	return hits
}

// FlagRows runs every runnable analytic over rows grouped by object: the
// behaviour timeline, in the order of the analytics.
func FlagRows(byObject map[string][]*pyjson.Object, analytics []*Analytic) []Hit {
	var hits []Hit
	for _, an := range analytics {
		if an.Runnable {
			hits = append(hits, Run(an, byObject[an.CarObject])...)
		}
	}
	return hits
}

// FlagStore runs the analytics over one source's written tree.
func FlagStore(carDir string, analytics []*Analytic) ([]Hit, error) {
	byObject := map[string][]*pyjson.Object{}
	for _, an := range analytics {
		if _, read := byObject[an.CarObject]; read || !an.Runnable {
			continue
		}
		rows, err := store.ReadObjectJSONL(carDir, an.CarObject)
		if err != nil {
			return nil, fmt.Errorf("analytics: %w", err)
		}
		byObject[an.CarObject] = rows
	}
	return FlagRows(byObject, analytics), nil
}

func values(vs []pyjson.Value) []pyjson.Value {
	if vs == nil {
		return []pyjson.Value{}
	}
	return vs
}

// covered is a coverage list as JSON: each mapping an object.
func covered(coverage []Coverage) []pyjson.Value {
	out := make([]pyjson.Value, len(coverage))
	for i, c := range coverage {
		o := pyjson.NewObject()
		o.Set("technique", c.Technique)
		o.Set("subtechniques", values(c.Subtechniques))
		o.Set("tactics", values(c.Tactics))
		o.Set("grade", c.Grade)
		out[i] = o
	}
	return out
}

// absent is a word as JSON: null when there is none.
func absent(s string) pyjson.Value {
	if s == "" {
		return nil
	}
	return s
}

// JSON is an analytic as one object, for a reader that does not run it: what
// it is, what it covers, whether it runs and, if not, why. The STIX export
// makes its behaviour catalogue of these.
func (an *Analytic) JSON() *pyjson.Object {
	out := pyjson.NewObject()
	out.Set("id", an.ID)
	out.Set("title", an.Title)
	out.Set("coverage", covered(an.Coverage))
	out.Set("car_object", absent(an.CarObject))
	out.Set("car_action", absent(an.CarAction))
	out.Set("runnable", an.Runnable)
	out.Set("skip_reason", absent(an.SkipReason))
	out.Set("pseudocode", absent(an.Pseudocode))
	out.Set("severity", an.Severity)
	return out
}

// JSON is a hit as one object, with the fields of the Python module's
// BehaviourHit in their order.
func (h Hit) JSON() *pyjson.Object {
	covered := covered(h.Analytic.Coverage)
	out := pyjson.NewObject()
	out.Set("analytic_id", h.Analytic.ID)
	out.Set("title", h.Analytic.Title)
	out.Set("clause", h.Clause)
	out.Set("car_object", h.Analytic.CarObject)
	out.Set("car_action", h.Analytic.CarAction)
	out.Set("guid", h.GUID)
	out.Set("timestamp", h.Timestamp)
	out.Set("source_host", h.Host)
	out.Set("coverage", covered)
	return out
}

// tally counts names in the order they are first given.
type tally struct {
	names  []string
	counts map[string]int64
}

func (t *tally) add(name string) {
	if t.counts == nil {
		t.counts = map[string]int64{}
	}
	if _, known := t.counts[name]; !known {
		t.names = append(t.names, name)
	}
	t.counts[name]++
}

// object is the tally as an object, by name when byName is set and otherwise
// the most counted first.
func (t *tally) object(byName bool) *pyjson.Object {
	names := append([]string{}, t.names...)
	if byName {
		sort.Strings(names)
	} else {
		sort.SliceStable(names, func(i, j int) bool { return t.counts[names[i]] > t.counts[names[j]] })
	}
	out := pyjson.NewObject()
	for _, n := range names {
		out.Set(n, pyjson.Int(t.counts[n]))
	}
	return out
}

// CoverageReport says how much of the corpus runs: how many analytics, over
// which objects, and why the rest are put off.
func CoverageReport(analytics []*Analytic) *pyjson.Object {
	var byObject, reasons tally
	var ids []string
	runnable := 0
	for _, an := range analytics {
		if an.Runnable {
			runnable++
			byObject.add(an.CarObject)
			ids = append(ids, record.PyStr(an.ID))
			continue
		}
		reason := an.SkipReason
		if reason == "" {
			reason = "?"
		}
		reasons.add(reason)
	}
	sort.Strings(ids)
	listed := make([]pyjson.Value, len(ids))
	for i, id := range ids {
		listed[i] = id
	}
	out := pyjson.NewObject()
	out.Set("total", pyjson.Int(int64(len(analytics))))
	out.Set("runnable", pyjson.Int(int64(runnable)))
	out.Set("deferred", pyjson.Int(int64(len(analytics)-runnable)))
	out.Set("runnable_by_object", byObject.object(true))
	out.Set("deferred_reasons", reasons.object(false))
	out.Set("runnable_ids", listed)
	return out
}
