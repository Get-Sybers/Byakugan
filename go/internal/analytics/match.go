package analytics

import (
	"regexp"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pyre"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

func get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

// descend is the value at a dotted path below o. within is false when the
// path leaves the objects before its last part: the value is then nil.
func descend(o *pyjson.Object, name string) (v pyjson.Value, within bool) {
	var cur pyjson.Value = o
	for _, part := range strings.Split(name, ".") {
		at, ok := cur.(*pyjson.Object)
		if !ok {
			return nil, false
		}
		cur = get(at, part)
	}
	return cur, true
}

// Field is the value of a field of a row, which may be dotted: the row's own
// column first, then the native record, under either name it goes by. A field
// the row does not have is nil, and a clause over it does not match.
func Field(row *pyjson.Object, name string) pyjson.Value {
	if v, ok := row.Get(name); ok {
		if _, isObject := v.(*pyjson.Object); !isObject {
			return v
		}
	}
	v, within := descend(row, name)
	if v != nil || !within {
		// A dotted name whose path leaves the row's objects is not looked
		// for in the native record: only a missing last part is.
		return v
	}
	for _, bag := range []string{"native", "_native"} {
		if nb, ok := get(row, bag).(*pyjson.Object); ok {
			if v, _ := descend(nb, name); v != nil {
				return v
			}
		}
	}
	return nil
}

// Python's re.IGNORECASE takes the dotted capital I and the dotless small i
// for an i. Go's does not, so both are made an i on either side of a match.
var turkic = strings.NewReplacer("\u0130", "i", "\u0131", "i")

// Fold is s as a case-blind match reads it. A pattern and what it is matched
// against both go through it.
func Fold(s string) string { return turkic.Replace(s) }

// Anchored compiles a pattern body so that it must match all of a value, as
// Python's ^body$ with re.match and body with re.fullmatch do: a line break
// that ends the value is not part of what has to match when dollar is true.
func Anchored(body string, dollar bool) (*regexp.Regexp, error) {
	end := `\z`
	if dollar {
		end = `\n?\z`
	}
	return regexp.Compile(`(?i)\A(?:` + body + `)` + end)
}

var (
	globToken = regexp.MustCompile(`\*|%[^%]*%`)
	envVar    = regexp.MustCompile(`%[^%]+%`)
)

// isGlob reports whether an analytic's value is a pattern: one with a star,
// or with an environment variable, which is not expanded here and is read as
// a star.
func isGlob(value string) bool {
	return strings.Contains(value, "*") || envVar.MatchString(value)
}

// globs holds each glob once compiled: the corpus is small and each is tried
// against every row.
var globs = map[string]*regexp.Regexp{}

// glob is an analytic's glob as a pattern over the whole value, blind to
// case.
func glob(pattern string) *regexp.Regexp {
	if rx, ok := globs[pattern]; ok {
		return rx
	}
	var body strings.Builder
	last := 0
	for _, m := range globToken.FindAllStringIndex(pattern, -1) {
		body.WriteString(regexp.QuoteMeta(Fold(pattern[last:m[0]])))
		body.WriteString(".*")
		last = m[1]
	}
	body.WriteString(regexp.QuoteMeta(Fold(pattern[last:])))
	rx, err := Anchored(body.String(), true)
	if err != nil {
		rx = nil // cannot happen: every part is quoted
	}
	globs[pattern] = rx
	return rx
}

// Basename is the last component of a Windows or POSIX path.
func Basename(s string) string {
	return s[strings.LastIndexAny(s, `\/`)+1:]
}

func hasSeparator(s string) bool { return strings.ContainsAny(s, `\/`) }

// equals is the == of an analytic. MITRE CAR means a name by `exe`, and the
// engine fills it with the full path, so a value written without a path
// separator is also tried against the name alone: `exe == "cmd.exe"` catches a
// path, and a comparison written with a path is never loosened.
func equals(value string, rhs pyjson.Value) bool {
	if pattern, isStr := rhs.(string); isStr && isGlob(pattern) {
		rx := glob(pattern)
		if rx == nil {
			return false
		}
		folded := Fold(value)
		return rx.MatchString(folded) || (!hasSeparator(pattern) && rx.MatchString(Basename(folded)))
	}
	want := record.PyStr(rhs)
	low := record.PyLower(want)
	return record.PyLower(value) == low || (!hasSeparator(want) && record.PyLower(Basename(value)) == low)
}

// searches holds each `match` pattern once compiled, or nil for one that
// does not compile and so matches nothing.
var searches = map[string]*pyre.Regexp{}

// Search reports whether a Python pattern is found in value, blind to case:
// re.search(pattern, value, re.IGNORECASE). A pattern that does not compile
// is found nowhere.
func Search(pattern, value string) bool {
	rx, ok := searches[pattern]
	if !ok {
		rx, _ = pyre.Compile("(?i)" + Fold(pattern))
		searches[pattern] = rx
	}
	return rx != nil && rx.Matches(Fold(value))
}

// order is one of the four inequalities: by number where both sides are
// numbers, and by their text otherwise.
func order(value pyjson.Value, op string, rhs pyjson.Value) bool {
	a, okA := record.PyFloat(value)
	b, okB := record.PyFloat(rhs)
	if !okA || !okB {
		c := strings.Compare(record.PyStr(value), record.PyStr(rhs))
		a, b = float64(c), 0
	}
	switch op {
	case ">":
		return a > b
	case ">=":
		return a >= b
	case "<":
		return a < b
	}
	return a <= b
}

// Compare is what an operator of an analytic says of a field's value. A field
// that is not there is unequal to anything, and is nothing else.
func Compare(value pyjson.Value, op string, rhs pyjson.Value) bool {
	if value == nil {
		return op == "!="
	}
	switch op {
	case "==", "=":
		return equals(record.PyStr(value), rhs)
	case "!=":
		return !equals(record.PyStr(value), rhs)
	case "match":
		return Search(record.PyStr(rhs), record.PyStr(value))
	case ">", ">=", "<", "<=":
		return order(value, op, rhs)
	case "in":
		list, isList := rhs.([]pyjson.Value)
		if !isList {
			list = []pyjson.Value{rhs}
		}
		for _, v := range list {
			if equals(record.PyStr(value), v) {
				return true
			}
		}
	}
	return false
}
