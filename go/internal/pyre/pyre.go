// Package pyre adapts the mapping tables' Python-dialect regex patterns to
// Go's RE2 engine with Python re.search semantics (go/DESIGN.md).
//
// RE2 has no lookahead, so the ONE lookahead idiom the tables use — a
// negative lookahead guarding a start-anchored capture — is translated into
// a {deny, accept} pair:
//
//	^(?!X$)(REST)$            deny ^X$    accept ^(REST)$
//	^(?!(?:X)$)(REST)$        deny ^X$    accept ^(REST)$
//	\A(?!(?:X)\Z)(REST)\Z     deny \AX\z  accept \A(REST)\z
//	^(?!PFX)(REST)$           deny ^PFX   accept ^(REST)$   (bare prefix guard)
//	(?i)^LIT(?!X$)REST$       deny (?i)^LITX$  accept (?i)^LITREST$
//
// Because the pattern is start-anchored, re.search can only match at
// position 0, so "the lookahead fails at 0" is exactly "deny matches". The
// last form puts inline flags before the anchor and plain letters, digits or
// underscores between the anchor and the lookahead: they match one span
// only, so the lookahead is still tried at one position.
// Every other pattern compiles directly, with four Python-isms rewritten:
// \Z -> \z; a FINAL unanchored-consuming $ -> (?:\n)?\z (Python's $
// also matches just before one trailing newline; nothing captures past it,
// so consuming the newline is group-equivalent); \uXXXX and \UXXXXXXXX ->
// \x{...}; and the repeat {,n} -> {0,n}, outside a class. Everything else is already
// re.search-equal in RE2: leftmost-first submatches, `.` excluding \n,
// inline (?i) (the tables only use it pattern-initial, where Python's
// whole-pattern scope and RE2's from-here scope coincide).
package pyre

import (
	"fmt"
	"regexp"
	"strings"
)

// Regexp is a compiled Python-dialect pattern.
type Regexp struct {
	src    string
	accept *regexp.Regexp
	deny   *regexp.Regexp // non-nil only for the translated lookahead idiom
}

// Compile compiles a Python re pattern for re.search semantics.
func Compile(pattern string) (*Regexp, error) {
	if deny, accept, ok, err := splitNegLookahead(pattern); err != nil {
		return nil, err
	} else if ok {
		d, err := regexp.Compile(deny)
		if err != nil {
			return nil, fmt.Errorf("pyre: deny of %q: %w", pattern, err)
		}
		a, err := regexp.Compile(accept)
		if err != nil {
			return nil, fmt.Errorf("pyre: accept of %q: %w", pattern, err)
		}
		return &Regexp{src: pattern, accept: a, deny: d}, nil
	}
	a, err := regexp.Compile(rewrite(pattern))
	if err != nil {
		return nil, fmt.Errorf("pyre: %q: %w", pattern, err)
	}
	return &Regexp{src: pattern, accept: a}, nil
}

// MustCompile is Compile that panics — for the engine's static tables.
func MustCompile(pattern string) *Regexp {
	r, err := Compile(pattern)
	if err != nil {
		panic(err)
	}
	return r
}

// String returns the original Python pattern.
func (r *Regexp) String() string { return r.src }

// search runs re.search and returns the submatch index vector, or nil.
func (r *Regexp) search(s string) []int {
	if r.deny != nil && r.deny.MatchString(s) {
		return nil
	}
	return r.accept.FindStringSubmatchIndex(s)
}

// Matches reports whether re.search(pattern, s) would find a match.
func (r *Regexp) Matches(s string) bool { return r.search(s) != nil }

// MatchesAtStart reports whether re.match(pattern, s) would find a match: one
// that begins at the start of s. The leftmost match begins there whenever any
// match does.
func (r *Regexp) MatchesAtStart(s string) bool {
	idx := r.search(s)
	return idx != nil && idx[0] == 0
}

// Group1 is the regex1 marker's semantics: m = re.search(...); m and
// m.group(1). ok is false when there is no match, the pattern has no group,
// or group 1 did not participate (Python's m.group(1) is None).
func (r *Regexp) Group1(s string) (string, bool) {
	idx := r.search(s)
	if len(idx) < 4 || idx[2] < 0 {
		return "", false
	}
	return s[idx[2]:idx[3]], true
}

// --- translation ------------------------------------------------------------

// rewrite maps the Python-only escapes/assertions onto RE2:
// \Z -> \z, and a FINAL $ -> (?:\n)?\z. Escapes are respected (\$ and \\Z
// stay literal).
func rewrite(pat string) string {
	var b strings.Builder
	inClass, classStart := false, 0
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if c == '\\' && i+1 < len(pat) {
			next := pat[i+1]
			switch digits := map[byte]int{'u': 4, 'U': 8}[next]; {
			case next == 'Z' && !inClass:
				b.WriteString(`\z`)
			case digits > 0 && i+2+digits <= len(pat) && isHex(pat[i+2:i+2+digits]):
				// Python's \uXXXX and \UXXXXXXXX are RE2's \x{...}
				b.WriteString(`\x{` + pat[i+2:i+2+digits] + `}`)
				i += digits
			default:
				b.WriteByte(c)
				b.WriteByte(next)
			}
			i++
			continue
		}
		switch {
		case inClass:
			// a ] that opens the class, alone or after ^, is a member of it
			if c == ']' && i > classStart+1 && !(i == classStart+2 && pat[classStart+1] == '^') {
				inClass = false
			}
		case c == '[':
			inClass, classStart = true, i
		case c == '$' && i == len(pat)-1:
			b.WriteString(`(?:\n)?\z`)
			continue
		case c == '{' && strings.HasPrefix(pat[i:], "{,"):
			// Python's {,n} is {0,n}; RE2 reads it as the text
			if j := strings.IndexByte(pat[i:], '}'); j > 2 && isDigits(pat[i+2:i+j]) {
				b.WriteString("{0,")
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// head is what may stand before the lookahead: inline flags, the anchor, and
// a run of plain letters, digits or underscores.
var head = regexp.MustCompile(`^((?:\(\?[aiLmsux]+\))?)(\^|\\A)([A-Za-z0-9_]*)$`)

// splitNegLookahead recognises the start-anchored negative-lookahead idiom
// `<flags><^|\A><literal>(?!NEG)REST` and returns the translated (deny,
// accept) patterns. A lookahead anywhere else is an error (never used by the
// tables; refusing is safer than silently mis-matching).
func splitNegLookahead(pat string) (deny, accept string, ok bool, err error) {
	at := strings.Index(pat, "(?!")
	var prefix, rest string
	if at >= 0 && head.MatchString(pat[:at]) {
		prefix, rest = pat[:at], pat[at+len("(?!"):]
	}
	if prefix == "" {
		if at >= 0 || strings.Contains(pat, "(?=") || strings.Contains(pat, "(?<") {
			return "", "", false, fmt.Errorf("pyre: unsupported lookaround in %q "+
				"(only the start-anchored ^(?!...) idiom is translated)", pat)
		}
		return "", "", false, nil
	}
	depth := 1
	end := -1
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return "", "", false, fmt.Errorf("pyre: unbalanced lookahead in %q", pat)
	}
	neg, tail := rest[:end], rest[end+1:]
	if strings.Contains(neg, "(?!") || strings.Contains(tail, "(?!") {
		return "", "", false, fmt.Errorf("pyre: multiple lookaheads in %q", pat)
	}
	// An end anchor that closes an alternative of the lookahead body anchors
	// that alternative of the deny, and only that one.
	alts := alternatives(neg)
	for i, alt := range alts {
		switch {
		case endsWith(alt, `\Z`):
			alts[i] = rewrite(alt[:len(alt)-2]) + `\z`
		case endsWith(alt, "$"):
			alts[i] = rewrite(alt[:len(alt)-1]) + `(?:\n)?\z`
		default:
			alts[i] = rewrite(alt)
		}
	}
	deny = rewrite(prefix) + "(?:" + strings.Join(alts, "|") + ")"
	accept = rewrite(prefix + tail)
	return deny, accept, true, nil
}

// alternatives splits a pattern at its top-level `|`: one that is not
// escaped, not inside a group and not inside a character class.
func alternatives(pat string) []string {
	var out []string
	depth, class, start := 0, false, 0
	for i := 0; i < len(pat); i++ {
		switch c := pat[i]; {
		case c == '\\':
			i++
		case class:
			class = c != ']'
		case c == '[':
			class = true
			if i+1 < len(pat) && pat[i+1] == '^' {
				i++
			}
			if i+1 < len(pat) && pat[i+1] == ']' {
				i++ // a ] that opens a class is a member of it
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			out = append(out, pat[start:i])
			start = i + 1
		}
	}
	return append(out, pat[start:])
}

// endsWith reports whether pat ends with the assertion a ($ or \Z), not with
// those characters escaped.
func endsWith(pat, a string) bool {
	if !strings.HasSuffix(pat, a) {
		return false
	}
	body := pat[:len(pat)-1] // up to the assertion's last character
	slashes := len(body) - len(strings.TrimRight(body, `\`))
	if a == "$" {
		return slashes%2 == 0
	}
	return slashes%2 == 1
}
