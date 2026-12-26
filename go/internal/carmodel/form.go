package carmodel

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// Form is how a value is written: a type or a closed set of the schema
// (SSOT/model/car/types.yaml). Two sources write one hash in capital letters and
// in small ones, and a row has it in one way.
type Form struct {
	around  string // characters a value may have around it
	letters string // "lower" or "upper", or as they are
	dash    string // what stands in it where a source has a dash
	address bool   // it is an IP address, which has a short form of its own
	starts  []start
	pattern *regexp.Regexp    // what it has to match then
	words   map[string]string // of a closed set: every way to write a word, in small letters
}

// start is a beginning that a path may have, in small letters, and how it is
// written.
type start struct{ said, word string }

// Written is a value in its form. ok is false for one that is not of it however
// it is read.
func (f *Form) Written(value string) (written string, ok bool) {
	s := record.Strip(value)
	if f.words != nil {
		word, ok := f.words[record.PyLower(s)]
		return word, ok
	}
	s = strings.TrimFunc(s, func(r rune) bool { return record.IsSpace(r) || strings.ContainsRune(f.around, r) })
	switch f.letters {
	case "lower":
		s = record.PyLower(s)
	case "upper":
		s = strings.ToUpper(s)
	}
	if f.dash != "" {
		s = strings.ReplaceAll(s, "-", f.dash)
	}
	if f.address {
		bare, _, _ := strings.Cut(s, "%") // what follows is the number of an interface
		addr, err := netip.ParseAddr(bare)
		if err != nil {
			return "", false
		}
		s = addr.Unmap().String()
	}
	for _, b := range f.starts {
		n := len(b.said)
		if len(s) >= n && strings.ToLower(s[:n]) == b.said && (len(s) == n || s[n] == '\\') {
			s = b.word + s[n:]
			break
		}
	}
	if s == "" || (f.pattern != nil && !f.pattern.MatchString(s)) {
		return "", false
	}
	return s, true
}

// Form returns the form that the schema calls name, nil if it has none.
func (m *Model) Form(name string) *Form { return m.forms[name] }

// FormOf returns the form of a column's values, nil for a column that has none.
// It is one, whatever the object.
func (m *Model) FormOf(column string) *Form { return m.written[column] }

// allForms reads the forms, by name, and by the columns they are of.
func allForms(doc *pyjson.Object) (byName, byColumn map[string]*Form, err error) {
	listed, _ := doc.Get("forms")
	named, _ := listed.(*pyjson.Object)
	listed, _ = doc.Get("written")
	columns, _ := listed.(*pyjson.Object)
	if named == nil || columns == nil {
		return nil, nil, fmt.Errorf("the model does not say how its values are written")
	}
	byName = make(map[string]*Form, named.Len())
	for _, name := range named.Keys() {
		v, _ := named.Get(name)
		if byName[name], err = oneForm(v); err != nil {
			return nil, nil, fmt.Errorf("form %s: %w", name, err)
		}
	}
	byColumn = make(map[string]*Form, columns.Len())
	for _, column := range columns.Keys() {
		v, _ := columns.Get(column)
		name, _ := v.(string)
		if byColumn[column] = byName[name]; byColumn[column] == nil {
			return nil, nil, fmt.Errorf("written: %s is %q, which is no form", column, name)
		}
	}
	return byName, byColumn, nil
}

func oneForm(v pyjson.Value) (*Form, error) {
	o, ok := v.(*pyjson.Object)
	if !ok {
		return nil, fmt.Errorf("it is not an object")
	}
	f := &Form{}
	for _, key := range o.Keys() {
		v, _ := o.Get(key)
		text, _ := v.(string)
		switch key {
		case "around":
			f.around = text
		case "letters":
			f.letters = text
		case "dash":
			f.dash = text
		case "read_as":
			f.address = text == "address"
		case "pattern":
			var err error
			if f.pattern, err = regexp.Compile(text); err != nil {
				return nil, err
			}
		case "starts", "words":
			said, ok := v.(*pyjson.Object)
			if !ok {
				return nil, fmt.Errorf("%s is not an object", key)
			}
			if key == "words" {
				f.words = make(map[string]string, said.Len())
			}
			for _, way := range said.Keys() {
				v, _ := said.Get(way)
				word, _ := v.(string)
				if key == "words" {
					f.words[way] = word
				} else {
					f.starts = append(f.starts, start{way, word})
				}
			}
		default:
			return nil, fmt.Errorf("it says %q, which nothing here reads", key)
		}
	}
	return f, nil
}
