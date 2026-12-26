// Replays the vectors tests/parity/genf/adapters.py records from the FROZEN
// Python adapters (tests/parity/reference/{winevt,jlecmd}.py). A vector file is
// a recording of what the Python side actually did — never a hand-written
// expectation — so a divergence here is a real port bug.
//
//	python tests/parity/genf/adapters.py
package adapt

import (
	"os"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

func loadVectors(t *testing.T, name string) *pyjson.Object {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read %s: %v (regenerate: python tests/parity/genf/adapters.py)", name, err)
	}
	v, err := pyjson.Decode(data)
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	o, ok := v.(*pyjson.Object)
	if !ok {
		t.Fatalf("%s: not a JSON object", name)
	}
	return o
}

// dumps renders a value the way the parity harness compares events — ordered
// keys, Python json.dumps defaults — so the check covers VALUES, TYPES and KEY
// ORDER at once.
func dumps(t *testing.T, v pyjson.Value) string {
	t.Helper()
	s, err := pyjson.Dumps(v)
	if err != nil {
		t.Fatalf("dumps: %v", err)
	}
	return s
}

func TestWinevtVectors(t *testing.T) {
	doc := loadVectors(t, "winevt_vectors.json")
	cases, ok := ir(doc, "cases").([]pyjson.Value)
	if !ok || len(cases) == 0 {
		t.Fatal("winevt_vectors.json: no cases")
	}
	matched := 0
	covered := map[*winevtRule]bool{}
	for i, cv := range cases {
		c := cv.(*pyjson.Object)
		wrapped, _ := c.Get("wrapped")
		want, _ := c.Get("out")
		obj, ok := wrapped.(*pyjson.Object)
		if !ok {
			t.Fatalf("case %d: wrapped is not an object", i)
		}
		got := Winevt(obj)
		if want == nil {
			if got != nil {
				t.Errorf("case %d: adapt returned a record, Python returned None:\n got: %s",
					i, dumps(t, got))
			}
			continue
		}
		matched++
		if got == nil {
			t.Errorf("case %d: adapt returned None, Python returned:\n want: %s",
				i, dumps(t, want))
			continue
		}
		if g, w := dumps(t, got), dumps(t, want); g != w {
			t.Errorf("case %d differs\n want: %s\n  got: %s", i, w, g)
		}
		// Which RULES entry claimed this record? `Channel` is `channel or
		// source` and `Provider` is source, so re-running the lookup over the
		// emitted pair picks the same entry it did inside Winevt.
		ch, _ := got.Get("Channel")
		prov, _ := got.Get("Provider")
		eid, _ := got.Get("EventId")
		if r := winevtRuleFor(record.PyStr(ch), record.PyStr(prov), eid); r != nil {
			covered[r] = true
		}
	}
	if matched == 0 {
		t.Fatal("no vector matched a rule — the RULES table is empty or unreachable")
	}
	// EVERY entry of the RULES table must be exercised: a layout silently
	// dropped or mis-keyed would otherwise sail through.
	for i := range winevtRules {
		r := &winevtRules[i]
		if !covered[r] {
			t.Errorf("RULES entry (%q, %d) is not exercised by any vector", r.kw, r.eid)
		}
	}
}

func TestJlecmdDotnetDateVectors(t *testing.T) {
	doc := loadVectors(t, "jlecmd_vectors.json")
	rows, ok := ir(doc, "dotnet_date").([]pyjson.Value)
	if !ok || len(rows) == 0 {
		t.Fatal("jlecmd_vectors.json: no dotnet_date rows")
	}
	for i, rv := range rows {
		pair := rv.([]pyjson.Value)
		in, want := pair[0], pair[1]
		got := DotnetDate(in)
		if g, w := dumps(t, got), dumps(t, want); g != w {
			t.Errorf("dotnet_date[%d] (%s): want %s, got %s", i, dumps(t, in), w, g)
		}
	}
}

func TestJlecmdFlattenVectors(t *testing.T) {
	doc := loadVectors(t, "jlecmd_vectors.json")
	rows, ok := ir(doc, "flatten").([]pyjson.Value)
	if !ok || len(rows) == 0 {
		t.Fatal("jlecmd_vectors.json: no flatten rows")
	}
	total := 0
	for i, rv := range rows {
		r := rv.(*pyjson.Object)
		recv, _ := r.Get("rec")
		wantv, _ := r.Get("out")
		want, _ := wantv.([]pyjson.Value)
		rec, ok := recv.(*pyjson.Object)
		if !ok {
			t.Fatalf("flatten[%d]: rec is not an object", i)
		}
		got := Jlecmd(rec)
		if len(got) != len(want) {
			t.Errorf("flatten[%d]: Go yielded %d records, Python %d", i, len(got), len(want))
			continue
		}
		for k := range got {
			if g, w := dumps(t, got[k]), dumps(t, want[k]); g != w {
				t.Errorf("flatten[%d][%d] differs\n want: %s\n  got: %s", i, k, w, g)
			}
		}
		total += len(got)
	}
	if total < 5 {
		t.Fatalf("only %d flattened records across all vectors — coverage collapsed", total)
	}
}

// A part of a record that is not what it should be is as good as none: the rest
// of the record still counts. It used to stop the build of the whole source.
func TestAPartOfTheWrongKindIsNone(t *testing.T) {
	decode := func(s string) *pyjson.Object {
		v, err := pyjson.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return v.(*pyjson.Object)
	}
	flat := Jlecmd(decode(`{"AppId": 1, "SourceFile": "x", "DestListEntries": [7, {"Path": "C:\\a.docx"}]}`))
	if len(flat) != 1 || ir(flat[0], "Path") != `C:\a.docx` || ir(flat[0], "AppId") != nil || ir(flat[0], "SourceFile") != "x" {
		t.Errorf("an application that is a number: %s", dumps(t, flat[0]))
	}
	if got := Jlecmd(decode(`{"AppId": {"AppId": "a"}, "DestListEntries": "none"}`)); len(got) != 0 {
		t.Errorf("entries that are no list gave %d records", len(got))
	}
	const logon = `"event_identifier": 4624, "source_name": "Microsoft-Windows-Security-Auditing", "strings": ["S-1-5-18"]`
	whole := Winevt(decode(`{"Record": {` + logon + `, "xml_string": "<Channel>Security</Channel>"}}`))
	if whole == nil {
		t.Fatal("the logon of this test has no layout")
	}
	for name, row := range map[string]string{
		"a Record that is a list": `{"Record": [1]}`, "no Record": `{}`,
		"XML that is a number": `{"Record": {` + logon + `, "xml_string": 5}}`,
	} {
		if got := Winevt(decode(row)); got != nil && ir(got, "Channel") == "Security" {
			t.Errorf("%s: %s", name, dumps(t, got))
		}
	}
}

// ir is a tiny key lookup (the vector docs are one level deep).
func ir(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}
