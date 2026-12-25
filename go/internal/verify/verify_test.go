package verify

import (
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/treetest"
)

// vectors loads testdata/verify_vectors.json: what byakugan/verify.py
// answers, recorded by tests/gen_go_verify_vectors.py.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/verify_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc.(*pyjson.Object)
}

func text(o *pyjson.Object, key string) string {
	s, _ := get(o, key).(string)
	return s
}

func cases(t *testing.T, doc *pyjson.Object, key string, atLeast int) []*pyjson.Object {
	t.Helper()
	list, _ := get(doc, key).([]pyjson.Value)
	if len(list) < atLeast {
		t.Fatalf("suspiciously few %s vectors: %d", key, len(list))
	}
	out := make([]*pyjson.Object, len(list))
	for i, v := range list {
		out[i] = v.(*pyjson.Object)
	}
	return out
}

func dumps(t *testing.T, v pyjson.Value) string {
	t.Helper()
	s, err := pyjson.Dumps(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// pyHex is Python's hex(n).
func pyHex(v pyjson.Value) string {
	n, ok := Int(v)
	if !ok {
		return "None"
	}
	if n.Sign() < 0 {
		return "-0x" + n.Text(16)[1:]
	}
	return "0x" + n.Text(16)
}

func TestValueTestsAnswerAsThePythonOnesDo(t *testing.T) {
	seen := map[string]int{}
	for _, c := range cases(t, vectors(t), "calls", 400) {
		fn, arg, want := text(c, "fn"), get(c, "arg"), get(c, "want")
		seen[fn]++
		var got pyjson.Value
		switch fn {
		case "empty":
			got = Empty(arg)
		case "int":
			if h := pyHex(arg); h != "None" {
				got = h
			}
		case "port_out_of_range":
			got = PortOutOfRange(arg)
		case "has_term":
			pair := arg.([]pyjson.Value)
			value := ""
			if record.Truthy(pair[0]) { // str(value or "")
				value = record.PyStr(pair[0])
			}
			got = HasTerm(value, pair[1].(string))
		default:
			t.Fatalf("a vector for %q, which this test does not know", fn)
		}
		if dumps(t, got) != dumps(t, want) {
			t.Errorf("%s(%.60s) = %.40s, the Python module answers %.40s", fn, dumps(t, arg), dumps(t, got), dumps(t, want))
		}
	}
	for _, fn := range []string{"empty", "int", "port_out_of_range", "has_term"} {
		if seen[fn] < 20 {
			t.Errorf("only %d vectors for %s", seen[fn], fn)
		}
	}
}

func TestAnIPLiteralIsWhatPythonReadsAsOne(t *testing.T) {
	ip, _ := get(vectors(t), "ip").(*pyjson.Object)
	for want, key := range map[bool]string{true: "valid", false: "invalid"} {
		list, _ := get(ip, key).([]pyjson.Value)
		if len(list) < 1000 {
			t.Fatalf("suspiciously few %s addresses: %d", key, len(list))
		}
		for _, v := range list {
			if IsIPLiteral(v) != want {
				t.Errorf("IsIPLiteral(%s) = %v, and ipaddress finds it %s", dumps(t, v), !want, key)
			}
		}
	}
}

// written writes a vector's tree to a directory of its own.
func written(t *testing.T, c *pyjson.Object) string {
	t.Helper()
	root := t.TempDir()
	if err := treetest.Write(root, get(c, "entries")); err != nil {
		t.Fatal(err)
	}
	return root
}

func number(t *testing.T, c *pyjson.Object, key string) int {
	t.Helper()
	n, ok := get(c, key).(*big.Int)
	if !ok {
		t.Fatalf("%s is not a number in the vectors", key)
	}
	return int(n.Int64())
}

func TestTreesGetThePythonReport(t *testing.T) {
	for _, c := range cases(t, vectors(t), "trees", 12) {
		name := text(c, "name")
		root := written(t, c)
		if got, want := Present(root), get(c, "present") == true; got != want {
			t.Errorf("%s: Present = %v, the Python module says %v", name, got, want)
		}
		checker, err := Run(root)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		report := strings.ReplaceAll(Report(checker), pypath.Realpath(root), "ROOT")
		if want := text(c, "report"); report != want {
			t.Errorf("%s: the report differs from the Python one\n--- go ---\n%s\n--- python ---\n%s", name, report, want)
		}
		failures := make([]pyjson.Value, 0)
		for _, f := range Failures(checker) {
			failures = append(failures, strings.ReplaceAll(f, pypath.Realpath(root), "ROOT"))
		}
		if got, want := dumps(t, failures), dumps(t, get(c, "failures")); got != want {
			t.Errorf("%s: Failures = %s, want %s", name, got, want)
		}
		for key, got := range map[string]int{
			"passed": checker.Passed, "failed": checker.Failed, "skipped": checker.Skipped,
			"os_families_covered": checker.OSFamiliesCovered, "os_families_total": checker.OSFamiliesTotal,
		} {
			if want := number(t, c, key); got != want {
				t.Errorf("%s: %s = %d, the Python module counts %d", name, key, got, want)
			}
		}
	}
}

// Python raises where an action or a verb cannot be looked up in a set. The
// Go run-through fails there too, and says what it could not look up.
func TestTreesThePythonModuleRaisesOnAreRefused(t *testing.T) {
	for _, c := range cases(t, vectors(t), "error_trees", 4) {
		checker, err := Run(written(t, c))
		if err == nil {
			t.Errorf("%s: ran, with %d failed; the Python module raises %s", text(c, "name"), checker.Failed, text(c, "raises"))
		} else if !strings.Contains(err.Error(), "unhashable type") {
			t.Errorf("%s: failed with %q", text(c, "name"), err)
		}
	}
}

// The checker reads the tree at its real path, so the report names the same
// directory whichever way it was reached.
func TestTheReportNamesTheRealDirectory(t *testing.T) {
	root := pypath.Realpath(t.TempDir())
	if err := os.MkdirAll(root+"/real/tree", 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(root+"/real/tree/car_file.jsonl", []byte(`{"car_action": "create"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", root+"/link"); err != nil {
		t.Fatal(err)
	}
	for _, reached := range []string{"/real/tree", "/link/tree", "/link/../real/tree/", "/real/./tree/.", "/link/tree/../../link/tree"} {
		checker, err := Run(root + reached)
		if err != nil {
			t.Fatal(err)
		}
		if checker.CarDir != root+"/real/tree" {
			t.Errorf("reached by %s, the checker reads %s", reached, checker.CarDir)
		}
	}
	missing, err := Run(root + "/link/absent/../gone")
	if err != nil || missing.CarDir != root+"/real/gone" || missing.Failed == 0 {
		t.Errorf("a directory that is not there: %v, %+v", err, missing)
	}
}

// The value tests on the cases their rules were written for: a PID is a
// number in decimal or in hex, "0" is a value, a term is a whole word of a
// name, and an address is one a machine could have.
func TestValueHelpers(t *testing.T) {
	for text, want := range map[string]int64{"4536": 4536, "0x11b8": 4536} {
		if n, ok := Int(text); !ok || n.Int64() != want {
			t.Errorf("Int(%q) = %v, %v, want %d", text, n, ok, want)
		}
	}
	for _, text := range []string{"abc", ""} {
		if n, ok := Int(text); ok {
			t.Errorf("Int(%q) = %v, want none", text, n)
		}
	}
	if !Empty(nil) || !Empty("  ") || Empty("0") {
		t.Errorf("Empty: nil %v, blanks %v, \"0\" %v", Empty(nil), Empty("  "), Empty("0"))
	}
	if !HasTerm("anamnesis_memory_pslist", "memory") || HasTerm("memoryless", "memory") {
		t.Error("HasTerm takes a term for a whole word of a name, and nothing else")
	}
	for address, want := range map[string]bool{"10.0.0.1": true, "fe80::1": true, "999.999.999.999": false, "12345": false} {
		if IsIPLiteral(address) != want {
			t.Errorf("IsIPLiteral(%q) = %v, want %v", address, !want, want)
		}
	}
}

// The rows of an object are read from every source of a tree, in the order
// of the sources, and a line that is not a row is passed over.
func TestLoadRowsSpansSourcesAndSkipsBadLines(t *testing.T) {
	dir := t.TempDir()
	for file, text := range map[string]string{
		"a/car_file.jsonl": "{\"guid\": \"1\"}\n\nnot json\n[1, 2]\n",
		"b/car_file.jsonl": "{\"guid\": \"2\"}\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	var guids []string
	for _, row := range LoadRows(dir, "file") {
		guid, _ := row.Get("guid")
		guids = append(guids, guid.(string))
	}
	if len(guids) != 2 || guids[0] != "1" || guids[1] != "2" {
		t.Errorf("LoadRows read %v, want the rows 1 and 2", guids)
	}
	if rows := LoadRows(dir, "flow"); len(rows) != 0 {
		t.Errorf("LoadRows read %d rows of an object the tree does not hold", len(rows))
	}
}
