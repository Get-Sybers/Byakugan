package carmodel

import (
	"strings"
	"testing"
)

func TestLoadEmbeddedModel(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	names := m.Names()
	if len(names) != 13 {
		t.Fatalf("got %d objects, want the 13 CAR objects: %v", len(names), names)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Errorf("model order: %q is not before %q", names[i-1], names[i])
		}
	}
	proc, ok := m.Get("process")
	if !ok {
		t.Fatal(`Get("process"): not in the model`)
	}
	if len(proc.Fields) == 0 || len(proc.Actions) == 0 {
		t.Errorf("process has %d fields and %d actions, want some of each", len(proc.Fields), len(proc.Actions))
	}
	if _, ok := m.Get("no_such_object"); ok {
		t.Error(`Get("no_such_object"): reported present`)
	}
	for _, rows := range []string{"relationships", "inferred", "content"} {
		if len(m.Rows(rows)) == 0 {
			t.Errorf("Rows(%q): the model has no columns for them", rows)
		}
	}
	if m.Rows("no_such_rows") != nil {
		t.Error(`Rows("no_such_rows"): reported present`)
	}
}

func TestParseRejectsBrokenModels(t *testing.T) {
	cases := map[string]string{
		"not json":           `{`,
		"not an object":      `[]`,
		"no objects":         `{"objects": []}`,
		"unnamed object":     `{"objects": [{"fields": ["a"]}]}`,
		"duplicate name":     `{"objects": [{"name": "file"}, {"name": "file"}]}`,
		"fields not a list":  `{"objects": [{"name": "file", "fields": "a"}]}`,
		"field not a string": `{"objects": [{"name": "file", "fields": ["a", 1]}]}`,
		"no rows":            `{"header": ["guid"], "objects": [{"name": "file"}]}`,
		"rows without columns": `{"header": ["guid"], "objects": [{"name": "file"}],
			"rows": {"relationships": []}}`,
		"a column not a string": `{"header": ["guid"], "objects": [{"name": "file"}],
			"rows": {"relationships": ["timestamp", 1]}}`,
	}
	for name, doc := range cases {
		if _, err := parse([]byte(doc)); err == nil {
			t.Errorf("%s: parse accepted %s", name, doc)
		} else if !strings.HasPrefix(err.Error(), "carmodel: ") {
			t.Errorf("%s: error %q does not name the package", name, err)
		}
	}
}
