package carmodel

import (
	"slices"
	"testing"
)

func TestTheEmbeddedModel(t *testing.T) {
	if Version() == "" {
		t.Error("Version: the model does not say which schema it was generated from")
	}
	objects := Objects()
	if len(objects) != 13 {
		t.Fatalf("got %d objects, want the 13 CAR objects: %v", len(objects), objects)
	}
	if !slices.IsSorted(objects) {
		t.Errorf("Objects: not in model order: %v", objects)
	}
	header := Header()
	if len(header) == 0 || header[0] != "timestamp" || !slices.Contains(header, "guid") {
		t.Errorf("Header = %v, want the row header, starting at the timestamp", header)
	}
	for _, object := range objects {
		if !Has(object) || len(Fields(object)) == 0 || len(Actions(object)) == 0 {
			t.Errorf("%s: has=%v, %d fields, %d actions, want some of each",
				object, Has(object), len(Fields(object)), len(Actions(object)))
		}
	}
	for _, rows := range []string{"relationships", "inferred", "content"} {
		if len(Rows(rows)) == 0 {
			t.Errorf("Rows(%q): the model has no columns for them", rows)
		}
	}
}

func TestAnUnknownNameIsNil(t *testing.T) {
	if Has("no_such_object") || Fields("no_such_object") != nil || Actions("no_such_object") != nil {
		t.Error("an object the model does not have: reported present")
	}
	if Rows("no_such_rows") != nil {
		t.Error(`Rows("no_such_rows"): reported present`)
	}
}

func TestACallerCannotChangeTheModel(t *testing.T) {
	Header()[0] = "changed"
	Fields("process")[0] = "changed"
	Actions("process")[0] = "changed"
	Rows("relationships")[0] = "changed"
	for what, got := range map[string][]string{
		"Header": Header(), "Fields": Fields("process"), "Actions": Actions("process"), "Rows": Rows("relationships"),
	} {
		if got[0] == "changed" {
			t.Errorf("%s: a caller's edit reached the model", what)
		}
	}
}
