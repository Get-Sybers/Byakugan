package carmodel

import (
	"maps"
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
	if CarDBKey() == "" || slices.Contains(CarDBHeader(), CarDBKey()) {
		t.Errorf("a car.db row: key %q, header %v: want a key that is not in the header", CarDBKey(), CarDBHeader())
	}
	if !slices.Contains(CarDBHeader(), "owning_offset") || len(CarDBTable("image_context")) == 0 {
		t.Errorf("a car.db: header %v, image_context %v", CarDBHeader(), CarDBTable("image_context"))
	}
}

func TestAValueIsWrittenAsARowHasIt(t *testing.T) {
	for _, c := range []struct {
		column, value, want string
		ok                  bool
	}{
		{"md5_hash", "5EB63BBBE01EEED093CB22BB8F5ACDC3", "5eb63bbbe01eeed093cb22bb8f5acdc3", true},
		{"key", `HKEY_LOCAL_MACHINE\SYSTEM`, `HKLM\SYSTEM`, true},
		{"type", "RegSz", string(RegistryValueTypeREGSZ), true},
		{"remote_address", "*", "", false},
		{"command_line", " As It Is ", " As It Is ", true},
	} {
		if got, ok := Written(c.column, c.value); got != c.want || ok != c.ok {
			t.Errorf("Written(%q, %q) = %q, %v, want %q, %v", c.column, c.value, got, ok, c.want, c.ok)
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
	if CarDBTable("no_such_table") != nil {
		t.Error(`CarDBTable("no_such_table"): reported present`)
	}
}

func TestACallerCannotChangeTheModel(t *testing.T) {
	Header()[0] = "changed"
	Fields("process")[0] = "changed"
	Actions("process")[0] = "changed"
	Rows("relationships")[0] = "changed"
	CarDBHeader()[0] = "changed"
	CarDBTable("image_context")[0] = "changed"
	for what, got := range map[string][]string{
		"Header": Header(), "Fields": Fields("process"), "Actions": Actions("process"), "Rows": Rows("relationships"),
		"CarDBHeader": CarDBHeader(), "CarDBTable": CarDBTable("image_context"),
	} {
		if got[0] == "changed" {
			t.Errorf("%s: a caller's edit reached the model", what)
		}
	}
}

// The accounts are given as a copy: no caller changes them for another.
func TestServiceAccounts(t *testing.T) {
	want := map[string]string{"S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE"}
	got := ServiceAccounts()
	if !maps.Equal(got, want) {
		t.Fatalf("ServiceAccounts = %v, want %v", got, want)
	}
	got["S-1-5-18"] = "somebody"
	if !maps.Equal(ServiceAccounts(), want) {
		t.Error("ServiceAccounts: a caller changed the model for the next one")
	}
}
