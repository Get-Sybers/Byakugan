package carmodel

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

//go:embed testdata/fixtures.json
var rawFixtures []byte

// types has a value of each class the fixtures are rows of.
var types = map[string]func() any{
	"Authentication": func() any { return new(Authentication) },
	"ContentNode":    func() any { return new(ContentNode) },
	"Email":          func() any { return new(Email) },
	"File":           func() any { return new(File) },
	"Flow":           func() any { return new(Flow) },
	"InferredNode":   func() any { return new(InferredNode) },
	"Module":         func() any { return new(Module) },
	"Process":        func() any { return new(Process) },
	"Registry":       func() any { return new(Registry) },
	"Relationship":   func() any { return new(Relationship) },
	"Socket":         func() any { return new(Socket) },
	"UserSession":    func() any { return new(UserSession) },
}

// decode reads a row into its type. A column the type does not have is an
// error, and a number keeps its digits.
func decode(row []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(row))
	d.DisallowUnknownFields()
	d.UseNumber()
	return d.Decode(into)
}

// The fixtures are the contract (SSOT/fixtures/): every valid row goes into
// its generated type and comes back the same. A struct holds the names of the
// columns and the kind of each value, so it refuses the invalid rows that
// break one of those. A word outside a closed set and a column that has to have
// a value are the schema's to refuse.
func TestTheTypesHoldTheFixtures(t *testing.T) {
	var file struct {
		Fixtures []struct {
			Name  string
			Valid bool
			Class string
			Row   json.RawMessage
		}
	}
	if err := json.Unmarshal(rawFixtures, &file); err != nil {
		t.Fatal(err)
	}
	var valid, refused []string
	for _, f := range file.Fixtures {
		typed, ok := types[f.Class]
		if !ok {
			t.Fatalf("%s is a row of %s: add that type to this test", f.Name, f.Class)
		}
		row := typed()
		err := decode(f.Row, row)
		if !f.Valid {
			if err != nil {
				refused = append(refused, f.Name)
			}
			continue
		}
		valid = append(valid, f.Name)
		if err != nil {
			t.Errorf("%s: %v", f.Name, err)
			continue
		}
		again, err := json.Marshal(row)
		if err != nil {
			t.Errorf("%s: %v", f.Name, err)
			continue
		}
		var want, got map[string]any
		if err := decode(f.Row, &want); err != nil {
			t.Fatal(err)
		}
		if err := decode(again, &got); err != nil {
			t.Fatal(err)
		}
		// an empty column is left out: a struct has no other way to say it
		for column, value := range want {
			if value == nil {
				delete(want, column)
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s came back different:\n got %v\nwant %v", f.Name, got, want)
		}
	}
	if len(valid) < 13 {
		t.Errorf("%d valid fixtures: %v", len(valid), valid)
	}
	want := []string{
		"content.ref-count-is-text", "flow.port-is-an-object", "inferred.unknown-column",
		"module.base-address-is-a-number", "process.pid-is-text", "process.unknown-column",
		"user_session.login-successful-is-a-word", "user_session.timestamp-is-a-number",
	}
	if !slices.Equal(refused, want) {
		t.Errorf("the types refuse %v, want %v", refused, want)
	}
}

// The constants of a closed set are the actions the model lists.
func TestTheConstantsAreTheModels(t *testing.T) {
	for _, action := range []ProcessAction{ProcessActionCreate, ProcessActionTerminate} {
		if !slices.Contains(Actions("process"), string(action)) {
			t.Errorf("%q is not an action of a process: %v", action, Actions("process"))
		}
	}
}
