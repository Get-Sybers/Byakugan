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
	// a column is of one kind, a text unless the model says otherwise
	kinds := m.Kinds("process")
	for column, want := range map[string]Kind{
		"pid": Integer, "signature_valid": Boolean, "command_line": Text, "guid": Text, "source_host": Text,
		"owning_pid": Integer, "parent_pid": Integer, // what an event is linked by
	} {
		if kinds[column] != want {
			t.Errorf("process.%s holds %q, want %q", column, kinds[column], want)
		}
	}
	if kinds := m.Kinds("email"); kinds["to"] != List || kinds["from"] != Text {
		t.Errorf("email.to holds %q and email.from %q, want a list and a text", kinds["to"], kinds["from"])
	}
	if _, ok := kinds["native"]; ok || m.Kinds("no_such_object") != nil {
		t.Error("Kinds: a kind for the source's own record, or for an object the model does not have")
	}
	for _, rows := range []string{"relationships", "inferred", "content"} {
		if len(m.Rows(rows)) == 0 {
			t.Errorf("Rows(%q): the model has no columns for them", rows)
		}
	}
	if m.Rows("no_such_rows") != nil {
		t.Error(`Rows("no_such_rows"): reported present`)
	}
	db := m.CarDB()
	if db.Key == "" || len(db.Header) == 0 || len(db.Tables) == 0 {
		t.Errorf("CarDB: key %q, %d header columns, %d other tables: want some of each", db.Key, len(db.Header), len(db.Tables))
	}
}

// Each broken model is refused for its own fault: everything before the fault
// is sound, and the error says what is wrong.
func TestParseRejectsBrokenModels(t *testing.T) {
	const (
		header  = `"header": ["guid"]`
		objects = `"objects": [{"name": "file", "fields": ["a"], "kinds": {"a": "integer"}, "actions": ["create"]}]`
		rows    = `"rows": {"relationships": ["timestamp"]}`
		db      = `"car_db": {"key": "event_id", "header": ["guid", "owning_pid"], "kinds": {"owning_pid": "integer"}, "tables": {"side": ["a"]}}`
		others  = db + `, "inherits": {"from_owning_process": ["uid"]}, "service_accounts": {"S-1-5-18": "SYSTEM"}`
		carDB   = others + `, "forms": {"hex": {"letters": "lower", "pattern": "^[0-9a-f]+$"}}, "written": {"a": "hex"}`
	)
	if _, err := parse([]byte("{" + header + "," + objects + "," + rows + "," + carDB + "}")); err != nil {
		t.Fatalf("the sound model the cases are made from: %v", err)
	}
	cases := []struct{ name, doc, want string }{
		{"not json", `{`, ""},
		{"not an object", `[]`, "is not an object"},
		{"no objects", `{"objects": []}`, "has no objects"},
		{"no header", "{" + objects + "}", "has no header"},
		{"no rows", "{" + header + "," + objects + "}", "has no rows"},
		{"rows without columns", "{" + header + "," + objects + `, "rows": {"relationships": []}}`, "relationships has no columns"},
		{"a column not a string", "{" + header + "," + objects + `, "rows": {"relationships": ["timestamp", 1]}}`, "relationships[1] is not a string"},
		{"no car_db", "{" + header + "," + objects + "," + rows + "}", "has no car_db"},
		{"car_db without a key", "{" + header + "," + objects + "," + rows + `, "car_db": {"header": ["guid"]}}`, "a key and a header"},
		{"car_db without a header", "{" + header + "," + objects + "," + rows + `, "car_db": {"key": "event_id"}}`, "a key and a header"},
		{"a car_db table without columns", "{" + header + "," + objects + "," + rows + `, "car_db": {"key": "k", "header": ["a"], "tables": {"side": []}}}`, "side has no columns"},
		{"car_db without kinds", "{" + header + "," + objects + "," + rows + `, "car_db": {"key": "k", "header": ["a"], "tables": {}}}`, "which of its columns are not text"},
		{"no inherits", "{" + header + "," + objects + "," + rows + "," + db + "}", "does not say what a row inherits"},
		{"inherits not a list", "{" + header + "," + objects + "," + rows + "," + db + `, "inherits": {"from_owning_process": "uid"}}`, "from_owning_process is not a list"},
		{"no service accounts", "{" + header + "," + objects + "," + rows + "," + db + `, "inherits": {}}`, "has no service accounts"},
		{"an account without a name", "{" + header + "," + objects + "," + rows + "," + db + `, "inherits": {}, "service_accounts": {"S-1-5-18": 1}}`, "S-1-5-18 has no name"},
		{"no forms", "{" + header + "," + objects + "," + rows + "," + others + "}", "how its values are written"},
		{"a form that is not an object", "{" + header + "," + objects + "," + rows + "," + others + `, "forms": {"hex": 1}, "written": {}}`, "form hex: it is not an object"},
		{"a form's pattern that is none", "{" + header + "," + objects + "," + rows + "," + others + `, "forms": {"hex": {"pattern": "["}}, "written": {}}`, "form hex: error parsing regexp"},
		{"a form's words that are none", "{" + header + "," + objects + "," + rows + "," + others + `, "forms": {"hex": {"words": "a"}}, "written": {}}`, "form hex: words is not an object"},
		{"a form that says what nothing reads", "{" + header + "," + objects + "," + rows + "," + others + `, "forms": {"hex": {"colour": "blue"}}, "written": {}}`, `form hex: it says "colour"`},
		{"a column with a form that is none", "{" + header + "," + objects + "," + rows + "," + others + `, "forms": {}, "written": {"a": "hex"}}`, `a is "hex", which is no form`},
		{"unnamed object", "{" + header + "," + rows + "," + carDB + `, "objects": [{"fields": ["a"]}]}`, "object 0 has no name"},
		{"duplicate name", "{" + header + "," + rows + "," + carDB + `, "objects": [{"name": "file", "kinds": {}}, {"name": "file"}]}`, "is listed twice"},
		{"fields not a list", "{" + header + "," + rows + "," + carDB + `, "objects": [{"name": "file", "fields": "a"}]}`, "fields is not a list"},
		{"field not a string", "{" + header + "," + rows + "," + carDB + `, "objects": [{"name": "file", "fields": ["a", 1]}]}`, "fields[1] is not a string"},
		{"no kinds", "{" + header + "," + rows + "," + carDB + `, "objects": [{"name": "file", "fields": ["a"]}]}`, "which of its columns are not text"},
		{"an unknown kind", "{" + header + "," + rows + "," + carDB + `, "objects": [{"name": "file", "fields": ["a"], "kinds": {"a": "colour"}}]}`, `a is "colour"`},
		{"a kind for no field", "{" + header + "," + rows + "," + carDB + `, "objects": [{"name": "file", "fields": ["a"], "kinds": {"b": "integer"}}]}`, `b is "integer"`},
	}
	for _, c := range cases {
		_, err := parse([]byte(c.doc))
		switch {
		case err == nil:
			t.Errorf("%s: parse accepted %s", c.name, c.doc)
		case !strings.HasPrefix(err.Error(), "carmodel: "):
			t.Errorf("%s: error %q does not name the package", c.name, err)
		case !strings.Contains(err.Error(), c.want):
			t.Errorf("%s: error %q does not say %q", c.name, err, c.want)
		}
	}
}
