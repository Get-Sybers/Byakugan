// Package anamnesis reads Anamnesis's finished CAR, the car.db it writes for a
// memory image, into the engine's events: the memory passthrough. It is the Go
// port of load_anamnesis_car in byakugan/readers.py and returns the same
// events, with each value in its column's one kind (internal/kinds); the vectors
// under testdata/ were recorded from that function.
//
// It is its own module because it needs SQLite (modernc.org/sqlite, no cgo),
// and the engine module at ../ has no dependencies.
package anamnesis

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/kinds"
	"github.com/Get-Sybers/Byakugan/go/internal/markers"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// Load returns the events of carDB, table by table in the order the tables
// were created and row by row. imageName is the source host of a row that
// names none; empty means the name of the directory that holds carDB. The file
// is opened read-only and must exist.
func Load(carDB, imageName string) ([]*pyjson.Object, error) {
	if imageName == "" {
		abs, err := filepath.Abs(carDB)
		if err != nil {
			return nil, fmt.Errorf("anamnesis: %w", err)
		}
		dir := filepath.ToSlash(filepath.Dir(abs))
		imageName = dir[strings.LastIndex(dir, "/")+1:]
	}
	if _, err := os.Stat(carDB); err != nil {
		return nil, fmt.Errorf("anamnesis: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+uriPath(carDB)+"?mode=ro")
	if err != nil {
		return nil, fmt.Errorf("anamnesis: open %q: %w", carDB, err)
	}
	events, err := load(db, imageName)
	if cerr := db.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return nil, fmt.Errorf("anamnesis: %s: %w", carDB, err)
	}
	return events, nil
}

// uriPath escapes the characters a SQLite file: URI gives a meaning to.
func uriPath(path string) string {
	return strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}

func quote(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func load(db *sql.DB, imageName string) ([]*pyjson.Object, error) {
	model, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	shape := model.CarDB()
	// The key and the header feed the event header (event, below). Every other
	// column of an object's table is a property of the object.
	header := map[string]bool{shape.Key: true}
	for _, column := range shape.Header {
		header[column] = true
	}
	tables, err := strings1(db, "SELECT name FROM sqlite_master WHERE type='table'")
	if err != nil {
		return nil, err
	}
	var events []*pyjson.Object
	for _, table := range tables {
		if _, other := shape.Tables[table]; other {
			continue // not an object's: what a plugin gave that has no place in the model
		}
		rows, err := tableRows(db, table)
		if err != nil {
			return nil, fmt.Errorf("table %s: %w", table, err)
		}
		for n, row := range rows {
			ev, err := event(table, row, imageName, header)
			if err != nil {
				return nil, fmt.Errorf("table %s row %d: %w", table, n+1, err)
			}
			events = append(events, ev)
		}
	}
	return events, nil
}

// strings1 returns the first column of every row of query.
func strings1(db *sql.DB, query string) (out []string, err error) {
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// tableRows returns every row of table as column -> value, in column order.
func tableRows(db *sql.DB, table string) (out []*pyjson.Object, err error) {
	// A table or column name cannot be a bound parameter; quote escapes it.
	probe, err := db.Query("SELECT * FROM " + quote(table) + " LIMIT 0") //nolint:gosec // G202: quoted identifier, see above
	if err != nil {
		return nil, err
	}
	cols, err := probe.Columns()
	if cerr := probe.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	// A unary plus returns the stored value with no declared type, so the
	// driver cannot turn the text of a DATETIME column into a time.
	exprs := make([]string, len(cols))
	for i, c := range cols {
		exprs[i] = "+" + quote(c)
	}
	rows, err := db.Query("SELECT " + strings.Join(exprs, ", ") + " FROM " + quote(table)) //nolint:gosec // G202: quoted identifiers, see above
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := pyjson.NewObject()
		for i, c := range cols {
			v, err := value(vals[i])
			if err != nil {
				return nil, fmt.Errorf("column %s: %w", c, err)
			}
			row.Set(c, v)
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// value maps a stored SQLite value onto the engine's value model.
func value(v any) (pyjson.Value, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case int64:
		return pyjson.Int(x), nil
	case float64:
		return x, nil
	case string:
		if !utf8.ValidString(x) {
			return nil, errors.New("text that is not valid UTF-8")
		}
		return x, nil
	case []byte:
		return nil, errors.New("a BLOB has no place in a CAR event")
	default:
		return nil, fmt.Errorf("unexpected %T from the driver", v)
	}
}

// present is Python's `v not in (None, "")`.
func present(v pyjson.Value) bool {
	return v != nil && v != ""
}

// event translates one car.db row into an event, one to one: nothing is mapped
// again and nothing derived again, and each value is given the kind its column
// has. header names the columns that are not properties of the object.
func event(table string, row *pyjson.Object, imageName string, header map[string]bool) (*pyjson.Object, error) {
	get := func(k string) pyjson.Value {
		v, _ := row.Get(k)
		return v
	}
	var native pyjson.Value = pyjson.NewObject()
	if raw := get("native"); record.Truthy(raw) {
		if s, ok := raw.(string); ok {
			if v, err := pyjson.DecodeString(s); err == nil {
				native = v
			}
		}
	}
	// Only a definitive link (a resolved _EPROCESS pointer) is handed on as the
	// signal enrichment's first tier trusts; Anamnesis's own heuristic links are
	// left for enrichment to derive again.
	definitive := get("link_confidence") == "definitive"
	owningGUID, parentGUID := get("owning_guid"), get("parent_guid")
	if table == "process" && definitive && present(parentGUID) {
		obj, ok := native.(*pyjson.Object)
		if !ok {
			return nil, errors.New("native is not an object, so the parent link cannot be recorded in it")
		}
		if _, has := obj.Get("ParentProcessGuid"); !has {
			obj.Set("ParentProcessGuid", parentGUID)
		}
	}
	var owningNative pyjson.Value
	if definitive && present(owningGUID) {
		owningNative = owningGUID
	}
	plugin := get("source_plugin")
	if !record.Truthy(plugin) {
		plugin = "unknown"
	}
	var host pyjson.Value = imageName
	if h := get("hostname"); record.Truthy(h) {
		host = h
	}

	ev := pyjson.NewObject()
	ev.Set("car_object", table)
	for _, k := range []string{"car_action", "timestamp", "guid", "owning_pid", "owning_offset"} {
		ev.Set(k, get(k))
	}
	ev.Set("owning_guid_native", owningNative)
	ev.Set("owning_guid", owningGUID)
	ev.Set("parent_pid", get("parent_pid"))
	ev.Set("parent_guid", parentGUID)
	ev.Set("link_confidence", get("link_confidence"))
	ev.Set("source_artefact", "memory/"+record.PyStr(plugin))
	ev.Set("source_host", host)
	ev.Set("_native", native)
	for _, k := range row.Keys() {
		if !header[k] {
			ev.Set(k, get(k))
		}
	}
	// Memory names principals in friendly form; fold them to the token the
	// artefact maps emit, so SYSTEM reads the same across every source.
	if user, _ := ev.Get("user"); user != nil {
		canon, err := markers.CanonUser(user)
		if err != nil {
			return nil, err
		}
		ev.Set("user", canon)
	}
	// SQLite holds a truth value as 1 or 0, and an address as a number until it
	// is too large for one, and then as text.
	if err := kinds.Apply(ev); err != nil {
		return nil, err
	}
	return ev, nil
}
