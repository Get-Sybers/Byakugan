// Package anamnesis makes the engine's events of the rows of a car.db, the
// finished CAR that Anamnesis hands over for a memory image: the memory
// passthrough. byakugan-anamnesis reads the rows, a program of a module of its
// own (go/anamnesis), because that takes SQLite and this module has no
// dependencies. What a row means is said here, by the model.
//
// The events are those of load_anamnesis_car, the Python reader this replaced,
// with each value in its column's one kind (internal/kinds). The vectors under
// testdata/ were recorded from that function.
package anamnesis

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/kinds"
	"github.com/Get-Sybers/Byakugan/go/internal/markers"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// OtherTables returns the tables of a car.db that are not an object's: what a
// plugin gave that has no place in the model. Events makes nothing of them, so
// the reader is told to leave them out.
func OtherTables() ([]string, error) {
	model, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	var names []string
	for name := range model.CarDB().Tables {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}

// ImageName is what an image is called when nothing says: the directory its
// car.db is in.
func ImageName(carDB string) (string, error) {
	abs, err := filepath.Abs(carDB)
	if err != nil {
		return "", err
	}
	dir := filepath.ToSlash(filepath.Dir(abs))
	return dir[strings.LastIndex(dir, "/")+1:], nil
}

// Events returns the event of each row of an object's table, in the order of
// the rows. A row is as byakugan-anamnesis prints it: {"table": name, "row":
// {column: value, ...}}. imageName is the source host of a row that names none.
func Events(rows []*pyjson.Object, imageName string) ([]*pyjson.Object, error) {
	model, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	// The key and the header feed the event header (event, below). Every other
	// column of an object's table is a property of the object.
	shape := model.CarDB()
	header := map[string]bool{shape.Key: true}
	for _, column := range shape.Header {
		header[column] = true
	}
	events := make([]*pyjson.Object, 0, len(rows))
	read := map[string]int{}
	for _, line := range rows {
		named, _ := line.Get("table")
		table, _ := named.(string)
		listed, _ := line.Get("row")
		row, ok := listed.(*pyjson.Object)
		if !ok || table == "" {
			return nil, errors.New("anamnesis: a line of the reader is not a row of a table")
		}
		if _, other := shape.Tables[table]; other {
			continue
		}
		read[table]++
		ev, err := event(table, row, imageName, header)
		if err != nil {
			return nil, fmt.Errorf("anamnesis: table %s row %d: %w", table, read[table], err)
		}
		events = append(events, ev)
	}
	return events, nil
}

// nativeOf is the native record that a row has as JSON text. What is no record is
// kept in one, as every value is that its column cannot hold.
func nativeOf(raw pyjson.Value) *pyjson.Object {
	native := pyjson.NewObject()
	if s, ok := raw.(string); ok {
		if v, err := pyjson.DecodeRecord(s); err == nil {
			raw = v
		}
	}
	if o, ok := raw.(*pyjson.Object); ok {
		return o
	}
	if record.Truthy(raw) {
		refused := pyjson.NewObject()
		refused.Set("native", raw)
		native.Set(kinds.Unconverted, refused)
	}
	return native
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
	native := nativeOf(get("native"))
	// Only a definitive link (a resolved _EPROCESS pointer) is handed on as the
	// signal enrichment's first tier trusts; Anamnesis's own heuristic links are
	// left for enrichment to derive again.
	definitive := get("link_confidence") == "definitive"
	owningGUID, parentGUID := get("owning_guid"), get("parent_guid")
	if table == "process" && definitive && present(parentGUID) {
		if _, has := native.Get("ParentProcessGuid"); !has {
			native.Set("ParentProcessGuid", parentGUID)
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
