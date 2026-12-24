// Package store is the engine's row store: one source's finished CAR events
// held in memory, the per-object JSONL tree written from them, and the readers
// of an already written tree. It is the Go port of byakugan/store.py and writes
// the same bytes: the vectors under testdata/ were recorded from that module.
package store

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// Header is the stored row header, in column order (docs/DataModel.md, "The
// stored header").
var Header = []string{"timestamp", "car_action", "guid", "owning_guid", "volume_guid",
	"mac_address", "device_serial", "link_confidence", "source_artefact",
	"source_host", "native"}

// Count is the number of rows one object holds.
type Count struct {
	Object string
	Rows   int
}

// Store holds one source's rows, one list per CAR object.
type Store struct {
	model *carmodel.Model
	rows  map[string][]*pyjson.Object
}

// New returns an empty store over the embedded CAR model.
func New() (*Store, error) {
	m, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	return &Store{model: m, rows: map[string][]*pyjson.Object{}}, nil
}

// columns is the header followed by the object's own fields.
func (s *Store) columns(obj string) ([]string, error) {
	spec, ok := s.model.Get(obj)
	if !ok {
		return nil, fmt.Errorf("store: %q is not a CAR object", obj)
	}
	cols := append([]string(nil), Header...)
	for _, f := range spec.Fields {
		if !inHeader(f) {
			cols = append(cols, f)
		}
	}
	return cols, nil
}

func inHeader(name string) bool {
	for _, h := range Header {
		if h == name {
			return true
		}
	}
	return false
}

// InsertEvents stores each event as a row: every column of its object (absent
// ones null), the event's `_native` as `native`, then `car_object`. It returns
// the number of rows stored.
func (s *Store) InsertEvents(events []*pyjson.Object) (int, error) {
	for i, ev := range events {
		v, _ := ev.Get("car_object")
		obj, ok := v.(string)
		if !ok {
			return i, fmt.Errorf("store: event %d has no car_object", i)
		}
		cols, err := s.columns(obj)
		if err != nil {
			return i, fmt.Errorf("store: event %d: %w", i, err)
		}
		row := pyjson.NewObject()
		for _, c := range cols {
			if c != "native" {
				val, _ := ev.Get(c)
				row.Set(c, val)
				continue
			}
			native, _ := ev.Get("_native")
			if !record.Truthy(native) {
				native = pyjson.NewObject()
			}
			row.Set(c, native)
		}
		row.Set("car_object", obj)
		s.rows[obj] = append(s.rows[obj], row)
	}
	return len(events), nil
}

// Rows returns one object's rows in insertion order (the caller must not
// mutate the slice).
func (s *Store) Rows(obj string) []*pyjson.Object { return s.rows[obj] }

// Counts returns the populated objects in model order with their row counts.
func (s *Store) Counts() []Count {
	var out []Count
	for _, name := range s.model.Names() {
		if n := len(s.rows[name]); n > 0 {
			out = append(out, Count{Object: name, Rows: n})
		}
	}
	return out
}

// ExportJSONL writes one car_<object>.jsonl per populated object under outDir,
// one row per line, and returns what it wrote. A file is rewritten whole; the
// file of an object with no rows is left alone.
func (s *Store) ExportJSONL(outDir string) ([]Count, error) {
	if err := os.MkdirAll(outDir, 0o777); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	counts := s.Counts()
	for _, c := range counts {
		if err := WriteJSONL(filepath.Join(outDir, "car_"+c.Object+".jsonl"), s.rows[c.Object]); err != nil {
			return nil, err
		}
	}
	return counts, nil
}

// WriteJSONL writes rows to path, one json.dumps line each, replacing the file.
func WriteJSONL(path string, rows []*pyjson.Object) (err error) {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("store: %w", cerr)
		}
	}()
	w := bufio.NewWriterSize(f, 1<<20)
	for _, row := range rows {
		line, derr := pyjson.Dumps(row)
		if derr != nil {
			return fmt.Errorf("store: %s: %w", path, derr)
		}
		_, _ = w.WriteString(line)
		_ = w.WriteByte('\n')
	}
	if ferr := w.Flush(); ferr != nil {
		return fmt.Errorf("store: %w", ferr)
	}
	return nil
}

// ReadJSONL returns every JSON object that sits on its own line of path, in
// file order. A file that cannot be opened yields nothing, and a blank line, an
// unparseable line or a line that is not an object is skipped, so a vanished or
// half-written file never fails a reader. A file that is not UTF-8 is an error.
func ReadJSONL(path string) ([]*pyjson.Object, error) {
	f, err := os.Open(path)
	if err != nil {
		// A missing file is an empty file, as in the Python reader.
		return nil, nil
	}
	if st, serr := f.Stat(); serr == nil && st.IsDir() {
		// Python cannot open a directory, and reads it as a missing file.
		_ = f.Close()
		return nil, nil
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("store: %s: %w", path, err)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("store: %s is not valid UTF-8", path)
	}
	var rows []*pyjson.Object
	for _, line := range splitLines(data) {
		text := record.Strip(string(line))
		if text == "" {
			continue
		}
		v, derr := pyjson.DecodeString(text)
		if derr != nil {
			continue
		}
		if row, ok := v.(*pyjson.Object); ok {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// splitLines splits text the way Python's text mode does: at "\n", "\r\n" and
// a lone "\r".
func splitLines(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] != '\n' && data[i] != '\r' {
			continue
		}
		lines = append(lines, data[start:i])
		if data[i] == '\r' && i+1 < len(data) && data[i+1] == '\n' {
			i++
		}
		start = i + 1
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

// ReadObjectJSONL returns the rows of car_<obj>.jsonl under carDir, each with
// `car_object` set when the line did not carry it.
func ReadObjectJSONL(carDir, obj string) ([]*pyjson.Object, error) {
	rows, err := ReadJSONL(filepath.Join(carDir, "car_"+obj+".jsonl"))
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if _, ok := row.Get("car_object"); !ok {
			row.Set("car_object", obj)
		}
	}
	return rows, nil
}

// ReadEvents returns the rows of a written tree as events, the shape
// InsertEvents takes: `native` becomes `_native` (an empty object when it was
// not one). objects limits and orders what is read; nil reads every object of
// the model, in model order.
func ReadEvents(carDir string, objects []string) ([]*pyjson.Object, error) {
	if objects == nil {
		m, err := carmodel.Load()
		if err != nil {
			return nil, err
		}
		objects = m.Names()
	}
	var events []*pyjson.Object
	for _, obj := range objects {
		rows, err := ReadObjectJSONL(carDir, obj)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			native, _ := row.Get("native")
			row.Delete("native")
			if _, ok := native.(*pyjson.Object); !ok {
				native = pyjson.NewObject()
			}
			row.Set("_native", native)
			events = append(events, row)
		}
	}
	return events, nil
}
