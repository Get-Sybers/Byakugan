// Package anamnesis reads a car.db, the SQLite file in which Anamnesis hands
// over the finished CAR of a memory image, and gives its rows as they are
// stored. What a row means is the engine's to say (go/internal/anamnesis):
// nothing here names a table or a column.
//
// It is a module of its own because it needs SQLite (modernc.org/sqlite, no
// cgo), and the engine's module has no dependencies. It does not depend on the
// engine either, so it has no model that could fall behind the engine's.
package anamnesis

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)
)

// WriteRows writes every row of carDB to w, one line of JSON each:
//
//	{"table": "process", "row": {"event_id": 1, "guid": "...", ...}}
//
// table by table in the order the tables were created, and row by row, with
// each row's columns in stored order. It leaves out the tables named in skip.
// The file is opened read-only and must exist.
func WriteRows(w io.Writer, carDB string, skip ...string) error {
	if _, err := os.Stat(carDB); err != nil {
		return fmt.Errorf("anamnesis: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+uriPath(carDB)+"?mode=ro")
	if err != nil {
		return fmt.Errorf("anamnesis: open %q: %w", carDB, err)
	}
	if err := errors.Join(writeTables(w, db, skip), db.Close()); err != nil {
		return fmt.Errorf("anamnesis: %s: %w", carDB, err)
	}
	return nil
}

// uriPath escapes the characters a SQLite file: URI gives a meaning to.
func uriPath(path string) string {
	return strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}

func quote(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

func writeTables(w io.Writer, db *sql.DB, skip []string) error {
	tables, err := tableNames(db)
	if err != nil {
		return err
	}
	for _, table := range tables {
		if slices.Contains(skip, table) {
			continue
		}
		if err := writeTable(w, db, table); err != nil {
			return fmt.Errorf("table %s: %w", table, err)
		}
	}
	return nil
}

// tableNames returns the tables, in the order they were created.
func tableNames(db *sql.DB) (out []string, err error) {
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table'")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// columnNames returns the columns of a table, in stored order.
func columnNames(db *sql.DB, table string) (columns []string, err error) {
	// A table or column name cannot be a bound parameter; quote escapes it.
	probe, err := db.Query("SELECT * FROM " + quote(table) + " LIMIT 0") //nolint:gosec // G202: quoted identifier, see above
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, probe.Close()) }()
	return probe.Columns()
}

func writeTable(w io.Writer, db *sql.DB, table string) (err error) {
	columns, err := columnNames(db, table)
	if err != nil {
		return err
	}
	// A unary plus returns the stored value with no declared type, so the
	// driver cannot turn the text of a DATETIME column into a time.
	exprs := make([]string, len(columns))
	for i, column := range columns {
		exprs[i] = "+" + quote(column)
	}
	rows, err := db.Query("SELECT " + strings.Join(exprs, ", ") + " FROM " + quote(table)) //nolint:gosec // G202: quoted identifiers, see columnNames
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	values := make([]any, len(columns))
	into := make([]any, len(columns))
	for i := range values {
		into[i] = &values[i]
	}
	for n := 1; rows.Next(); n++ {
		if err := rows.Scan(into...); err != nil {
			return err
		}
		line, err := rowLine(table, columns, values)
		if err != nil {
			return fmt.Errorf("row %d: %w", n, err)
		}
		if _, err := w.Write(line); err != nil {
			return err
		}
	}
	return rows.Err()
}

// rowLine is one row as a line of JSON. The columns keep their order, which
// encoding/json does not give a map.
func rowLine(table string, columns []string, values []any) ([]byte, error) {
	name, err := value(table)
	if err != nil {
		return nil, err
	}
	line := slices.Concat([]byte(`{"table": `), name, []byte(`, "row": {`))
	for i, column := range columns {
		key, err := value(column)
		if err != nil {
			return nil, err
		}
		stored, err := value(values[i])
		if err != nil {
			return nil, fmt.Errorf("column %s: %w", column, err)
		}
		if i > 0 {
			line = append(line, ", "...)
		}
		line = slices.Concat(line, key, []byte(": "), stored)
	}
	return append(line, "}}\n"...), nil
}

// value is a stored SQLite value as JSON. A real number keeps a point or an
// exponent, so that nobody takes it for a whole one. What was carved out of memory
// can be anything, and no value stops the reading: text has U+FFFD for what is not
// UTF-8, as that of every other source, and a BLOB is given in hex.
func value(v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return []byte("null"), nil
	case int64:
		return strconv.AppendInt(nil, x, 10), nil
	case float64:
		switch { // as the engine and Python write them: JSON itself has no word for either
		case math.IsInf(x, 1):
			return []byte("Infinity"), nil
		case math.IsInf(x, -1):
			return []byte("-Infinity"), nil
		}
		s := strconv.FormatFloat(x, 'g', -1, 64)
		if !strings.ContainsAny(s, ".e") {
			s += ".0"
		}
		return []byte(s), nil
	case string:
		return json.Marshal(x)
	case []byte:
		return json.Marshal(hex.EncodeToString(x))
	default:
		return nil, fmt.Errorf("unexpected %T from the driver", v)
	}
}
