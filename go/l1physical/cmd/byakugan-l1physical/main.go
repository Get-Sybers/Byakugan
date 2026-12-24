// byakugan-l1physical reads a case's L1-physical registry and prints its
// rows, one JSON object a line, as they are stored:
//
//	byakugan-l1physical spindles --db .L1-physical.db [--case ID]
//
// byakugan's cross-source stage reads the registry through it to learn which
// machine a source belongs to. It is a separate binary because reading the
// registry needs SQLite, and the engine module has no dependencies.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/l1physical"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

const usage = "usage: byakugan-l1physical spindles --db PATH [--case ID]"

func run(args []string) int {
	if len(args) == 0 || args[0] != "spindles" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("spindles", flag.ContinueOnError)
	path := fs.String("db", "", "the registry to read (required)")
	caseID := fs.String("case", "", "only the rows of this case")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	var only *string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "case" {
			only = caseID
		}
	})
	if err := spindles(*path, only); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-l1physical: %v\n", err)
		return 1
	}
	return 0
}

func spindles(path string, caseID *string) error {
	db, err := l1physical.OpenRead(path)
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.Rows(caseID)
	if err != nil {
		return err
	}
	out := bufio.NewWriterSize(os.Stdout, 1<<16)
	for _, row := range rows {
		if err := writeRow(out, row); err != nil {
			return err
		}
	}
	return out.Flush()
}

// writeRow writes a row as one JSON object with its columns in table order.
// Text that SQLite hands over as bytes is written as text.
func writeRow(out *bufio.Writer, row l1physical.Row) error {
	_ = out.WriteByte('{')
	for i, column := range row.Columns {
		if i > 0 {
			_ = out.WriteByte(',')
		}
		value := row.Values[i]
		if raw, isBytes := value.([]byte); isBytes {
			value = string(raw)
		}
		name, err := json.Marshal(column)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("column %s: %w", column, err)
		}
		_, _ = out.Write(name)
		_ = out.WriteByte(':')
		_, _ = out.Write(encoded)
	}
	_, err := out.WriteString("}\n")
	return err
}
