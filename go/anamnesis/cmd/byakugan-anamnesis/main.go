// byakugan-anamnesis reads an Anamnesis car.db and prints its rows, one line
// of JSON each, as they are stored:
//
//	byakugan-anamnesis --in car.db [--skip TABLE,TABLE]
//
// The engine starts it and makes events of what it prints
// (`byakugan-parse anamnesis` prints those). It is a binary of its own because
// reading car.db needs SQLite, and the engine's module has no dependencies.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/anamnesis"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("byakugan-anamnesis", flag.ContinueOnError)
	in := fs.String("in", "", "the car.db to read (required)")
	skip := fs.String("skip", "", "tables to leave out, separated by commas")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-anamnesis: --in is required")
		return 2
	}
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	err := anamnesis.WriteRows(out, *in, strings.Split(*skip, ",")...)
	if ferr := out.Flush(); err == nil {
		err = ferr
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-anamnesis: %v\n", err)
		return 1
	}
	return 0
}
