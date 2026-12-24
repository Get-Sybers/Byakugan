// byakugan-anamnesis reads an Anamnesis car.db and prints its events, one per
// line, in the encoding the engine's stages hand each other:
//
//	byakugan-anamnesis --in car.db [--image NAME]
//
// It is a separate binary because reading car.db needs SQLite, and the engine
// module has no dependencies.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/anamnesis"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("byakugan-anamnesis", flag.ContinueOnError)
	in := fs.String("in", "", "the car.db to read (required)")
	image := fs.String("image", "", "source host of a row that names none (default: the directory holding car.db)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-anamnesis: --in is required")
		return 2
	}
	events, err := anamnesis.Load(*in, *image)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-anamnesis: %v\n", err)
		return 1
	}
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	for _, ev := range events {
		line, err := pyjson.Dumps(ev)
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-anamnesis: %v\n", err)
			return 1
		}
		_, _ = out.WriteString(line)
		_ = out.WriteByte('\n')
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-anamnesis: %v\n", err)
		return 1
	}
	return 0
}
