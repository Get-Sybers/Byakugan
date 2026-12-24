package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/enrich"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// cmdFold reads one event per line and prints them with every group of
// same-event rows folded into one, in first-seen order.
func cmdFold(args []string) int {
	fs := flag.NewFlagSet("fold", flag.ExitOnError)
	in := fs.String("in", "", "events file, one JSON object per line; - reads stdin (required)")
	mode := fs.String("mode", "", "additive or most_populated (default: what the rules say)")
	_ = fs.Parse(args)
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse fold: --in is required")
		return 2
	}
	events, err := readEvents(*in)
	if err == nil {
		events, err = enrich.Fold(events, *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse fold: %v\n", err)
		return 1
	}
	return writeEvents("fold", events)
}

// writeEvents prints one event per stdout line, as every stage command does.
func writeEvents(command string, events []*pyjson.Object) int {
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	for _, ev := range events {
		line, err := pyjson.Dumps(ev)
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse %s: %v\n", command, err)
			return 1
		}
		_, _ = out.WriteString(line)
		_ = out.WriteByte('\n')
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse %s: %v\n", command, err)
		return 1
	}
	return 0
}
