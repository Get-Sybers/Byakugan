package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/readers"
	"github.com/Get-Sybers/Byakugan/go/internal/timeline"
)

// parseInterleaved parses args that mix flags and positional arguments in any
// order, as argparse takes them, and returns the positional ones. Everything
// after a bare "--" is positional.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if taken := len(args) - len(rest); taken > 0 && args[taken-1] == "--" {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// given returns the value of a string flag, or nil when the flag was not on
// the command line: an empty value that was given is still a value.
func given(fs *flag.FlagSet, name string, value *string) *string {
	var out *string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			out = value
		}
	})
	return out
}

// readEntries reads timeline entries made elsewhere, one JSON object a line.
func readEntries(path string) ([]*pyjson.Object, error) {
	if path == "-" {
		path = "/dev/stdin"
	}
	var out []*pyjson.Object
	err := readers.ForEach(path, func(v pyjson.Value) error {
		if e, ok := v.(*pyjson.Object); ok {
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

// cmdTimeline is `python -m byakugan.timeline`: it writes the timeline of a
// tree, or of every tree under a directory, and prints a one-line summary.
// It exits 0 when the timeline has entries and 1 when it has none.
func cmdTimeline(args []string) int {
	fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
	out := fs.String("out", "", "output path (default: <car_dir>/timeline.jsonl)")
	host := fs.String("host", "", "only events whose source_host matches")
	after := fs.String("after", "", "only events at or after this ISO timestamp")
	before := fs.String("before", "", "only events at or before this ISO timestamp")
	objectsOnly := fs.Bool("objects-only", false, "leave the relationship edges out")
	edgesOnly := fs.Bool("edges-only", false, "leave the object events out")
	inRangeOnly := fs.Bool("in-range-only", false,
		"leave out entries stamped before 1980 or after the run (they are counted either way)")
	entries := fs.String("entries", "",
		"take the entries from this JSONL file (- for stdin) instead of the tree; car_dir then only names the default --out")
	positional, err := parseInterleaved(fs, args)
	if err != nil {
		return 2
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "byakugan-parse timeline: one car_dir is required")
		return 2
	}
	if *objectsOnly && *edgesOnly {
		fmt.Fprintln(os.Stderr, "byakugan-parse timeline: --edges-only: not allowed with argument --objects-only")
		return 2
	}
	carDir := positional[0]
	opts := timeline.Options{
		Host: given(fs, "host", host), After: given(fs, "after", after), Before: given(fs, "before", before),
		ObjectsOnly: *objectsOnly, EdgesOnly: *edgesOnly,
	}
	var rows []*pyjson.Object
	if *entries != "" {
		var made []*pyjson.Object
		if made, err = readEntries(*entries); err == nil {
			rows, err = timeline.FromEntries(made, opts)
		}
	} else {
		rows, err = timeline.Build(carDir, opts)
	}
	if err != nil {
		// What Python ends on with SystemExit(message): the message alone.
		var noTree *timeline.NoTreeError
		if errors.As(err, &noTree) || errors.Is(err, timeline.ErrBound) {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintf(os.Stderr, "byakugan-parse timeline: %v\n", err)
		}
		return 1
	}
	if *out == "" {
		*out = pypath.Join(carDir, timeline.File)
	}
	now := time.Now().UTC()
	extent := timeline.Span(rows, now)
	if *inRangeOnly {
		kept := rows[:0:0]
		for _, e := range rows {
			if timeline.InRange(e, now) {
				kept = append(kept, e)
			}
		}
		rows = kept
	}
	if err := timeline.WriteJSONL(rows, *out); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse timeline: %v\n", err)
		return 1
	}
	objects, edges := 0, 0
	for _, e := range rows {
		switch kind, _ := e.Get("kind"); kind {
		case "object":
			objects++
		case "relationship":
			edges++
		}
	}
	summary := pyjson.NewObject()
	summary.Set("car_dir", carDir)
	summary.Set("timeline", *out)
	summary.Set("entries", pyjson.Int(int64(len(rows))))
	summary.Set("objects", pyjson.Int(int64(objects)))
	summary.Set("relationships", pyjson.Int(int64(edges)))
	summary.Set("first", extent.First)
	summary.Set("last", extent.Last)
	summary.Set("out_of_range", pyjson.Int(int64(extent.OutOfRange)))
	line, err := pyjson.Dumps(summary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse timeline: %v\n", err)
		return 1
	}
	fmt.Println(line)
	if len(rows) == 0 {
		return 1
	}
	return 0
}
