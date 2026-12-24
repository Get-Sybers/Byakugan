package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/derive"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/superset"
)

// cmdRelationships reads one source's enriched events, one per line, and
// writes its relationship timeline under --out-dir: the declared edges as
// car_relationships.jsonl, and with --derive the derived edges beside them,
// car_inferred.jsonl and car_content.jsonl. Stdout gets one line: how many
// edges there are and how many rows were written.
func cmdRelationships(args []string) int {
	fs := flag.NewFlagSet("relationships", flag.ExitOnError)
	in := fs.String("in", "", "enriched events, one JSON object per line; - reads stdin (required)")
	outDir := fs.String("out-dir", "", "directory the files are written to (required)")
	derived := fs.Bool("derive", false, "add the derived pass: links on a shared identity, inferred and content nodes")
	_ = fs.Parse(args)
	if *in == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse relationships: --in and --out-dir are required")
		return 2
	}
	events, err := readEvents(*in)
	var st *superset.Store
	if err == nil {
		st, err = superset.BuildFromEvents(*outDir, events)
	}
	var summary *pyjson.Object
	switch {
	case err != nil:
	case *derived:
		summary, err = derive.Derive(events, st, *outDir)
	default:
		edges, _ := st.Counts().Get("relationships")
		summary = pyjson.NewObject()
		summary.Set("relationships", edges)
		summary.Set("relationships_exported", edges)
	}
	return printSummary("relationships", summary, err)
}

// cmdDerive derives again over a written tree: it reads the rows of --car-dir
// back, works out both classes of edge afresh and rewrites the three
// relationship files there. Stdout gets what the pass counted and wrote.
func cmdDerive(args []string) int {
	fs := flag.NewFlagSet("derive", flag.ExitOnError)
	carDir := fs.String("car-dir", "", "a source's car directory, holding its car_<object>.jsonl (required)")
	_ = fs.Parse(args)
	if *carDir == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse derive: --car-dir is required")
		return 2
	}
	summary, err := derive.Run(*carDir)
	return printSummary("derive", summary, err)
}

// printSummary prints a stage's one-line JSON summary, or its error.
func printSummary(command string, summary *pyjson.Object, err error) int {
	var line string
	if err == nil {
		line, err = pyjson.Dumps(summary)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse %s: %v\n", command, err)
		return 1
	}
	fmt.Println(line)
	return 0
}
