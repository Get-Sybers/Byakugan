package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/derive"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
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
	carDir := fs.String("car-dir", "", "a source's car directory, holding its car_<object>.jsonl")
	content := fs.Bool("content", false,
		"write nothing: print the content entities of the events as one JSON object, {\"nodes\": [...], \"refs\": [...]}")
	in := fs.String("in", "", "--content only: take the events from this JSONL file (- for stdin) instead of a tree")
	_ = fs.Parse(args)
	if *content && (*carDir != "") != (*in == "") {
		fmt.Fprintln(os.Stderr, "byakugan-parse derive: --content takes --car-dir or --in, one of them")
		return 2
	}
	if *content {
		return printContent(*carDir, *in)
	}
	if *carDir == "" || *in != "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse derive: --car-dir is required")
		return 2
	}
	summary, err := derive.Run(*carDir)
	return printSummary("derive", summary, err)
}

// printContent prints the content entities of a tree's events, or of events
// given one a line: the nodes, and each record's reference to one. It is what
// the derived pass writes to car_content.jsonl, for a reader that wants them
// of a tree built without that pass (the STIX export).
func printContent(carDir, in string) int {
	var events []*pyjson.Object
	var err error
	if in != "" {
		events, err = readEvents(in)
	} else {
		events, err = store.ReadEvents(carDir, nil)
	}
	out := pyjson.NewObject()
	if err == nil {
		var nodes, refs []*pyjson.Object
		if nodes, refs, err = derive.ContentEntities(events); err == nil {
			out.Set("nodes", values(nodes))
			out.Set("refs", values(refs))
		}
	}
	return printSummary("derive", out, err)
}

func values(objects []*pyjson.Object) []pyjson.Value {
	out := make([]pyjson.Value, len(objects))
	for i, o := range objects {
		out[i] = o
	}
	return out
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
