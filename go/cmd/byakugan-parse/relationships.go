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
	outDir := fs.String("out-dir", "", "directory the files are written to (required, but for --print)")
	derived := fs.Bool("derive", false, "add the derived pass: links on a shared identity, inferred and content nodes")
	printOnly := fs.Bool("print", false, "write nothing: print the declared edges the events imply, one a line, as they are made")
	_ = fs.Parse(args)
	if *printOnly && *in != "" && *outDir == "" && !*derived {
		events, err := readEvents(*in)
		var edges []*pyjson.Object
		if err == nil {
			edges, err = superset.EdgesFromEvents(events)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse relationships: %v\n", err)
			return 1
		}
		return writeEvents("relationships", edges)
	}
	if *in == "" || *outDir == "" || *printOnly {
		fmt.Fprintln(os.Stderr, "byakugan-parse relationships: --in and --out-dir are required (--print takes --in alone)")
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
	in := fs.String("in", "", "--content and --stage only: take the events from this JSONL file (- for stdin) instead of a tree")
	stage := fs.String("stage", "",
		"write nothing: print what one stage of the pass makes of the events given by --in. "+
			"links or actors: its edges, one a line. reconstruct: one JSON object, {\"nodes\": [...], \"edges\": [...]}")
	observed := fs.String("observed", "",
		"--stage reconstruct only: what is observed, as a JSON array of [host, object, guid]; default: what the events are")
	_ = fs.Parse(args)
	if *stage != "" {
		if *in == "" || *carDir != "" || *content {
			fmt.Fprintln(os.Stderr, "byakugan-parse derive: --stage takes --in, and neither --car-dir nor --content")
			return 2
		}
		return printStage(*stage, *in, *observed)
	}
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

// printStage prints what one stage of the derived pass makes of events given
// one a line: the stage by itself, as the pass runs it, with nothing written.
func printStage(stage, in, observedJSON string) int {
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "byakugan-parse derive: %v\n", err)
		return 1
	}
	events, err := readEvents(in)
	if err != nil {
		return fail(err)
	}
	switch stage {
	case "links", "actors":
		edgesOf := derive.LinkEdges
		if stage == "actors" {
			edgesOf = derive.ActorEdges
		}
		edges, err := edgesOf(events)
		if err != nil {
			return fail(err)
		}
		return writeEvents("derive", edges)
	case "reconstruct":
		observed, err := observedFrom(events, observedJSON)
		if err != nil {
			return fail(err)
		}
		nodes, edges, err := derive.Reconstruct(events, observed)
		if err != nil {
			return fail(err)
		}
		out := pyjson.NewObject()
		out.Set("nodes", values(nodes))
		out.Set("edges", values(edges))
		return printSummary("derive", out, nil)
	}
	fmt.Fprintf(os.Stderr, "byakugan-parse derive: --stage %s: links, actors or reconstruct\n", stage)
	return 2
}

// observedFrom is what the reconstruct stage is told is observed: the triples
// given, or what the events themselves are.
func observedFrom(events []*pyjson.Object, given string) (map[string]bool, error) {
	if given == "" {
		return derive.ObservedIn(events)
	}
	v, err := pyjson.DecodeString(given)
	if err != nil {
		return nil, fmt.Errorf("--observed: %w", err)
	}
	list, _ := v.([]pyjson.Value)
	triples := make([][3]pyjson.Value, 0, len(list))
	for _, item := range list {
		t, ok := item.([]pyjson.Value)
		if !ok || len(t) != 3 {
			return nil, fmt.Errorf("--observed: %v is not [host, object, guid]", item)
		}
		triples = append(triples, [3]pyjson.Value{t[0], t[1], t[2]})
	}
	return derive.Observed(triples)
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
