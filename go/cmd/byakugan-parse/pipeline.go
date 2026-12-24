package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/pipeline"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// cmdDiscover prints the sources under a processed tree, in the order they
// are built: one line each, [name, path, host], host null where there is no
// host to fall back on.
func cmdDiscover(args []string) int {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	processed := fs.String("processed", "", "the processed tree: one directory per tool (required)")
	_ = fs.Parse(args)
	if *processed == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse discover: --processed is required")
		return 2
	}
	sources, err := pipeline.DiscoverSources(*processed)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse discover: %v\n", err)
		return 1
	}
	for _, src := range sources {
		line, err := pyjson.Dumps([]pyjson.Value{src.Name, src.Path, src.Host})
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse discover: %v\n", err)
			return 1
		}
		fmt.Println(line)
	}
	return 0
}

// cmdRoute prints how one source is read: the files that make it up and, for
// each, the maps it is routed to and whether it is a raw log2timeline
// container, which is split into its tables before anything is routed.
func cmdRoute(args []string) int {
	fs := flag.NewFlagSet("route", flag.ExitOnError)
	in := fs.String("in", "", "a source: one file, or a directory of files (required)")
	_ = fs.Parse(args)
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse route: --in is required")
		return 2
	}
	for _, file := range pipeline.SourceFiles(*in) {
		keys, err := pipeline.Route(file)
		var raw bool
		if err == nil {
			raw, err = pipeline.IsRawL2T(file)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse route: %v\n", err)
			return 1
		}
		artefacts := make([]pyjson.Value, len(keys))
		for i, k := range keys {
			artefacts[i] = k
		}
		row := pyjson.NewObject()
		row.Set("file", file)
		row.Set("artefacts", artefacts)
		row.Set("raw_l2t", raw)
		line, err := pyjson.Dumps(row)
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse route: %v\n", err)
			return 1
		}
		fmt.Println(line)
	}
	return 0
}

// cmdBuild builds one source into its tree (--in, --out), or with --batch
// every source under a processed tree, each into <out>/<source name>. Stdout
// gets one line: what the build did, or for a batch the list of what each
// source's build did. It takes the arguments `python -m byakugan` takes,
// except --stix: the STIX export is Python.
func cmdBuild(args []string) int {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	in := fs.String("in", "", "one source: a processed artefact file, or a directory of them")
	out := fs.String("out", "", "output directory (one source: its tree; a batch: the root, <batch>/car by default)")
	artefacts := fs.String("artefacts", "", "comma-separated maps to run (default: route each file by its name)")
	host := fs.String("host", "", "source_host of a row whose map derives none")
	batch := fs.String("batch", "", "build every source found under this processed tree")
	force := fs.Bool("force", false, "batch: build again a source that is built already")
	derived := fs.Bool("derive", false, "add the derived pass: links on a shared identity, inferred and content nodes")
	_ = fs.Parse(args)

	opts := pipeline.Options{Derive: *derived}
	if *batch != "" {
		root := *out
		if root == "" {
			root = *batch + "/car"
		}
		results, err := pipeline.RunBatch(*batch, root, *force, opts)
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse build: %v\n", err)
			return 1
		}
		list := make([]pyjson.Value, len(results))
		built := false
		for i, r := range results {
			list[i] = r
			built = built || !pipeline.Failed(r)
		}
		return printBuilt(list, built)
	}
	if *in == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse build: --in and --out (one source) or --batch are required")
		return 2
	}
	opts.Artefacts = splitNames(*artefacts)
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "host" {
			opts.Host = *host
		}
	})
	summary, err := pipeline.ProcessFile(*in, *out, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse build: %v\n", err)
		return 1
	}
	events, _ := summary.Get("events")
	used, _ := summary.Get("artefacts")
	return printBuilt(summary, record.Truthy(events) || record.Truthy(used))
}

// printBuilt prints a build's summary and returns its exit code: 0 when
// something was built, 1 when nothing was.
func printBuilt(summary pyjson.Value, built bool) int {
	line, err := pyjson.Dumps(summary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse build: %v\n", err)
		return 1
	}
	fmt.Println(line)
	if built {
		return 0
	}
	return 1
}
