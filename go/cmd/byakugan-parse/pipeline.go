package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/commands"
	"github.com/Get-Sybers/Byakugan/go/internal/pipeline"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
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

// cmdAnamnesis prints the events of a memory image's car.db.
func cmdAnamnesis(args []string) int {
	fs := flag.NewFlagSet("anamnesis", flag.ExitOnError)
	in := fs.String("in", "", "the car.db of a memory image (required)")
	image := fs.String("image", "", "source host of a row that names none (default: the directory holding car.db)")
	_ = fs.Parse(args)
	if *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse anamnesis: --in is required")
		return 2
	}
	events, err := pipeline.MemoryImage(*in, *image)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse anamnesis: %v\n", err)
		return 1
	}
	return writeEvents("anamnesis", events)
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

// cmdBuild is the build of one source, or of every source under a processed
// tree: commands.Build, which the container command runs too.
func cmdBuild(args []string) int {
	return commands.Build(args, os.Stdout, os.Stderr).Exit(os.Stderr)
}
