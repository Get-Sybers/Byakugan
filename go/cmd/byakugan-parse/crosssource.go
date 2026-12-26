package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/commands"
	"github.com/Get-Sybers/Byakugan/go/internal/crosssource"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/registry"
)

// cmdCrossSource is `python -m byakugan.crosssource`: it converges the rows
// that describe the same entity in two or more of a case's sources, writes
// the convergences and prints a one-line summary. It exits 0 when there are
// convergences and 1 when there are none.
func cmdCrossSource(args []string) int {
	fs := flag.NewFlagSet("crosssource", flag.ContinueOnError)
	out := fs.String("out", "", "output path (default: <case_dir>/crosssource.jsonl)")
	db := fs.String("registry", "",
		"the case's L1-physical registry (default: <case_dir>/"+registry.File+", when it is there)")
	positional, err := commands.ParseInterleaved(fs, args)
	if err != nil {
		return 2
	}
	if len(positional) != 1 {
		fmt.Fprintln(os.Stderr, "byakugan-parse crosssource: one case_dir is required")
		return 2
	}
	caseDir := positional[0]
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "byakugan-parse crosssource: %v\n", err)
		return 1
	}
	var rows []*pyjson.Object
	if path := crosssource.RegistryPath(caseDir, *db); path != "" {
		if rows, err = crosssource.RegistryRows(path); err != nil {
			return fail(err)
		}
	}
	converged, err := crosssource.Converge(caseDir, rows)
	if err != nil {
		return fail(err)
	}
	if *out == "" {
		*out = pypath.Join(caseDir, crosssource.File)
	}
	if err := crosssource.WriteJSONL(converged, *out); err != nil {
		return fail(err)
	}
	summary, err := crosssource.Summary(converged)
	if err != nil {
		return fail(err)
	}
	summary.Set("case_dir", caseDir)
	summary.Set("out", *out)
	line, err := pyjson.Dumps(summary)
	if err != nil {
		return fail(err)
	}
	fmt.Println(line)
	if len(converged) == 0 {
		return 1
	}
	return 0
}
