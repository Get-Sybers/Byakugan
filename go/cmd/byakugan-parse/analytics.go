package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/analytics"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// printHits writes behaviour hits to stdout, one JSON object a line.
func printHits(hits []analytics.Hit) error {
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	for _, h := range hits {
		line, err := pyjson.Dumps(h.JSON())
		if err != nil {
			return err
		}
		_, _ = out.WriteString(line)
		_ = out.WriteByte('\n')
	}
	return out.Flush()
}

// cmdAnalytics is `python -m byakugan.analytics`: how much of the pinned
// MITRE CAR analytics compiles, as text or as JSON. With --car-dir it runs
// them over a written tree instead and prints the behaviour hits, one a line.
func cmdAnalytics(args []string) int {
	fs := flag.NewFlagSet("analytics", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the coverage report as JSON")
	carDir := fs.String("car-dir", "", "run the analytics over this written tree and print the hits")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "byakugan-parse analytics: %v\n", err)
		return 1
	}
	corpus, err := analytics.Load()
	if err != nil {
		return fail(err)
	}
	if *carDir != "" {
		hits, err := analytics.FlagStore(*carDir, corpus)
		if err == nil {
			err = printHits(hits)
		}
		if err != nil {
			return fail(err)
		}
		return 0
	}
	report := analytics.CoverageReport(corpus)
	field := func(name string) string {
		v, _ := report.Get(name)
		return record.PyStr(v)
	}
	if *asJSON {
		text, err := pyjson.DumpsIndentASCII(report, 2)
		if err != nil {
			return fail(err)
		}
		fmt.Println(text)
		return 0
	}
	fmt.Printf("CAR analytics: %s total | %s runnable | %s deferred (live from the pinned submodule)\n",
		field("total"), field("runnable"), field("deferred"))
	fmt.Println("runnable by object:", field("runnable_by_object"))
	fmt.Println("deferred reasons:  ", field("deferred_reasons"))
	return 0
}
