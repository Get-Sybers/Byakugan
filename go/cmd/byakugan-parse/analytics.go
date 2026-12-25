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
// them over a written tree instead and prints the behaviour hits, one a line;
// with --in, over rows given one a line, each with its car_object. With
// --catalogue it prints the analytics themselves, one a line: what each is
// and covers, for a reader that does not run them (the STIX export).
func cmdAnalytics(args []string) int {
	fs := flag.NewFlagSet("analytics", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the coverage report as JSON")
	carDir := fs.String("car-dir", "", "run the analytics over this written tree and print the hits")
	in := fs.String("in", "", "run the analytics over these rows (a JSONL file, or - for stdin; each row has its car_object) and print the hits")
	catalogue := fs.Bool("catalogue", false, "print the analytics, one JSON object a line")
	filter := fs.String("filter", "",
		"with --in: a filter expression of the pseudocode by itself; print whether it holds for each row, true or false")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || (*filter != "" && *in == "") {
		return 2
	}
	if *filter != "" {
		holds, ok := analytics.CompileFilter(*filter)
		if !ok {
			fmt.Fprintf(os.Stderr, "byakugan-parse analytics: not a filter expression: %s\n", *filter)
			return 1
		}
		rows, err := readEvents(*in)
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse analytics: %v\n", err)
			return 1
		}
		for _, row := range rows {
			fmt.Println(holds(row))
		}
		return 0
	}
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "byakugan-parse analytics: %v\n", err)
		return 1
	}
	corpus, err := analytics.Load()
	if err != nil {
		return fail(err)
	}
	switch {
	case *catalogue:
		entries := make([]*pyjson.Object, len(corpus))
		for i, an := range corpus {
			entries[i] = an.JSON()
		}
		return writeEvents("analytics", entries)
	case *in != "":
		rows, err := readEvents(*in)
		if err != nil {
			return fail(err)
		}
		byObject := map[string][]*pyjson.Object{}
		for _, row := range rows {
			obj, _ := row.Get("car_object")
			name := record.PyStr(obj)
			byObject[name] = append(byObject[name], row)
		}
		if err := printHits(analytics.FlagRows(byObject, corpus)); err != nil {
			return fail(err)
		}
		return 0
	case *carDir != "":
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
