package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/analytics"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/readers"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/sigma"
)

// cmdSigma is `python -m byakugan.sigma`: it compiles a Sigma corpus to CAR
// analytics and prints what compiled and what was put off; with --car-dir it
// runs the rules over a written tree and adds what they scored. The rules are
// the JSON lines SSOT/utils/import/detections_sigma/rules.py writes, since
// Sigma is YAML and the engine reads none. --hits prints the hits, one a
// line, in place of the report.
func cmdSigma(args []string) int {
	fs := flag.NewFlagSet("sigma", flag.ContinueOnError)
	rules := fs.String("rules-json", "", "the rules as JSON lines, or - for stdin (required)")
	carDir := fs.String("car-dir", "", "a written tree to run the rules over")
	includeNoisy := fs.Bool("include-noisy", false,
		"compile the whole corpus: do not put off hayabusa's noisy and excluded rules, nor deprecated ones")
	in := fs.String("in", "", "rows to run the rules over instead of a tree: a JSONL file, each row with its car_object")
	asHits := fs.Bool("hits", false, "with --car-dir or --in: print the hits, one JSON object a line, not the report")
	catalogue := fs.Bool("catalogue", false, "print the rules as they compiled, one JSON object a line, not the report")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *rules == "" || (*asHits && *carDir == "" && *in == "") ||
		(*carDir != "" && *in != "") || (*in == "-" && *rules == "-") {
		fmt.Fprintln(os.Stderr, "usage: byakugan-parse sigma --rules-json FILE|- [--car-dir DIR | --in ROWS.jsonl] [--hits] [--catalogue] [--include-noisy]")
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "byakugan-parse sigma: %v\n", err)
		return 1
	}
	path := *rules
	if path == "-" {
		path = "/dev/stdin"
	}
	var lines []*pyjson.Object
	if err := readers.ForEach(path, func(v pyjson.Value) error {
		if o, ok := v.(*pyjson.Object); ok {
			lines = append(lines, o)
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	corpus, err := sigma.Load(lines, *includeNoisy)
	if err != nil {
		return fail(err)
	}
	if lost := sigma.UnreadablePatterns(); len(lost) > 0 {
		shown := lost
		if len(shown) > 5 {
			shown = shown[:5]
		}
		fmt.Fprintf(os.Stderr, "byakugan-parse sigma: %d pattern(s) use what this engine's regular expressions lack "+
			"(a lookaround, a backreference, an atomic group, a possessive repeat, verbose mode). "+
			"A test with one never holds. The first: %q\n", len(lost), shown)
	}
	if *catalogue {
		entries := make([]*pyjson.Object, len(corpus))
		for i, an := range corpus {
			entries[i] = an.JSON()
		}
		return writeEvents("sigma", entries)
	}
	report := sigma.CoverageReport(corpus)
	if *carDir != "" || *in != "" {
		var hits []analytics.Hit
		var err error
		if *in != "" {
			var rows []*pyjson.Object
			if rows, err = readEvents(*in); err == nil {
				byObject := map[string][]*pyjson.Object{}
				for _, row := range rows {
					obj, _ := row.Get("car_object")
					byObject[record.PyStr(obj)] = append(byObject[record.PyStr(obj)], row)
				}
				hits = analytics.FlagRows(byObject, sigma.Runnable(corpus))
			}
		} else {
			hits, err = analytics.FlagStore(*carDir, sigma.Runnable(corpus))
		}
		if err != nil {
			return fail(err)
		}
		if *asHits {
			if err := printHits(hits); err != nil {
				return fail(err)
			}
			return 0
		}
		if err := sigma.AddHits(report, hits); err != nil {
			return fail(err)
		}
	}
	text, err := pyjson.DumpsIndentASCII(report, 2)
	if err != nil {
		return fail(err)
	}
	fmt.Println(text)
	return 0
}
