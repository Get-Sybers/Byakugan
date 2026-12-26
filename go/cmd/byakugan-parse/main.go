// byakugan-parse — the Go parse engine's CLI (go/DESIGN.md CLI contract).
//
//	byakugan-parse parse --in FILE --artefacts k1,k2 [--host H] [--adapter none|winevt|jlecmd]
//	byakugan-parse split-l2t --in RAW.jsonl --out-dir DIR
//	byakugan-parse ir-check [--in ir.json]
//	byakugan-parse store-export --in EVENTS.jsonl --out-dir DIR
//	byakugan-parse store-read --car-dir DIR [--objects o1,o2]
//	byakugan-parse fold --in EVENTS.jsonl [--mode additive|most_populated]
//	byakugan-parse native-ids --in EVENTS.jsonl
//	byakugan-parse enrich --in EVENTS.jsonl
//	byakugan-parse relationships --in EVENTS.jsonl --out-dir DIR [--derive]
//	byakugan-parse derive --car-dir DIR
//	byakugan-parse discover --processed DIR
//	byakugan-parse route --in FILE|DIR
//	byakugan-parse anamnesis --in car.db [--image NAME]
//	byakugan-parse build --in FILE|DIR --out DIR [--artefacts k1,k2] [--host H] [--derive]
//	byakugan-parse build --batch DIR [--out ROOT] [--force] [--derive]
//
// `parse` emits one PyDumps-encoded CAR event per stdout line, in input order,
// byte-identical to the Python reference — optionally reshaping each record
// through the winevt or jlecmd adapter first. `split-l2t` splits a raw
// log2timeline json_line container into its per-parser table files.
// `store-export` stores events and writes the car_<object>.jsonl tree;
// `store-read` reads a written tree back as events. `fold` folds the rows
// that are the same event into one. `native-ids` prints the volume GUIDs, MAC
// addresses and device serials each event's native record carries. `enrich`
// is the whole enrichment stage: it folds, links and fills what a row inherits.
// `relationships` writes the edges between a source's enriched events, and
// with --derive the edges, inferred nodes and content nodes the data implies;
// `derive` does both again over a written tree. `discover` lists the sources
// a processed tree holds, and `route` says how one source's files are read.
// `anamnesis` prints the events of a memory image's car.db, finished CAR that
// is read by byakugan-anamnesis and not parsed.
// `build` is all of it in one process: a source in, its tree out.
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Get-Sybers/Byakugan/go/internal/ir"
	"github.com/Get-Sybers/Byakugan/go/internal/markers"
	"github.com/Get-Sybers/Byakugan/go/internal/parse"
	"github.com/Get-Sybers/Byakugan/go/internal/predicates"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/split"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
  byakugan-parse parse --in FILE --artefacts k1,k2 [--host H] [--adapter none|winevt|jlecmd]
  byakugan-parse split-l2t --in RAW.jsonl --out-dir DIR
  byakugan-parse resolve --spec MARKER_JSON --in RECORDS.jsonl|-
  byakugan-parse ir-check [--in ir.json]
  byakugan-parse gen-ir (--out ir.json | --check ir.json)
  byakugan-parse store-export --in EVENTS.jsonl|- --out-dir DIR
  byakugan-parse store-read --car-dir DIR [--objects o1,o2]
  byakugan-parse fold --in EVENTS.jsonl|- [--mode additive|most_populated]
  byakugan-parse native-ids --in EVENTS.jsonl|- [--values]
  byakugan-parse enrich --in EVENTS.jsonl|-
  byakugan-parse relationships --in EVENTS.jsonl|- --out-dir DIR [--derive]
  byakugan-parse relationships --in EVENTS.jsonl|- --print
  byakugan-parse derive --car-dir DIR
  byakugan-parse derive --content (--car-dir DIR | --in EVENTS.jsonl|-)
  byakugan-parse derive --stage links|actors|reconstruct --in EVENTS.jsonl|- [--observed JSON]
  byakugan-parse discover --processed DIR
  byakugan-parse route --in FILE|DIR
  byakugan-parse anamnesis --in car.db [--image NAME]
  byakugan-parse build --in FILE|DIR --out DIR [--artefacts k1,k2] [--host H] [--derive] [--stix]
  byakugan-parse build --in FILE|DIR --out DIR [--artefacts k1,k2] [--host H] --parsed
  byakugan-parse build --batch DIR [--out ROOT] [--force] [--derive] [--stix]
  byakugan-parse verify [CAR_DIR]
  byakugan-parse timeline CAR_DIR [--out FILE] [--host H] [--after ISO] [--before ISO]
                          [--objects-only | --edges-only] [--in-range-only]
                          [--entries FILE|- | --elastic URL [--namespace NS] [--es-...]]
  byakugan-parse crosssource CASE_DIR [--out FILE] [--registry DB]
  byakugan-parse analytics [--json | --catalogue | --car-dir DIR | --in ROWS.jsonl|-]
  byakugan-parse sigma --rules-json FILE|- [--car-dir DIR | --in ROWS.jsonl] [--hits] [--catalogue] [--include-noisy]
`)
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "parse":
		return cmdParse(args[1:])
	case "split-l2t":
		return cmdSplitL2t(args[1:])
	case "ir-check":
		return cmdIrCheck(args[1:])
	case "gen-ir":
		return cmdGenIR(args[1:])
	case "resolve":
		return cmdResolve(args[1:])
	case "store-export":
		return cmdStoreExport(args[1:])
	case "store-read":
		return cmdStoreRead(args[1:])
	case "fold":
		return cmdFold(args[1:])
	case "native-ids":
		return cmdNativeIDs(args[1:])
	case "enrich":
		return cmdEnrich(args[1:])
	case "relationships":
		return cmdRelationships(args[1:])
	case "derive":
		return cmdDerive(args[1:])
	case "discover":
		return cmdDiscover(args[1:])
	case "route":
		return cmdRoute(args[1:])
	case "anamnesis":
		return cmdAnamnesis(args[1:])
	case "build":
		return cmdBuild(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "timeline":
		return cmdTimeline(args[1:])
	case "crosssource":
		return cmdCrossSource(args[1:])
	case "analytics":
		return cmdAnalytics(args[1:])
	case "sigma":
		return cmdSigma(args[1:])
	case "-h", "--help", "help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "byakugan-parse: unknown subcommand %q\n", args[0])
		usage()
		return 2
	}
}

func cmdParse(args []string) int {
	fs := flag.NewFlagSet("parse", flag.ExitOnError)
	in := fs.String("in", "", "input file (required)")
	artefacts := fs.String("artefacts", "", "comma-separated artefact map keys (required)")
	host := fs.String("host", "", "source_host fallback where the map derives none")
	adapter := fs.String("adapter", parse.None, "input adapter: none | winevt | jlecmd")
	_ = fs.Parse(args)
	if *in == "" || *artefacts == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse parse: --in and --artefacts are required")
		return 2
	}
	if !parse.ValidAdapter(*adapter) {
		fmt.Fprintf(os.Stderr, "byakugan-parse parse: unknown adapter %q\n", *adapter)
		return 2
	}
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	err := parse.File(*in, splitNames(*artefacts), *adapter, *host, func(ev *pyjson.Object) error {
		s, err := pyjson.Dumps(ev)
		if err != nil {
			return err
		}
		_, _ = out.WriteString(s)
		return out.WriteByte('\n')
	})
	if err == nil {
		err = out.Flush()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse parse: %v\n", err)
		return 1
	}
	return 0
}

// splitNames is Python's [a.strip() for a in s.split(",") if a.strip()]: the
// names in a comma-separated flag.
func splitNames(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if a := record.Strip(s[start:i]); a != "" {
				out = append(out, a)
			}
			start = i + 1
		}
	}
	return out
}

// cmdResolve prints what a marker makes of each record: the marker as the IR
// writes it ({"!": [kind, arg...]}, or a field's name as a JSON string), and
// records one a line. One JSON value is printed for each record. It is a map's
// value rule by itself, without a map around it.
func cmdResolve(args []string) int {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	specJSON := fs.String("spec", "", "the marker, as JSON (required)")
	in := fs.String("in", "", "records, one JSON object per line; - reads stdin (required)")
	_ = fs.Parse(args)
	if *specJSON == "" || *in == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse resolve: --spec and --in are required")
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(os.Stderr, "byakugan-parse resolve: %v\n", err)
		return 1
	}
	spec, err := pyjson.DecodeString(*specJSON)
	if err != nil {
		return fail(fmt.Errorf("--spec: %w", err))
	}
	records, err := readEvents(*in)
	if err != nil {
		return fail(err)
	}
	out := bufio.NewWriterSize(os.Stdout, 1<<16)
	for i, rec := range records {
		v, err := markers.Resolve(spec, record.New(rec))
		if err != nil {
			return fail(fmt.Errorf("record %d: %w", i, err))
		}
		line, err := pyjson.Dumps(v)
		if err != nil {
			return fail(fmt.Errorf("record %d: %w", i, err))
		}
		_, _ = out.WriteString(line + "\n")
	}
	if err := out.Flush(); err != nil {
		return fail(err)
	}
	return 0
}

func cmdSplitL2t(args []string) int {
	fs := flag.NewFlagSet("split-l2t", flag.ExitOnError)
	in := fs.String("in", "", "raw log2timeline json_line container (required)")
	outDir := fs.String("out-dir", "", "directory for the split per-table files (required)")
	_ = fs.Parse(args)
	if *in == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse split-l2t: --in and --out-dir are required")
		return 2
	}
	// split.SplitL2t is vanish-tolerant (the Python reference returns {} for a
	// container it cannot open); a CLI invocation naming an unreadable file is
	// a user error, so check it here rather than exit 0 on an empty split.
	fh, err := os.Open(*in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse split-l2t: %v\n", err)
		return 1
	}
	fh.Close()
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse split-l2t: %v\n", err)
		return 1
	}
	// pipeline calls split_l2t(f, basename(f), tmp, basename(f)) — the source
	// image label AND the output prefix are the container's file name.
	base := filepath.Base(*in)
	res, err := split.SplitL2t(*in, base, *outDir, base)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse split-l2t: %v\n", err)
		return 1
	}
	tables := pyjson.NewObject()
	for _, t := range res.Tables {
		tables.Set(t.Name, t.Path)
	}
	summary := pyjson.NewObject()
	summary.Set("tables", tables)
	summary.Set("lines", pyjson.Int(int64(res.Lines)))
	s, err := pyjson.Dumps(summary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse split-l2t: %v\n", err)
		return 1
	}
	fmt.Println(s)
	return 0
}

func cmdIrCheck(args []string) int {
	fs := flag.NewFlagSet("ir-check", flag.ExitOnError)
	in := fs.String("in", "", "external ir.json to byte-compare against the embedded one")
	_ = fs.Parse(args)
	doc, err := ir.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse ir-check: embedded IR invalid: %v\n", err)
		return 1
	}
	// Predicate completeness is a HARD gate now that every mapping family is
	// ported: an IR predicate with no Go registration means some variant of
	// some map would fail at evaluation time, so refuse to certify the build.
	// A missing/ill-typed predicate_names section is itself a broken IR.
	names, ok := ir.Get(doc, "predicate_names").([]pyjson.Value)
	if !ok {
		fmt.Fprintln(os.Stderr, "byakugan-parse ir-check: embedded IR has no "+
			"predicate_names list (rebuild: byakugan-parse gen-ir --out go/internal/ir/ir.json)")
		return 1
	}
	irNames := make([]string, 0, len(names))
	for _, n := range names {
		s, ok := n.(string)
		if !ok {
			fmt.Fprintln(os.Stderr, "byakugan-parse ir-check: embedded IR "+
				"predicate_names holds a non-string")
			return 1
		}
		irNames = append(irNames, s)
	}
	if err := predicates.Check(irNames); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse ir-check: %v\n"+
			"  (port each in go/internal/predicates/predicates_<family>.go — "+
			"see go/DESIGN.md \"Per-family porting recipe\")\n", err)
		return 1
	}
	if *in != "" {
		data, err := os.ReadFile(*in)
		if err != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse ir-check: %v\n", err)
			return 1
		}
		if !bytes.Equal(data, ir.Raw()) {
			fmt.Fprintf(os.Stderr, "byakugan-parse ir-check: %s differs from the embedded IR "+
				"(rebuild: byakugan-parse gen-ir --out go/internal/ir/ir.json && make -C go build)\n", *in)
			return 1
		}
	}
	fmt.Printf("OK: embedded IR valid%s; all %d IR predicates registered in Go\n",
		map[bool]string{true: " and identical to --in", false: ""}[*in != ""], len(irNames))
	return 0
}
