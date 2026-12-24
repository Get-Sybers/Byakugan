// Package commands is the engine's own commands, as the Python modules had
// them under `python -m byakugan.<module>`: the build, the timeline and the
// run-through. Each takes its arguments and where to print, so that the
// stage binary (byakugan-parse) can run it as it is and the container command
// (byakugan) can run it with its output caught.
package commands

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Get-Sybers/Byakugan/go/internal/pipeline"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/readers"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/timeline"
	"github.com/Get-Sybers/Byakugan/go/internal/verify"
)

// A Result is how a command ended. Code is its exit code: 0, 1 when it found
// nothing to do or a check failed, 2 when its arguments were refused (it has
// said why on stderr, as argparse does). Fatal is set when it stopped on a
// message, as a Python main does by raising SystemExit with one: the message
// is the caller's to print, and the code is 1.
type Result struct {
	Code  int
	Fatal string
}

// Exit prints the message a command stopped on, if it stopped on one, and
// returns its exit code: what running the command by itself comes to.
func (r Result) Exit(stderr io.Writer) int {
	if r.Fatal != "" {
		fmt.Fprintln(stderr, r.Fatal)
	}
	return r.Code
}

func refused(stderr io.Writer, format string, a ...any) Result {
	fmt.Fprintf(stderr, format+"\n", a...)
	return Result{Code: 2}
}

func stopped(message string) Result { return Result{Code: 1, Fatal: message} }

// unparsed is how a command ends on arguments its flags did not take: 2, or 0
// when what was asked for was the help, which has been printed. argparse
// ends the same two ways.
func unparsed(err error) Result {
	if errors.Is(err, flag.ErrHelp) {
		return Result{}
	}
	return Result{Code: 2}
}

// ParseInterleaved parses args that mix flags and positional arguments in any
// order, as argparse takes them, and returns the positional ones. Everything
// after a bare "--" is positional.
func ParseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if taken := len(args) - len(rest); taken > 0 && args[taken-1] == "--" {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// given returns the value of a string flag, or nil when the flag was not on
// the command line: an empty value that was given is still a value.
func given(fs *flag.FlagSet, name string, value *string) *string {
	var out *string
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			out = value
		}
	})
	return out
}

// PythonEnv names the Python interpreter that runs the tools which stay
// Python (the Elastic loader, the STIX exchange), where it is not python3 or
// python on PATH.
const PythonEnv = "BYAKUGAN_PYTHON"

// Python returns a command that runs a module of the byakugan Python package
// with the given arguments, as `python -m <module> <args>`.
func Python(module string, args ...string) (*exec.Cmd, error) {
	bin := os.Getenv(PythonEnv)
	if bin == "" {
		for _, name := range []string{"python3", "python"} {
			if found, err := exec.LookPath(name); err == nil {
				bin = found
				break
			}
		}
	}
	if bin == "" {
		return nil, fmt.Errorf("no Python interpreter found to run %s: it is Python and not part of this binary. "+
			"Put python3 on PATH or set %s", module, PythonEnv)
	}
	return exec.Command(bin, append([]string{"-m", module}, args...)...), nil
}

// stixExport runs the STIX projection over a built tree and returns its
// summary. The projection is Python: `python -m byakugan.stix export`.
func stixExport(carDir, caseName string) (pyjson.Value, error) {
	args := []string{"export", carDir}
	if caseName != "" {
		args = append(args, "--case", caseName)
	}
	cmd, err := Python("byakugan.stix", args...)
	if err != nil {
		return nil, err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("the STIX export of %s failed: %w: %s", carDir, err, lastLine(stderr.String()))
	}
	summary, err := pyjson.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, fmt.Errorf("the STIX export of %s printed no summary: %w", carDir, err)
	}
	return summary, nil
}

func lastLine(text string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return lines[len(lines)-1]
}

func splitNames(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if name := record.Strip(part); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func printJSON(stdout io.Writer, v pyjson.Value) error {
	line, err := pyjson.Dumps(v)
	if err == nil {
		_, err = fmt.Fprintln(stdout, line)
	}
	return err
}

// Build is `python -m byakugan` (pipeline.py's main): one source in and its
// tree out, or every source under a processed tree with --batch. It prints
// the summary as one line of JSON and ends 0 when something was built and 1
// when nothing was.
func Build(args []string, stdout, stderr io.Writer) Result {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "one source: a processed artefact file, or a directory of them")
	out := fs.String("out", "", "output directory (one source: its tree; a batch: the root, <batch>/car by default)")
	artefacts := fs.String("artefacts", "", "comma-separated maps to run (default: route each file by its name)")
	host := fs.String("host", "", "source_host of a row whose map derives none")
	batch := fs.String("batch", "", "build every source found under this processed tree")
	force := fs.Bool("force", false, "batch: build again a source that is built already")
	derived := fs.Bool("derive", false, "add the derived pass: links on a shared identity, inferred and content nodes")
	stix := fs.Bool("stix", false, "also write the STIX 2.1 bundle of each finished tree (python -m byakugan.stix export)")
	if err := fs.Parse(args); err != nil {
		return unparsed(err)
	}
	if fs.NArg() > 0 {
		return refused(stderr, "byakugan build: unrecognized arguments: %s", strings.Join(fs.Args(), " "))
	}
	failed := func(err error) Result { return stopped("byakugan build: " + err.Error()) }

	opts := pipeline.Options{Derive: *derived}
	if *batch != "" {
		if *stix {
			opts.After = func(carDir, source string, summary *pyjson.Object) error {
				exported, err := stixExport(carDir, source)
				if err == nil {
					summary.Set("stix", exported)
				}
				return err
			}
		}
		root := *out
		if root == "" {
			root = pypath.Join(*batch, "car")
		}
		results, err := pipeline.RunBatch(*batch, root, *force, opts)
		if err != nil {
			return failed(err)
		}
		list := make([]pyjson.Value, len(results))
		built := false
		for i, r := range results {
			list[i] = r
			built = built || !pipeline.Failed(r)
		}
		if err := printJSON(stdout, list); err != nil {
			return failed(err)
		}
		if built {
			return Result{}
		}
		return Result{Code: 1}
	}
	if *in == "" || *out == "" {
		return refused(stderr, "byakugan build: --in/--out (single source) or --batch required")
	}
	opts.Artefacts = splitNames(*artefacts)
	if h := given(fs, "host", host); h != nil {
		opts.Host = *h
	}
	summary, err := pipeline.ProcessFile(*in, *out, opts)
	if err != nil {
		return failed(err)
	}
	if *stix {
		exported, err := stixExport(*out, "")
		if err != nil {
			return failed(err)
		}
		summary.Set("stix", exported)
	}
	if err := printJSON(stdout, summary); err != nil {
		return failed(err)
	}
	events, _ := summary.Get("events")
	used, _ := summary.Get("artefacts")
	if record.Truthy(events) || record.Truthy(used) {
		return Result{}
	}
	return Result{Code: 1}
}

// readEntries reads timeline entries made elsewhere, one JSON object a line.
func readEntries(path string) ([]*pyjson.Object, error) {
	if path == "-" {
		path = "/dev/stdin"
	}
	var out []*pyjson.Object
	err := readers.ForEach(path, func(v pyjson.Value) error {
		if e, ok := v.(*pyjson.Object); ok {
			out = append(out, e)
		}
		return nil
	})
	return out, err
}

// Timeline is `python -m byakugan.timeline`: it writes the timeline of a
// tree, or of every tree under a directory, and prints a one-line summary. It
// ends 0 when the timeline has entries and 1 when it has none.
func Timeline(args []string, stdout, stderr io.Writer) Result {
	fs := flag.NewFlagSet("timeline", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "output path (default: <car_dir>/timeline.jsonl)")
	host := fs.String("host", "", "only events whose source_host matches")
	after := fs.String("after", "", "only events at or after this ISO timestamp")
	before := fs.String("before", "", "only events at or before this ISO timestamp")
	objectsOnly := fs.Bool("objects-only", false, "leave the relationship edges out")
	edgesOnly := fs.Bool("edges-only", false, "leave the object events out")
	inRangeOnly := fs.Bool("in-range-only", false,
		"leave out entries stamped before 1980 or after the run (they are counted either way)")
	entries := fs.String("entries", "",
		"take the entries from this JSONL file (- for stdin) instead of the tree; car_dir then only names the default --out")
	positional, err := ParseInterleaved(fs, args)
	if err != nil {
		return unparsed(err)
	}
	if len(positional) != 1 {
		return refused(stderr, "byakugan timeline: one car_dir is required")
	}
	if *objectsOnly && *edgesOnly {
		return refused(stderr, "byakugan timeline: argument --edges-only: not allowed with argument --objects-only")
	}
	carDir := positional[0]
	opts := timeline.Options{
		Host: given(fs, "host", host), After: given(fs, "after", after), Before: given(fs, "before", before),
		ObjectsOnly: *objectsOnly, EdgesOnly: *edgesOnly,
	}
	var rows []*pyjson.Object
	if *entries != "" {
		var made []*pyjson.Object
		if made, err = readEntries(*entries); err == nil {
			rows, err = timeline.FromEntries(made, opts)
		}
	} else {
		rows, err = timeline.Build(carDir, opts)
	}
	if err != nil {
		// What Python ends on with SystemExit(message): the message alone.
		var noTree *timeline.NoTreeError
		if errors.As(err, &noTree) || errors.Is(err, timeline.ErrBound) {
			return stopped(err.Error())
		}
		return stopped("byakugan timeline: " + err.Error())
	}
	if *out == "" {
		*out = pypath.Join(carDir, timeline.File)
	}
	now := time.Now().UTC()
	extent := timeline.Span(rows, now)
	if *inRangeOnly {
		kept := rows[:0:0]
		for _, e := range rows {
			if timeline.InRange(e, now) {
				kept = append(kept, e)
			}
		}
		rows = kept
	}
	if err := timeline.WriteJSONL(rows, *out); err != nil {
		return stopped("byakugan timeline: " + err.Error())
	}
	objects, edges := 0, 0
	for _, e := range rows {
		switch kind, _ := e.Get("kind"); kind {
		case "object":
			objects++
		case "relationship":
			edges++
		}
	}
	summary := pyjson.NewObject()
	summary.Set("car_dir", carDir)
	summary.Set("timeline", *out)
	summary.Set("entries", pyjson.Int(int64(len(rows))))
	summary.Set("objects", pyjson.Int(int64(objects)))
	summary.Set("relationships", pyjson.Int(int64(edges)))
	summary.Set("first", extent.First)
	summary.Set("last", extent.Last)
	summary.Set("out_of_range", pyjson.Int(int64(extent.OutOfRange)))
	if err := printJSON(stdout, summary); err != nil {
		return stopped("byakugan timeline: " + err.Error())
	}
	if len(rows) == 0 {
		return Result{Code: 1}
	}
	return Result{}
}

// Verify is `python -m byakugan.verify`: the run-through over a written tree.
// It prints the report and ends 0 when every check passed, 1 when one failed,
// and 2 when the directory holds no tree.
func Verify(args []string, stdout, stderr io.Writer) Result {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	carDir := fs.String("car-dir", ".", "the written CAR tree")
	positional, err := ParseInterleaved(fs, args)
	if err != nil {
		return unparsed(err)
	}
	if len(positional) == 1 {
		*carDir = positional[0]
	} else if len(positional) > 1 {
		return refused(stderr, "byakugan verify: one tree at a time")
	}
	if !verify.Present(*carDir) {
		return refused(stderr, "no materialised CAR under %s — build the CAR first.", *carDir)
	}
	c, err := verify.Run(*carDir)
	if err != nil {
		return stopped("byakugan verify: " + err.Error())
	}
	fmt.Fprint(stdout, verify.Report(c))
	if c.Failed > 0 {
		return Result{Code: 1}
	}
	return Result{}
}
