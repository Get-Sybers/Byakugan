// Package commands is the engine's own commands, as the Python modules had
// them under `python -m byakugan.<module>`: the build, the timeline and the
// run-through. Each takes its arguments and where to print, so that the
// stage binary (byakugan-parse) can run it as it is and the container command
// (byakugan) can run it with its output caught.
package commands

import (
	"bytes"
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
// Python, where it is not python3 or python on PATH.
const PythonEnv = "BYAKUGAN_PYTHON"

// The tools that stay Python, by the module each is run as.
const (
	LoaderModule   = "elastic.loader.load"             // the Elastic loader
	EntriesModule  = "elastic.loader.entries"          // the timeline's Elasticsearch source
	ExchangeModule = "SSOT.utils.stix_export.exchange" // the STIX exchange: its four verbs
	StixModule     = "SSOT.utils.stix_export.stix"     // the STIX projection of a built tree
)

// Python returns a command that runs a Python tool with the given arguments,
// as `python -m <module> <args>`.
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

// A Ran is how a Python tool ended: its exit code, what it printed, and, when
// asked for, the line it stopped on.
type Ran struct {
	Code    int
	Stdout  string
	Message string
}

// A Run is how to run a Python tool with its stdout caught.
type Run struct {
	Module string
	Args   []string
	// Env is added to the tool's environment, as KEY=value.
	Env []string
	// Stderr is where what the tool says on stderr goes, as it comes.
	Stderr io.Writer
	// Withhold keeps back the last line the tool says on stderr when it does
	// not exit 0, and returns it as the message. A tool that stops on a
	// message (SystemExit with one) says it last, and the caller reports it
	// in its own words.
	Withhold bool
}

// Do runs the tool. The error is for a tool that could not be started.
func (r Run) Do() (Ran, error) {
	cmd, err := Python(r.Module, r.Args...)
	if err != nil {
		return Ran{}, err
	}
	var stdout bytes.Buffer
	tail := &lastLine{to: r.Stderr, hold: r.Withhold}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, &stdout, tail
	cmd.Env = append(os.Environ(), r.Env...)
	err = cmd.Run()
	ran := Ran{Stdout: stdout.String()}
	var exited *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exited):
		ran.Code = exited.ExitCode()
	default:
		return Ran{}, fmt.Errorf("%s could not be started: %w", r.Module, err)
	}
	ran.Message = tail.end(ran.Code == 0)
	return ran, nil
}

// PassThrough runs a Python tool as itself, with this process's streams, and
// returns its exit code: 2 when it could not be started, which it says.
func PassThrough(module string, args []string, stdout, stderr io.Writer) int {
	cmd, err := Python(module, args...)
	if err == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
		err = cmd.Run()
		var exited *exec.ExitError
		switch {
		case err == nil:
			return 0
		case errors.As(err, &exited):
			return exited.ExitCode()
		}
		err = fmt.Errorf("%s could not be started: %w", module, err)
	}
	fmt.Fprintf(stderr, "byakugan: %s\n", err)
	return 2
}

// lastLine passes on what is written to it, a line behind when it holds: the
// last line is kept until the writer is known to have ended well or not.
type lastLine struct {
	to   io.Writer
	hold bool
	kept []byte
}

func (l *lastLine) Write(p []byte) (int, error) {
	if !l.hold {
		return l.to.Write(p)
	}
	l.kept = append(l.kept, p...)
	body := bytes.TrimSuffix(l.kept, []byte("\n"))
	if i := bytes.LastIndexByte(body, '\n'); i >= 0 {
		if _, err := l.to.Write(l.kept[:i+1]); err != nil {
			return 0, err
		}
		l.kept = append(l.kept[:0], l.kept[i+1:]...)
	}
	return len(p), nil
}

// end passes on the line kept when the writer ended well, and returns it as
// the message it stopped on when it did not.
func (l *lastLine) end(well bool) string {
	if !l.hold {
		return ""
	}
	if well {
		_, _ = l.to.Write(l.kept)
		return ""
	}
	return strings.TrimRight(string(l.kept), "\r\n")
}

// stixExport runs the STIX projection over a built tree and returns its
// summary. The projection is Python: `python -m SSOT.utils.stix_export.stix export`.
func stixExport(carDir, caseName string, stderr io.Writer) (pyjson.Value, error) {
	args := []string{"export", carDir}
	if caseName != "" {
		args = append(args, "--case", caseName)
	}
	ran, err := Run{Module: StixModule, Args: args, Stderr: stderr, Withhold: true}.Do()
	if err != nil {
		return nil, err
	}
	if ran.Code != 0 {
		return nil, fmt.Errorf("the STIX export of %s exited %d: %s", carDir, ran.Code, ran.Message)
	}
	summary, err := pyjson.DecodeString(strings.TrimSpace(ran.Stdout))
	if err != nil {
		return nil, fmt.Errorf("the STIX export of %s printed no summary: %w", carDir, err)
	}
	return summary, nil
}

// elasticEntries reads the timeline's entries from Elasticsearch, with the
// loader's reader (`python -m elastic.loader.entries`). message is what the
// reader stopped on: a connection that failed, or a refusal.
func elasticEntries(args []string, stderr io.Writer) (entries []*pyjson.Object, message string, err error) {
	ran, err := Run{Module: EntriesModule, Args: args, Stderr: stderr, Withhold: true}.Do()
	if err != nil {
		return nil, "", err
	}
	if ran.Code != 0 {
		if ran.Message == "" {
			ran.Message = fmt.Sprintf("the Elasticsearch reader exited %d", ran.Code)
		}
		return nil, ran.Message, nil
	}
	for _, line := range strings.Split(ran.Stdout, "\n") {
		if record.Strip(line) == "" {
			continue
		}
		v, err := pyjson.DecodeString(line)
		if err != nil {
			return nil, "", fmt.Errorf("the Elasticsearch reader printed a line that is not JSON: %w", err)
		}
		if e, ok := v.(*pyjson.Object); ok {
			entries = append(entries, e)
		}
	}
	return entries, "", nil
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
	stix := fs.Bool("stix", false, "also write the STIX 2.1 bundle of each finished tree (python -m SSOT.utils.stix_export.stix export)")
	parsed := fs.Bool("parsed", false,
		"one source: build nothing; print the events its files parse to, one a line, as enrichment is handed them")
	if err := fs.Parse(args); err != nil {
		return unparsed(err)
	}
	if fs.NArg() > 0 {
		return refused(stderr, "byakugan build: unrecognized arguments: %s", strings.Join(fs.Args(), " "))
	}
	failed := func(err error) Result { return stopped("byakugan build: " + err.Error()) }
	if *parsed && (*batch != "" || *derived || *stix) {
		return refused(stderr, "byakugan build: --parsed prints one source's events: not with --batch, --derive or --stix")
	}

	opts := pipeline.Options{Derive: *derived}
	if *batch != "" {
		if *stix {
			opts.After = func(carDir, source string, summary *pyjson.Object) error {
				exported, err := stixExport(carDir, source, stderr)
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
	if *parsed {
		events, err := pipeline.Parsed(*in, *out, opts)
		if err != nil {
			return failed(err)
		}
		for _, ev := range events {
			if err := printJSON(stdout, ev); err != nil {
				return failed(err)
			}
		}
		return Result{}
	}
	summary, err := pipeline.ProcessFile(*in, *out, opts)
	if err != nil {
		return failed(err)
	}
	if *stix {
		exported, err := stixExport(*out, "", stderr)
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
	elastic := fs.String("elastic", "",
		"Elasticsearch base URL: take the entries from logs-car.*-<namespace> instead of the tree; car_dir then only names the default --out")
	reader := map[string]*string{}
	for _, name := range []string{"namespace", "es-api-key", "es-user", "es-password", "es-password-file", "es-ca-file"} {
		reader[name] = fs.String(name, "", "--elastic only: passed to the reader (python -m "+EntriesModule+")")
	}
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
	switch {
	case *elastic != "":
		argv := []string{"--elastic", *elastic}
		fs.Visit(func(f *flag.Flag) {
			if value, ok := reader[f.Name]; ok {
				argv = append(argv, "--"+f.Name, *value)
			}
		})
		made, message, rerr := elasticEntries(argv, stderr)
		if message != "" {
			return stopped(message)
		}
		if err = rerr; err == nil {
			rows, err = timeline.FromEntries(made, opts)
		}
	case *entries != "":
		var made []*pyjson.Object
		if made, err = readEntries(*entries); err == nil {
			rows, err = timeline.FromEntries(made, opts)
		}
	default:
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
