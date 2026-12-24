// Package contract is the port of byakugan/cli.py: the `byakugan` command,
// which is the engine's one entry point in its container. The first argument
// names a sub-tool, and nothing else is passed but the environment:
//
//	byakugan build      every source under BYAKUGAN_BUILD_INPUT_DIR into
//	                    BYAKUGAN_BUILD_OUT_DIR
//	byakugan timeline   the timeline of the tree under BYAKUGAN_TIMELINE_INPUT_DIR
//	byakugan verify     the run-through over BYAKUGAN_VERIFY_INPUT_DIR
//	byakugan car-vocab  the actions the model gives each object, one JSON line
//
// Each sub-tool reads its own block of variables, BYAKUGAN_<SUBTOOL>_INPUT_DIR
// (default /input), _OUT_DIR (default /output), _FORCE, _LOG_LEVEL, _ARGS and
// its own, and prints exactly one JSON summary line on stdout. Progress and
// errors go to stderr. It exits 0 when it did its work, 1 when there was
// nothing to do or a check failed, 2 on a bad variable or mount, and 3 when a
// build did part of its work.
//
// A sub-tool followed by arguments is the engine's own command, with its own
// output and exit code: `byakugan timeline <car_dir> [flags]`.
//
// Five sub-tools are tools that stay Python, the Elastic loader (`load`) and
// the STIX exchange (`stix-export`, `stix-behaviour`, `cti-pull`,
// `cti-sightings`): this command starts them as `python -m byakugan <sub-tool>`
// and passes on what they print and how they exit.
//
// tests/test_go_cli.py holds this command to the Python one.
package contract

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/commands"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/timeline"
	"github.com/Get-Sybers/Byakugan/go/internal/verify"
)

// Tool is the command's name. Version is what `--version` prints where
// BYAKUGAN_VERSION does not say: a build sets it with -ldflags.
const Tool = "byakugan"

var Version = "0.0.0-dev"

const (
	defaultInputDir = "/input"
	defaultOutDir   = "/output"
	contractEnv     = "BYAKUGAN_CONTRACT"
	contractDefault = "/opt/byakugan/contract.yml"

	exitOK, exitNothing, exitConfig, exitPartial = 0, 1, 2, 3
)

var (
	exchange = []string{"stix-export", "stix-behaviour", "cti-pull", "cti-sightings"}
	subtools = append([]string{"build", "timeline", "verify", "car-vocab", "load"}, exchange...)
	// inPython are the sub-tools that are Python tools, started by this command.
	inPython = map[string]bool{"load": true, "stix-export": true, "stix-behaviour": true, "cti-pull": true, "cti-sightings": true}
	levels   = map[string]int{"error": 0, "warn": 1, "info": 2, "debug": 3}
	yes      = map[string]bool{"1": true, "true": true, "yes": true, "on": true}
	no       = map[string]bool{"": true, "0": true, "false": true, "no": true, "off": true}
)

// An IO is where a run reads its variables and prints.
type IO struct {
	Env            func(string) string
	Stdout, Stderr io.Writer
}

// strerror is the system's words for an error, as C and Python give them.
func strerror(err error) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err.Error()
	}
	text := errno.Error()
	return strings.ToUpper(text[:1]) + text[1:]
}

// osError is Python's str() of an OSError on a path.
func osError(err error, path string) string {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return err.Error()
	}
	return fmt.Sprintf("[Errno %d] %s: %s", int(errno), strerror(err), record.StrRepr(path))
}

// probeWritable says why no file can be created under the directory path: a
// read-only mount, a missing directory, a path that is a file. It is "" when
// one can.
func probeWritable(path string) string {
	probe := pypath.Join(path, fmt.Sprintf(".probe-%d", os.Getpid()))
	f, err := os.Create(probe)
	if err == nil {
		_ = f.Close()
		err = os.Remove(probe)
	}
	if err != nil {
		return strerror(err)
	}
	return ""
}

// makedirs is os.makedirs(path, exist_ok=True). The error is the system's,
// on the path it could not make.
func makedirs(path string) (failed string, err error) {
	head, tail := pypath.Dirname(path), pypath.Basename(path)
	if tail == "" {
		head, tail = pypath.Dirname(head), pypath.Basename(head)
	}
	if _, serr := os.Stat(head); head != "" && tail != "" && serr != nil {
		if at, merr := makedirs(head); merr != nil && !errors.Is(merr, fs.ErrExist) {
			return at, merr
		}
		if tail == "." {
			return "", nil
		}
	}
	if merr := os.Mkdir(path, 0o777); merr != nil && !pypath.IsDir(path) {
		return path, merr
	}
	return "", nil
}

// A Config is the variables of one sub-tool, read and checked.
//
// The input directory must exist. The output directory is made and must be
// writable, unless it is optional: then one that was named must be writable,
// and the default is used only when it is there already and writable, and is
// "" otherwise. A default that is absent or read-only is not an error, and is
// never made.
type Config struct {
	Subtool, Prefix string
	InputDir        string
	OutDir          string
	OutDirUnused    string // why the optional default is not used
	Force           bool

	level int
	io    IO
}

func (c *Config) get(suffix, def string) string {
	if v := c.io.Env(c.Prefix + "_" + suffix); v != "" {
		return v
	}
	return def
}

func (c *Config) boolean(suffix, def string) (bool, error) {
	raw := record.PyLower(record.Strip(c.get(suffix, def)))
	switch {
	case yes[raw]:
		return true, nil
	case no[raw]:
		return false, nil
	}
	return false, fmt.Errorf("%s_%s: %s is not a boolean (1/true/yes/on or 0/false/no/off)", c.Prefix, suffix, record.StrRepr(raw))
}

func (c *Config) log(level int, format string, a ...any) {
	if level <= c.level {
		fmt.Fprintf(c.io.Stderr, "%s %s: %s\n", Tool, c.Subtool, fmt.Sprintf(format, a...))
	}
}

func (c *Config) ensureWritable(path string) error {
	if at, err := makedirs(path); err != nil {
		return fmt.Errorf("%s_OUT_DIR %s: not writable: %s", c.Prefix, path, osError(err, at))
	}
	if why := probeWritable(path); why != "" {
		return fmt.Errorf("%s_OUT_DIR %s: not writable: %s", c.Prefix, path, why)
	}
	return nil
}

func newConfig(subtool string, stdio IO, outOptional bool) (*Config, error) {
	c := &Config{
		Subtool: subtool, io: stdio,
		Prefix: strings.ToUpper(Tool) + "_" + strings.ReplaceAll(strings.ToUpper(subtool), "-", "_"),
	}
	c.InputDir = c.get("INPUT_DIR", defaultInputDir)
	var err error
	if c.Force, err = c.boolean("FORCE", "0"); err != nil {
		return nil, err
	}
	level := record.PyLower(c.get("LOG_LEVEL", "info"))
	known := false
	if c.level, known = levels[level]; !known {
		return nil, fmt.Errorf("%s_LOG_LEVEL: %s is not one of error|warn|info|debug", c.Prefix, record.StrRepr(level))
	}
	if !pypath.IsDir(c.InputDir) {
		return nil, fmt.Errorf("%s_INPUT_DIR %s: not a readable directory", c.Prefix, c.InputDir)
	}
	explicit := stdio.Env(c.Prefix + "_OUT_DIR")
	c.OutDir = explicit
	if explicit == "" {
		c.OutDir = defaultOutDir
	}
	if outOptional && explicit == "" {
		why := "no such directory"
		if pypath.IsDir(c.OutDir) {
			why = probeWritable(c.OutDir)
		}
		if why != "" {
			c.OutDirUnused, c.OutDir = c.OutDir+": "+why, ""
		}
	}
	if c.OutDir != "" {
		if err := c.ensureWritable(c.OutDir); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// A run is one sub-tool's run: its summary line, printed once.
type run struct {
	started time.Time
	stdout  io.Writer
	summary *pyjson.Object
}

func version(env func(string) string) string {
	if v := env("BYAKUGAN_VERSION"); v != "" {
		return v
	}
	return Version
}

func count(n int) pyjson.Value { return pyjson.Int(int64(n)) }

func newRun(subtool string, stdio IO) *run {
	r := &run{started: time.Now(), stdout: stdio.Stdout, summary: pyjson.NewObject()}
	s := r.summary
	s.Set("tool", Tool)
	s.Set("subtool", subtool)
	s.Set("version", version(stdio.Env))
	s.Set("engine_ref", stdio.Env("BYAKUGAN_REF"))
	s.Set("status", "")
	for _, k := range []string{"inputs", "processed", "skipped", "failed", "records"} {
		s.Set(k, count(0))
	}
	s.Set("outputs", []pyjson.Value{})
	s.Set("exit", count(0))
	s.Set("started", r.started.UTC().Format("2006-01-02T15:04:05Z"))
	s.Set("duration_s", 0.0)
	return r
}

func (r *run) finish(status string, code int) int {
	r.summary.Set("status", status)
	r.summary.Set("exit", count(code))
	r.summary.Set("duration_s", math.Round(time.Since(r.started).Seconds()*1000)/1000)
	if line, err := pyjson.DumpsCompact(r.summary); err == nil {
		fmt.Fprintln(r.stdout, line)
	}
	return code
}

func strs(list []string) []pyjson.Value {
	out := make([]pyjson.Value, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

// engine runs one of the engine's commands with its stdout caught, where it
// prints its own summary. message is set when it stopped before doing its
// work: on arguments it refused (it has said which on stderr), or on a
// message of its own, which is the caller's to log.
func engine(cmd func([]string, io.Writer, io.Writer) commands.Result, argv []string, stderr io.Writer) (code int, out, message string) {
	var buf bytes.Buffer
	res := cmd(argv, &buf, stderr)
	switch {
	case res.Fatal != "":
		message = res.Fatal
	case res.Code == 2:
		message = fmt.Sprintf("engine exited 2 (rejected arguments: %s)", strings.Join(argv, " "))
	}
	return res.Code, buf.String(), message
}

// engineJSON is the engine's own summary out of what it printed: all of it,
// else its last line, else kept as it is under engine_raw.
func engineJSON(out string, c *Config, summary *pyjson.Object, def pyjson.Value) pyjson.Value {
	text := record.Strip(out)
	if text == "" {
		return def
	}
	lines := strings.Split(text, "\n")
	for _, candidate := range []string{text, lines[len(lines)-1]} {
		if v, err := pyjson.DecodeString(candidate); err == nil {
			return v
		}
	}
	c.log(1, "engine summary is not JSON; kept verbatim")
	summary.Set("engine_raw", text)
	return def
}

func get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

func has(o *pyjson.Object, key string) bool {
	_, ok := o.Get(key)
	return ok
}

// number is Python's int(v or 0) for a count in an engine's summary.
func number(v pyjson.Value) int {
	if !record.Truthy(v) {
		return 0
	}
	if n, ok := record.PyInt(v); ok && n.IsInt64() {
		return int(n.Int64())
	}
	return 0
}

func build(c *Config, r *run) int {
	s := r.summary
	argv := []string{"--batch", c.InputDir, "--out", c.OutDir}
	if c.Force {
		argv = append(argv, "--force")
	}
	for _, opt := range []string{"DERIVE", "STIX"} {
		on, err := c.boolean(opt, "0")
		if err != nil {
			return configError(c, r, err)
		}
		if on {
			argv = append(argv, "--"+strings.ToLower(opt))
		}
	}
	argv = append(argv, strings.Fields(c.get("ARGS", ""))...)
	c.log(3, "engine argv: %s", strings.Join(argv, " "))
	code, out, message := engine(commands.Build, argv, c.io.Stderr)
	if message != "" {
		s.Set("error", message)
		c.log(0, "engine: %s", message)
		return r.finish("config_error", exitConfig)
	}
	results := engineJSON(out, c, s, []pyjson.Value{})
	s.Set("engine", results)
	var rows []*pyjson.Object
	list, _ := results.([]pyjson.Value)
	for _, v := range list {
		if row, ok := v.(*pyjson.Object); ok {
			rows = append(rows, row)
		}
	}
	failed, skipped, records := 0, 0, 0
	outputs := map[string]bool{}
	var failures []pyjson.Value
	for _, row := range rows {
		source := get(row, "source")
		if has(row, "error") {
			failed++
			item := "?"
			for _, name := range []pyjson.Value{source, get(row, "input")} {
				if record.Truthy(name) {
					item = record.PyStr(name)
					break
				}
			}
			failure := pyjson.NewObject()
			failure.Set("item", item)
			failure.Set("error", record.PyStr(get(row, "error")))
			failures = append(failures, failure)
		} else if record.Truthy(source) {
			outputs[pypath.Join(c.OutDir, record.PyStr(source))] = true
		}
		if record.Truthy(get(row, "skipped")) {
			skipped++
		}
		records += number(get(row, "events"))
	}
	s.Set("inputs", count(len(rows)))
	s.Set("failed", count(failed))
	s.Set("skipped", count(skipped))
	s.Set("processed", count(len(rows)-failed-skipped))
	s.Set("records", count(records))
	written := []string{c.OutDir}
	if len(outputs) > 0 {
		written = written[:0]
		for path := range outputs {
			written = append(written, path)
		}
		sort.Strings(written)
	}
	s.Set("outputs", strs(written))
	if failed > 0 {
		s.Set("failures", failures)
	}
	c.log(2, "%d sources: %d processed, %d skipped, %d failed", len(rows), len(rows)-failed-skipped, skipped, failed)
	switch {
	case code == 0 && failed > 0:
		return r.finish("partial", exitPartial)
	case code == 0:
		return r.finish("ok", exitOK)
	}
	return r.finish("nothing", exitNothing)
}

func timelineRun(c *Config, r *run) int {
	s := r.summary
	outPath := pypath.Join(c.OutDir, timeline.File)
	s.Set("inputs", count(1))
	s.Set("outputs", strs([]string{c.OutDir}))
	if st, err := os.Stat(outPath); err == nil && st.Mode().IsRegular() && !c.Force {
		s.Set("skipped", count(1))
		c.log(2, "skip %s (output exists: %s)", c.InputDir, outPath)
		return r.finish("ok", exitOK)
	}
	argv := []string{c.InputDir, "--out", outPath}
	for _, flag := range []string{"HOST", "AFTER", "BEFORE"} {
		if value := c.get(flag, ""); value != "" {
			argv = append(argv, "--"+strings.ToLower(flag), value)
		}
	}
	argv = append(argv, strings.Fields(c.get("ARGS", ""))...)
	c.log(3, "engine argv: %s", strings.Join(argv, " "))
	code, out, message := engine(commands.Timeline, argv, c.io.Stderr)
	if message != "" {
		s.Set("error", message)
		c.log(0, "engine: %s", message)
		if strings.HasPrefix(message, "no materialised CAR") {
			return r.finish("nothing", exitNothing)
		}
		return r.finish("config_error", exitConfig)
	}
	made := engineJSON(out, c, s, pyjson.NewObject())
	s.Set("engine", made)
	records := 0
	if o, ok := made.(*pyjson.Object); ok {
		records = number(get(o, "entries"))
	}
	s.Set("records", count(records))
	s.Set("processed", count(1))
	c.log(2, "timeline %s: %d entries", outPath, records)
	if code == 0 {
		return r.finish("ok", exitOK)
	}
	return r.finish("nothing", exitNothing)
}

// verifyRun is the run-through over the input directory. `inputs` is the
// source directories that hold a tree, `records` the rows read, `failed` the
// checks that failed, named in `failures`. The report goes to stderr, and to
// verify.txt when there is an output directory.
func verifyRun(c *Config, r *run) int {
	s := r.summary
	dirs := map[string]bool{}
	files := 0
	for _, obj := range append(append([]string{}, verify.Objects...), verify.Relationships) {
		for _, path := range verify.CarFiles(c.InputDir, obj) {
			dirs[pypath.Dirname(path)] = true
			files++
		}
	}
	s.Set("inputs", count(len(dirs)))
	if files == 0 {
		c.log(1, "no materialised CAR under %s — build the CAR first", c.InputDir)
		return r.finish("nothing", exitNothing)
	}
	checked, err := verify.Run(c.InputDir)
	if err != nil {
		return configError(c, r, err)
	}
	report := verify.Report(checked)
	fmt.Fprint(c.io.Stderr, report)
	tally := pyjson.NewObject()
	tally.Set("passed", count(checked.Passed))
	tally.Set("failed", count(checked.Failed))
	tally.Set("not_exercised", count(checked.Skipped))
	tally.Set("os_families_covered", count(checked.OSFamiliesCovered))
	tally.Set("os_families_total", count(checked.OSFamiliesTotal))
	s.Set("engine", tally)
	s.Set("records", count(checked.RowCount()))
	s.Set("processed", count(len(dirs)))
	s.Set("failed", count(checked.Failed))
	if checked.Failed > 0 {
		var failures []pyjson.Value
		for _, desc := range verify.Failures(checked) {
			item := pyjson.NewObject()
			item.Set("item", desc)
			failures = append(failures, item)
		}
		s.Set("failures", failures)
	}
	if c.OutDir != "" {
		if err := os.WriteFile(pypath.Join(c.OutDir, "verify.txt"), []byte(report), 0o666); err != nil {
			return configError(c, r, err)
		}
		s.Set("outputs", strs([]string{c.OutDir}))
	} else {
		c.log(2, "no writable output dir (%s): report on stderr only", c.OutDirUnused)
	}
	c.log(2, "%d source(s), %d rows: %d passed, %d failed, %d not exercised",
		len(dirs), checked.RowCount(), checked.Passed, checked.Failed, checked.Skipped)
	if checked.Failed > 0 {
		return r.finish("failed", exitNothing)
	}
	return r.finish("ok", exitOK)
}

func configError(c *Config, r *run, err error) int {
	r.summary.Set("error", err.Error())
	c.log(0, "config error: %s", err)
	return r.finish("config_error", exitConfig)
}

var runners = map[string]func(*Config, *run) int{"build": build, "timeline": timelineRun, "verify": verifyRun}

// batch runs one sub-tool from its variables. The one summary line goes to
// stdout and everything else to stderr.
func batch(subtool string, stdio IO) int {
	r := newRun(subtool, stdio)
	c, err := newConfig(subtool, stdio, subtool == "verify")
	if err != nil {
		r.summary.Set("error", err.Error())
		fmt.Fprintf(stdio.Stderr, "%s %s: config error: %s\n", Tool, subtool, err)
		return r.finish("config_error", exitConfig)
	}
	return runners[subtool](c, r)
}

// python hands a sub-tool that is a Python tool to the Python command, with
// this command's arguments, and returns how it exited. Without an interpreter
// it is a config error, with a summary line when a sub-tool was to run from
// its variables.
func python(argv []string, stdio IO, summarise bool) int {
	cmd, err := commands.Python(Tool, argv...)
	if err == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdio.Stdout, stdio.Stderr
		err = cmd.Run()
		var exited *exec.ExitError
		switch {
		case err == nil:
			return exitOK
		case errors.As(err, &exited):
			return exited.ExitCode()
		}
		err = fmt.Errorf("the Python tool could not be started: %w", err)
	}
	fmt.Fprintf(stdio.Stderr, "%s %s: %s\n", Tool, argv[0], err)
	if summarise {
		r := newRun(argv[0], stdio)
		r.summary.Set("error", err.Error())
		return r.finish("config_error", exitConfig)
	}
	return exitConfig
}

func carVocab(stdio IO) int {
	model, err := carmodel.Load()
	if err != nil {
		fmt.Fprintf(stdio.Stderr, "%s: %s\n", Tool, err)
		return exitNothing
	}
	vocab := pyjson.NewObject()
	for _, obj := range model.Objects() {
		actions := append([]string{}, obj.Actions...)
		sort.Strings(actions)
		vocab.Set(obj.Name, strs(actions))
	}
	line, err := pyjson.Dumps(vocab)
	if err != nil {
		return exitNothing
	}
	fmt.Fprintln(stdio.Stdout, line)
	return exitOK
}

func printContract(stdio IO) int {
	path := stdio.Env(contractEnv)
	if path == "" {
		path = contractDefault
	}
	text, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stdio.Stderr, "%s: no contract at %s (%s); set %s\n", Tool, path, strerror(err), contractEnv)
		return exitConfig
	}
	_, _ = stdio.Stdout.Write(text)
	return exitOK
}

func usage(stderr io.Writer) {
	fmt.Fprint(stderr,
		"usage: byakugan build|timeline|verify|load   (env-driven batch: BYAKUGAN_<SUBTOOL>_*)\n"+
			"       byakugan stix-export|stix-behaviour|cti-pull|cti-sightings   (the exchange, same env contract)\n"+
			"       byakugan car-vocab                   (the car_action vocabulary, one JSON line)\n"+
			"       byakugan timeline <car_dir> [flags] | byakugan verify [car_dir] | "+
			"byakugan load <car_dir> [flags] |\n"+
			"       byakugan stix-export|stix-behaviour|cti-pull|cti-sightings <flags...> | "+
			"byakugan [build] <pipeline flags...>   (pass-through)\n"+
			"       byakugan --version | --print-contract\n")
}

// elastic reports whether a timeline is asked for from Elasticsearch, which
// is the Python loader's to read.
func elastic(args []string) bool {
	for _, a := range args {
		if a == "--elastic" || strings.HasPrefix(a, "--elastic=") {
			return true
		}
	}
	return false
}

// Main is the command: it runs the sub-tool the arguments name and returns
// the exit code.
func Main(argv []string, stdio IO) int {
	if len(argv) == 1 {
		head := argv[0]
		switch strings.TrimLeft(head, "-") {
		case "version":
			ref := stdio.Env("BYAKUGAN_REF")
			if ref == "" {
				ref = "unpinned"
			}
			fmt.Fprintf(stdio.Stdout, "%s %s (%s)\n", Tool, version(stdio.Env), ref)
			return exitOK
		case "print-contract":
			return printContract(stdio)
		}
		switch {
		case head == "car-vocab":
			return carVocab(stdio)
		case inPython[head], head == "timeline" && elastic(strings.Fields(stdio.Env("BYAKUGAN_TIMELINE_ARGS"))):
			return python(argv, stdio, true)
		case runners[head] != nil:
			return batch(head, stdio)
		}
	}
	if len(argv) == 0 {
		usage(stdio.Stderr)
		r := newRun("", stdio)
		r.summary.Set("error", fmt.Sprintf("no sub-tool named (%s)", strings.Join(subtools, "|")))
		return r.finish("config_error", exitConfig)
	}
	// with arguments: the engine's own command
	switch head := argv[0]; {
	case inPython[head], head == "timeline" && elastic(argv):
		return python(argv, stdio, false)
	case head == "timeline":
		return commands.Timeline(argv[1:], stdio.Stdout, stdio.Stderr).Exit(stdio.Stderr)
	case head == "verify":
		return commands.Verify(argv[1:], stdio.Stdout, stdio.Stderr).Exit(stdio.Stderr)
	case head == "car-vocab":
		usage(stdio.Stderr)
		return exitConfig
	case head == "build":
		argv = argv[1:]
	}
	return commands.Build(argv, stdio.Stdout, stdio.Stderr).Exit(stdio.Stderr)
}
