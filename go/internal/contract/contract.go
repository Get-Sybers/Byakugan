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
// Five sub-tools drive tools that stay Python: `load` (the Elastic loader) and
// `stix-export`, `stix-behaviour`, `cti-pull`, `cti-sightings` (the STIX
// exchange). The contract is this command's for them too: it reads their
// variables, starts the tool's own command line with the arguments they come
// to, and makes the summary line from what the tool prints.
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
	"regexp"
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

// The mounts a sub-tool uses where its variables name none. They are
// variables so that a test can stand in for a mount that is read-only.
var defaultInputDir, defaultOutDir = "/input", "/output"

const (
	contractEnv     = "BYAKUGAN_CONTRACT"
	contractDefault = "/opt/byakugan/contract.yml"

	exitOK, exitNothing, exitConfig, exitPartial = 0, 1, 2, 3
)

var (
	exchange = []string{"stix-export", "stix-behaviour", "cti-pull", "cti-sightings"}
	subtools = append([]string{"build", "timeline", "verify", "car-vocab", "load"}, exchange...)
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

// explicit is the variable as it was set, with no default: "" when it is
// unset or empty. It is for a variable whose default depends on what is
// there, where a value that was set is used as given.
func (c *Config) explicit(suffix string) string { return c.io.Env(c.Prefix + "_" + suffix) }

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

func newConfig(subtool string, stdio IO, outOptional, inOptional bool) (*Config, error) {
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
	if !inOptional && !pypath.IsDir(c.InputDir) {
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
	for _, obj := range append(append([]string{}, verify.Objects()...), verify.Relationships) {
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

// tool runs a Python tool's own command line with its stdout caught, where it
// prints its own summary. What it says on stderr is passed on.
func tool(c *Config, r *run, t commands.Run) (ran commands.Ran, ok bool) {
	t.Stderr = c.io.Stderr
	c.log(3, "engine argv: %s", strings.Join(t.Args, " "))
	ran, err := t.Do()
	if err != nil {
		configError(c, r, err)
		return ran, false
	}
	return ran, true
}

// refusedArgs is what a tool that exited on its arguments is reported as.
func refusedArgs(code int, argv []string) string {
	return fmt.Sprintf("engine exited %d (rejected arguments: %s)", code, strings.Join(argv, " "))
}

func object(v pyjson.Value) *pyjson.Object {
	if o, ok := v.(*pyjson.Object); ok {
		return o
	}
	return pyjson.NewObject()
}

func list(v pyjson.Value) []pyjson.Value {
	l, _ := v.([]pyjson.Value)
	return l
}

const (
	defaultCAFile = "/certs/ca/ca.crt"
	defaultRules  = "/rules"
)

var namespaceJunk = regexp.MustCompile(`[^a-z0-9_-]+`)

// slugifyNamespace makes BYAKUGAN_LOAD_NAMESPACE a slug: lower-cased, with
// every run of characters outside [a-z0-9_-] made one '-'. It is refused when
// that is empty or starts with '-', '_' or '+', which an Elastic data-stream
// namespace may not.
func slugifyNamespace(raw string) (string, bool) {
	slug := namespaceJunk.ReplaceAllString(record.PyLower(raw), "-")
	if slug == "" || strings.ContainsRune("-_+", rune(slug[0])) {
		return "", false
	}
	return slug, true
}

// load is `byakugan load`: BYAKUGAN_LOAD_* made the Elastic loader's own
// arguments. With no BYAKUGAN_LOAD_ES_URL it only writes the bulk files and
// never touches the network; the ES_*, KIBANA_URL and SETUP variables are
// read only when there is one.
func load(c *Config, r *run) int {
	s := r.summary
	raw := c.get("NAMESPACE", "default")
	namespace, usable := slugifyNamespace(raw)
	if !usable {
		s.Set("error", fmt.Sprintf("%s_NAMESPACE: %s has no usable slug", c.Prefix, record.StrRepr(raw)))
		return r.finish("config_error", exitConfig)
	}
	argv := []string{c.InputDir, "--out", c.OutDir, "--namespace", namespace}
	if c.Force {
		argv = append(argv, "--force")
	}
	var env []string
	if url := c.get("ES_URL", ""); url != "" {
		argv = append(argv, "--es-url", url)
		// these two go by the environment, under the names they came by, which
		// the loader reads when its flags do not give them: a command line can
		// be read by every process on the machine
		for _, suffix := range []string{"ES_API_KEY", "ES_PASSWORD"} {
			if value := c.get(suffix, ""); value != "" {
				env = append(env, c.Prefix+"_"+suffix+"="+value)
			}
		}
		for _, flag := range []string{"ES_USER", "ES_PASSWORD_FILE"} {
			if value := c.get(flag, ""); value != "" {
				argv = append(argv, "--"+strings.ReplaceAll(strings.ToLower(flag), "_", "-"), value)
			}
		}
		// the default CA is used only when the certs mount is there; a path
		// that was set is passed on as given
		ca := c.explicit("ES_CA_FILE")
		if st, err := os.Stat(defaultCAFile); ca == "" && err == nil && st.Mode().IsRegular() {
			ca = defaultCAFile
		}
		if ca != "" {
			argv = append(argv, "--es-ca-file", ca)
		}
		if kibana := c.get("KIBANA_URL", ""); kibana != "" {
			argv = append(argv, "--kibana-url", kibana)
		}
		setup, err := c.boolean("SETUP", "0")
		if err != nil {
			return configError(c, r, err)
		}
		if setup {
			argv = append(argv, "--setup")
		}
	}
	argv = append(argv, strings.Fields(c.get("ARGS", ""))...)
	ran, ok := tool(c, r, commands.Run{Module: commands.LoaderModule, Args: argv, Env: env, Withhold: true})
	if !ok {
		return exitConfig
	}
	if ran.Code != 0 {
		message := ran.Message
		switch {
		case ran.Code == 2:
			if message != "" { // argparse's own last line says which argument
				fmt.Fprintln(c.io.Stderr, message)
			}
			message = refusedArgs(ran.Code, argv)
		case strings.HasPrefix(message, "no materialised CAR"):
			c.log(1, "nothing to load under %s", c.InputDir)
			return r.finish("nothing", exitNothing)
		case message == "":
			message = fmt.Sprintf("engine exited %d", ran.Code)
		}
		s.Set("error", message)
		c.log(0, "engine: %s", message)
		return r.finish("config_error", exitConfig)
	}
	made := engineJSON(ran.Stdout, c, s, pyjson.NewObject())
	s.Set("engine", made)
	e := object(made)
	for _, key := range []string{"records", "processed", "skipped", "failed"} {
		s.Set(key, count(number(get(e, key))))
	}
	s.Set("inputs", count(len(list(get(e, "sources")))))
	s.Set("outputs", strs([]string{pypath.Join(c.OutDir, "elastic")}))
	if number(get(e, "failed")) > 0 {
		var failures []pyjson.Value
		streams := object(get(e, "streams"))
		for _, name := range streams.Keys() {
			info := object(get(streams, name))
			item := pyjson.NewObject()
			item.Set("item", name)
			switch {
			case record.Truthy(get(info, "failed")):
				var errs []string
				for _, v := range list(get(info, "errors")) {
					errs = append(errs, record.PyStr(v))
				}
				item.Set("error", orText(strings.Join(errs, "; "), "push failed"))
			case get(info, "verified") == false:
				why := "verification shortfall"
				if v := get(info, "verify_error"); record.Truthy(v) {
					why = record.PyStr(v)
				}
				item.Set("error", why)
			default:
				continue
			}
			failures = append(failures, item)
		}
		if len(failures) > 0 {
			s.Set("failures", failures)
		}
	}
	status, mode := "ok", "bundle"
	if v, ok := e.Get("status"); ok {
		status = record.PyStr(v)
	}
	if v, ok := e.Get("mode"); ok {
		mode = record.PyStr(v)
	}
	c.log(2, "%d source(s), %d record(s): %s mode, status %s", len(list(get(e, "sources"))), number(get(e, "records")), mode, status)
	switch status {
	case "partial":
		return r.finish("partial", exitPartial)
	case "failed":
		return r.finish("failed", exitNothing)
	}
	return r.finish("ok", exitOK)
}

func orText(text, otherwise string) string {
	if text == "" {
		return otherwise
	}
	return text
}

// walkFiles is every file under root, in path order.
func walkFiles(root string) []string {
	var found []string
	pypath.Walk(root, func(dir string, files []string) {
		for _, name := range files {
			found = append(found, pypath.Join(dir, name))
		}
	})
	sort.Strings(found)
	return found
}

// exchangeArgv is the arguments an exchange verb's variables come to.
func exchangeArgv(c *Config, verb string) ([]string, error) {
	argv := []string{verb}
	flags := func(names ...string) {
		for _, name := range names {
			if value := c.get(name, ""); value != "" {
				argv = append(argv, "--"+strings.ReplaceAll(strings.ToLower(name), "_", "-"), value)
			}
		}
	}
	push := func() error {
		on, err := c.boolean("PUSH", "0")
		if on {
			argv = append(argv, "--push")
		}
		return err
	}
	switch verb {
	case "stix-export":
		for _, path := range walkFiles(c.InputDir) {
			argv = append(argv, "--hits", path)
		}
		if bundles := c.get("BUNDLES_DIR", ""); bundles != "" {
			if !pypath.IsDir(bundles) {
				return nil, fmt.Errorf("%s_BUNDLES_DIR %s: not a readable directory", c.Prefix, bundles)
			}
			for _, path := range walkFiles(bundles) {
				if pypath.Basename(path) == "stix_bundle.json" {
					argv = append(argv, "--bundle", path)
				}
			}
		}
		// like load's CA: the /rules mount is used only when it is there, and
		// a path that was set is passed on as given
		rules := c.explicit("RULES_DIR")
		if rules == "" && pypath.IsDir(defaultRules) {
			rules = defaultRules
		}
		if rules != "" {
			argv = append(argv, "--rules-dir", rules)
		}
		flags("CASE", "TLP", "CONFIG")
		if err := push(); err != nil {
			return nil, err
		}
		argv = append(argv, "--out", pypath.Join(c.OutDir, "bundle.json"))
	case "stix-behaviour":
		detections, caseName := c.get("DETECTIONS_DIR", ""), c.get("CASE", "")
		if detections == "" || caseName == "" {
			return nil, fmt.Errorf("%s_DETECTIONS_DIR and %s_CASE are required", c.Prefix, c.Prefix)
		}
		argv = append(argv, "--car", c.InputDir, "--detections", detections, "--case", caseName)
		flags("TLP", "PRODUCER", "ATTACK_INDEX")
		argv = append(argv, "--out", pypath.Join(c.OutDir, "behaviour-sightings.json"))
	case "cti-pull":
		flags("SINCE", "INDEX", "FROM_BUNDLE", "BUNDLE_OUT", "CONFIG", "PAGE_SIZE", "MAX_PAGES")
		argv = append(argv, "--out", pypath.Join(c.OutDir, "cti-bulk.ndjson"))
	default: // cti-sightings
		for _, path := range walkFiles(c.InputDir) {
			argv = append(argv, "--alerts", path)
		}
		flags("CASE", "TLP", "CONFIG")
		if err := push(); err != nil {
			return nil, err
		}
		argv = append(argv, "--out", pypath.Join(c.OutDir, "sightings.json"))
	}
	argv = append(argv, "--compact")
	return append(argv, strings.Fields(c.get("ARGS", ""))...), nil
}

// exchangeRun is one verb of the STIX exchange from its variables. The
// OpenCTI connection rides the shared BYAKUGAN_OPENCTI_URL, _TOKEN and
// _CONNECTOR_ID variables, which the tool reads itself: never its arguments.
func exchangeRun(c *Config, r *run) int {
	s := r.summary
	argv, err := exchangeArgv(c, c.Subtool)
	if err != nil {
		return configError(c, r, err)
	}
	ran, ok := tool(c, r, commands.Run{Module: commands.ExchangeModule, Args: argv})
	if !ok {
		return exitConfig
	}
	made := engineJSON(ran.Stdout, c, s, pyjson.NewObject())
	s.Set("engine", made)
	e := object(made)
	// exit 1 is the exchange's own verdict (a validation, a push or a pull
	// refused, with its summary printed); anything else it did not expect
	if ran.Code != 0 && ran.Code != 1 {
		message := refusedArgs(ran.Code, argv)
		s.Set("error", message)
		c.log(0, "engine: %s", message)
		return r.finish("config_error", exitConfig)
	}
	records := number(get(object(get(e, "summary")), "objects"))
	if records == 0 {
		records = number(get(object(get(e, "pull")), "indicators"))
	}
	inputs := len(list(get(e, "inputs")))
	if inputs == 0 {
		inputs = 1
	}
	done := ran.Code == 0
	s.Set("records", count(records))
	s.Set("inputs", count(inputs))
	s.Set("processed", count(map[bool]int{true: 1}[done]))
	s.Set("failed", count(map[bool]int{false: 1}[done]))
	s.Set("outputs", strs([]string{c.OutDir}))
	problems := list(get(object(get(e, "validation")), "errors"))
	if len(problems) > 8 {
		problems = problems[:8]
	}
	if !done && len(problems) > 0 {
		failures := make([]pyjson.Value, len(problems))
		for i, problem := range problems {
			item := pyjson.NewObject()
			item.Set("item", c.Subtool)
			item.Set("error", record.PyStr(problem))
			failures[i] = item
		}
		s.Set("failures", failures)
	}
	if done {
		c.log(2, "%s: ok (%d objects)", c.Subtool, records)
		return r.finish("ok", exitOK)
	}
	c.log(2, "%s: failed (%d objects)", c.Subtool, records)
	return r.finish("failed", exitNothing)
}

func isExchange(subtool string) bool {
	for _, verb := range exchange {
		if verb == subtool {
			return true
		}
	}
	return false
}

// runner is what runs a sub-tool from its variables: nil for a name that is
// not one.
func runner(subtool string) func(*Config, *run) int {
	switch {
	case subtool == "build":
		return build
	case subtool == "timeline":
		return timelineRun
	case subtool == "verify":
		return verifyRun
	case subtool == "load":
		return load
	case isExchange(subtool):
		return exchangeRun
	}
	return nil
}

// batch runs one sub-tool from its variables. The one summary line goes to
// stdout and everything else to stderr.
func batch(subtool string, stdio IO) int {
	r := newRun(subtool, stdio)
	c, err := newConfig(subtool, stdio, subtool == "verify", subtool == "cti-pull")
	if err != nil {
		r.summary.Set("error", err.Error())
		fmt.Fprintf(stdio.Stderr, "%s %s: config error: %s\n", Tool, subtool, err)
		return r.finish("config_error", exitConfig)
	}
	return runner(subtool)(c, r)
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
		case runner(head) != nil:
			return batch(head, stdio)
		}
	}
	if len(argv) == 0 {
		usage(stdio.Stderr)
		r := newRun("", stdio)
		r.summary.Set("error", fmt.Sprintf("no sub-tool named (%s)", strings.Join(subtools, "|")))
		return r.finish("config_error", exitConfig)
	}
	// with arguments: the engine's own command, or the Python tool's
	switch head := argv[0]; {
	case head == "load":
		return commands.PassThrough(commands.LoaderModule, argv[1:], stdio.Stdout, stdio.Stderr)
	case isExchange(head):
		return commands.PassThrough(commands.ExchangeModule, argv, stdio.Stdout, stdio.Stderr)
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
