package contract

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// invoke runs the command with the given variables and returns how it
// exited, what it printed and what it logged.
func invoke(t *testing.T, env map[string]string, argv ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = Main(argv, IO{Env: func(k string) string { return env[k] }, Stdout: &out, Stderr: &errs})
	return code, out.String(), errs.String()
}

// summary reads the one summary line a sub-tool prints.
func summary(t *testing.T, stdout string) *pyjson.Object {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) != 1 {
		t.Fatalf("printed %d lines, want the one summary line:\n%s", len(lines), stdout)
	}
	v, err := pyjson.DecodeString(lines[0])
	if err != nil {
		t.Fatalf("the summary is not JSON: %v\n%s", err, lines[0])
	}
	return v.(*pyjson.Object)
}

func field(t *testing.T, s *pyjson.Object, key string) string {
	t.Helper()
	text, err := pyjson.Dumps(get(s, key))
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o666); err != nil {
		t.Fatal(err)
	}
}

const process = `{"car_object": "process", "car_action": "create", "source_artefact": "evtx_sysmon", "source_host": "H", ` +
	`"timestamp": "2020-01-01T00:00:0%dZ", "guid": "p-%d", "command_line": "a.exe", "pid": "4", "sid": "S-1-5-18"}` + "\n"

// tree writes a small built tree: three process rows, and an edge.
func tree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	rows := ""
	for i := 1; i <= 3; i++ {
		rows += fmt.Sprintf(process, i, i)
	}
	write(t, dir+"/src/car_process.jsonl", rows)
	write(t, dir+"/src/car_relationships.jsonl", `{"timestamp": "2020-01-01T00:00:01Z", "source_guid": "p-1", "target_guid": "p-2", "relationship": "created", "class": "declared", "confidence": "definitive"}`+"\n")
	return dir
}

func TestTheSummaryLineHasEveryFieldInOrder(t *testing.T) {
	code, out, errs := invoke(t, map[string]string{"BYAKUGAN_VERSION": "1.2.3", "BYAKUGAN_REF": "abc"})
	if code != exitConfig || !strings.HasPrefix(errs, "usage: byakugan ") {
		t.Fatalf("no sub-tool: exit %d, stderr %q", code, errs)
	}
	s := summary(t, out)
	want := "tool subtool version engine_ref status inputs processed skipped failed records outputs exit started duration_s error"
	if got := strings.Join(s.Keys(), " "); got != want {
		t.Errorf("the summary's fields are %q, want %q", got, want)
	}
	for key, value := range map[string]string{
		"tool": `"byakugan"`, "subtool": `""`, "version": `"1.2.3"`, "engine_ref": `"abc"`, "status": `"config_error"`, "exit": "2",
		"outputs": "[]", "error": `"no sub-tool named (build|timeline|verify|car-vocab|load|stix-export|stix-behaviour|cti-pull|cti-sightings)"`,
	} {
		if got := field(t, s, key); got != value {
			t.Errorf("%s = %s, want %s", key, got, value)
		}
	}
	if !strings.Contains(out, `"exit":2,"started":"20`) {
		t.Errorf("the summary is not written with nothing between its parts: %s", out)
	}
}

func TestVersionVocabularyAndContract(t *testing.T) {
	for _, arg := range []string{"--version", "version", "-version"} {
		if code, out, _ := invoke(t, map[string]string{"BYAKUGAN_VERSION": "1.2.3"}, arg); code != 0 || out != "byakugan 1.2.3 (unpinned)\n" {
			t.Errorf("%s: exit %d, %q", arg, code, out)
		}
	}
	if _, out, _ := invoke(t, nil, "--version"); out != "byakugan "+Version+" (unpinned)\n" {
		t.Errorf("with no version in the environment: %q", out)
	}
	code, out, _ := invoke(t, nil, "car-vocab")
	if code != 0 || !strings.HasPrefix(out, `{"authentication": ["error", "failure", "success"], "driver": [`) || strings.Count(out, "\n") != 1 {
		t.Errorf("car-vocab: exit %d, %.120q", code, out)
	}
	if code, _, errs := invoke(t, nil, "car-vocab", "extra"); code != exitConfig || !strings.HasPrefix(errs, "usage:") {
		t.Errorf("car-vocab with an argument: exit %d, %q", code, errs)
	}
	contract := t.TempDir() + "/contract.yml"
	write(t, contract, "tool: byakugan\n")
	if code, out, _ := invoke(t, map[string]string{contractEnv: contract}, "--print-contract"); code != 0 || out != "tool: byakugan\n" {
		t.Errorf("--print-contract: exit %d, %q", code, out)
	}
	code, _, errs := invoke(t, map[string]string{contractEnv: contract + ".absent"}, "print-contract")
	if want := "byakugan: no contract at " + contract + ".absent (No such file or directory); set BYAKUGAN_CONTRACT\n"; code != exitConfig || errs != want {
		t.Errorf("a contract that is not there: exit %d, %q, want %q", code, errs, want)
	}
}

func TestBadVariablesAndMountsAreConfigErrors(t *testing.T) {
	in := t.TempDir()
	file := in + "/a-file"
	write(t, file, "in the way")
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"a log level":      {map[string]string{"BYAKUGAN_BUILD_LOG_LEVEL": "Loud"}, "BYAKUGAN_BUILD_LOG_LEVEL: 'loud' is not one of error|warn|info|debug"},
		"a switch":         {map[string]string{"BYAKUGAN_BUILD_FORCE": " Maybe "}, "BYAKUGAN_BUILD_FORCE: 'maybe' is not a boolean (1/true/yes/on or 0/false/no/off)"},
		"a later switch":   {map[string]string{"BYAKUGAN_BUILD_DERIVE": "perhaps"}, "BYAKUGAN_BUILD_DERIVE: 'perhaps' is not a boolean (1/true/yes/on or 0/false/no/off)"},
		"no input":         {map[string]string{"BYAKUGAN_BUILD_INPUT_DIR": in + "/absent"}, "BYAKUGAN_BUILD_INPUT_DIR " + in + "/absent: not a readable directory"},
		"output is a file": {map[string]string{"BYAKUGAN_BUILD_OUT_DIR": file}, "BYAKUGAN_BUILD_OUT_DIR " + file + ": not writable: [Errno 17] File exists: '" + file + "'"},
		"output below one": {map[string]string{"BYAKUGAN_BUILD_OUT_DIR": file + "/below"}, "BYAKUGAN_BUILD_OUT_DIR " + file + "/below: not writable: [Errno 20] Not a directory: '" + file + "/below'"},
		"an argument":      {map[string]string{"BYAKUGAN_BUILD_ARGS": "--no-such-flag x"}, "engine exited 2 (rejected arguments: --batch " + in + " --out " + in + "/car --no-such-flag x)"},
	} {
		env := map[string]string{"BYAKUGAN_BUILD_INPUT_DIR": in, "BYAKUGAN_BUILD_OUT_DIR": in + "/car"}
		for k, v := range c.env {
			env[k] = v
		}
		code, out, _ := invoke(t, env, "build")
		s := summary(t, out)
		if got := field(t, s, "error"); code != exitConfig || field(t, s, "status") != `"config_error"` || got != fmt.Sprintf("%q", c.want) {
			t.Errorf("%s: exit %d, error %s, want %q", name, code, got, c.want)
		}
	}
}

func TestSwitchesReadAsPythonReadsThem(t *testing.T) {
	c := &Config{Prefix: "P", io: IO{Env: func(k string) string {
		return map[string]string{"P_A": " YES ", "P_B": "Off", "P_C": "on", "P_D": "0", "P_E": "2"}[k]
	}}}
	for suffix, want := range map[string]bool{"A": true, "B": false, "C": true, "D": false, "UNSET": false} {
		if got, err := c.boolean(suffix, "0"); err != nil || got != want {
			t.Errorf("%s = %v, %v", suffix, got, err)
		}
	}
	if on, err := c.boolean("UNSET", "1"); err != nil || !on {
		t.Errorf("an unset switch does not take its default: %v, %v", on, err)
	}
	if _, err := c.boolean("E", "0"); err == nil {
		t.Error("2 was read as a switch")
	}
}

func TestVerifyFromItsVariables(t *testing.T) {
	dir := tree(t)
	out := t.TempDir()
	code, printed, logged := invoke(t, map[string]string{"BYAKUGAN_VERIFY_INPUT_DIR": dir, "BYAKUGAN_VERIFY_OUT_DIR": out}, "verify")
	s := summary(t, printed)
	if code != exitOK || field(t, s, "status") != `"ok"` || field(t, s, "records") != "3" || field(t, s, "inputs") != "1" {
		t.Fatalf("exit %d: %s\n%s", code, printed, logged)
	}
	report, err := os.ReadFile(out + "/verify.txt")
	if err != nil || !strings.Contains(logged, string(report)) || !strings.Contains(string(report), "CAR run-through passed") {
		t.Errorf("the report is not in verify.txt and on stderr alike: %v", err)
	}
	if !strings.HasSuffix(logged, "byakugan verify: 1 source(s), 3 rows: "+strings.Trim(field(t, get(s, "engine").(*pyjson.Object), "passed"), `"`)+" passed, 0 failed, 12 not exercised\n") {
		t.Errorf("the last log line is %q", logged[strings.LastIndex(strings.TrimSpace(logged), "\n")+1:])
	}

	write(t, dir+"/src/car_process.jsonl", `{"car_action": "exploded", "source_artefact": "x", "pid": "four"}`+"\n")
	code, printed, _ = invoke(t, map[string]string{"BYAKUGAN_VERIFY_INPUT_DIR": dir, "BYAKUGAN_VERIFY_OUT_DIR": out, "BYAKUGAN_VERIFY_LOG_LEVEL": "error"}, "verify")
	s = summary(t, printed)
	failures, _ := get(s, "failures").([]pyjson.Value)
	if code != exitNothing || field(t, s, "status") != `"failed"` || len(failures) < 2 || field(t, s, "failed") != fmt.Sprint(len(failures)) {
		t.Errorf("a failed gate: exit %d, %s", code, printed)
	}

	code, printed, logged = invoke(t, map[string]string{"BYAKUGAN_VERIFY_INPUT_DIR": t.TempDir(), "BYAKUGAN_VERIFY_OUT_DIR": out}, "verify")
	if s = summary(t, printed); code != exitNothing || field(t, s, "status") != `"nothing"` || !strings.Contains(logged, "no materialised CAR under") {
		t.Errorf("no tree: exit %d, %s, %q", code, printed, logged)
	}
}

// The run-through is a gate, and its report is on stderr: with no output
// directory named, a default one that is not there, that is a file, or that
// cannot be written under is not an error. It reports on stderr only, lists
// no outputs, and never makes the directory.
func TestVerifyRunsWithoutAWritableOutputDir(t *testing.T) {
	dir, root := tree(t), t.TempDir()
	env := map[string]string{"BYAKUGAN_VERIFY_INPUT_DIR": dir}
	mounted := defaultOutDir
	t.Cleanup(func() { defaultOutDir = mounted })

	file := root + "/output-file"
	write(t, file, "")
	readOnly := root + "/ro-output"
	if err := os.Mkdir(readOnly, 0o555); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{"absent": root + "/no-such-output", "a file": file}
	if os.Geteuid() != 0 { // root writes where the mode says it may not
		cases["read-only"] = readOnly
	}
	for name, out := range cases {
		defaultOutDir = out
		code, printed, logged := invoke(t, env, "verify")
		s := summary(t, printed)
		if code != exitOK || field(t, s, "status") != `"ok"` || field(t, s, "outputs") != "[]" {
			t.Errorf("%s: exit %d, %s", name, code, printed)
		}
		if !strings.Contains(logged, "CAR run-through passed") || !strings.Contains(logged, "report on stderr only") {
			t.Errorf("%s: the report is not on stderr, or it does not say so: %q", name, logged)
		}
		if _, err := os.Stat(out + "/verify.txt"); err == nil {
			t.Errorf("%s: a report was written under the default directory", name)
		}
	}
	if _, err := os.Stat(root + "/no-such-output"); err == nil {
		t.Error("the default directory was made")
	}
	// one that is named is the operator's intent: it has to be usable
	env["BYAKUGAN_VERIFY_OUT_DIR"] = file + "/out"
	if code, printed, _ := invoke(t, env, "verify"); code != exitConfig || !strings.Contains(printed, "BYAKUGAN_VERIFY_OUT_DIR") {
		t.Errorf("a named directory that cannot be made: exit %d, %s", code, printed)
	}
}

func TestTimelineFromItsVariables(t *testing.T) {
	dir, out := tree(t), t.TempDir()
	env := map[string]string{"BYAKUGAN_TIMELINE_INPUT_DIR": dir, "BYAKUGAN_TIMELINE_OUT_DIR": out, "BYAKUGAN_TIMELINE_LOG_LEVEL": "debug"}
	code, printed, logged := invoke(t, env, "timeline")
	s := summary(t, printed)
	if code != exitOK || field(t, s, "records") != "4" || field(t, s, "processed") != "1" || field(t, s, "outputs") != fmt.Sprintf("[%q]", out) {
		t.Fatalf("exit %d: %s\n%s", code, printed, logged)
	}
	want := "byakugan timeline: engine argv: " + dir + " --out " + out + "/timeline.jsonl\nbyakugan timeline: timeline " + out + "/timeline.jsonl: 4 entries\n"
	if logged != want {
		t.Errorf("logged %q, want %q", logged, want)
	}
	code, printed, logged = invoke(t, env, "timeline")
	if s = summary(t, printed); code != exitOK || field(t, s, "skipped") != "1" || !strings.Contains(logged, "(output exists: ") {
		t.Errorf("a timeline that is there already: exit %d, %s", code, printed)
	}
	env["BYAKUGAN_TIMELINE_FORCE"], env["BYAKUGAN_TIMELINE_ARGS"], env["BYAKUGAN_TIMELINE_HOST"] = "1", "--edges-only", "nobody"
	code, printed, _ = invoke(t, env, "timeline")
	if s = summary(t, printed); code != exitNothing || field(t, s, "status") != `"nothing"` || field(t, s, "records") != "0" {
		t.Errorf("a timeline with no entries: exit %d, %s", code, printed)
	}
	env["BYAKUGAN_TIMELINE_AFTER"] = "soon"
	code, printed, _ = invoke(t, env, "timeline")
	if s = summary(t, printed); code != exitConfig || field(t, s, "error") != `"--after: not an ISO-8601 timestamp: 'soon'"` {
		t.Errorf("a bad bound: exit %d, %s", code, printed)
	}
	code, printed, _ = invoke(t, map[string]string{"BYAKUGAN_TIMELINE_INPUT_DIR": t.TempDir(), "BYAKUGAN_TIMELINE_OUT_DIR": out + "/new"}, "timeline")
	if s = summary(t, printed); code != exitNothing || !strings.HasPrefix(field(t, s, "error"), `"no materialised CAR under '`) {
		t.Errorf("no tree: exit %d, %s", code, printed)
	}
}

// A sub-tool followed by arguments is the engine's own command: its own
// output, its own exit code, and nothing of the contract's.
func TestASubtoolWithArgumentsIsTheEnginesOwnCommand(t *testing.T) {
	dir := tree(t)
	code, out, errs := invoke(t, nil, "timeline", dir+"/src", "--out", dir+"/t.jsonl")
	if code != 0 || !strings.HasPrefix(out, `{"car_dir": "`+dir+`/src", "timeline": "`+dir+`/t.jsonl", "entries": 4, "objects": 3, "relationships": 1, `) || errs != "" {
		t.Errorf("timeline: exit %d, %q, %q", code, out, errs)
	}
	absent := dir + "/absent"
	if code, out, errs := invoke(t, nil, "timeline", absent); code != 1 || out != "" || !strings.HasPrefix(errs, "no materialised CAR under '"+absent+"'") || strings.Count(errs, "\n") != 1 {
		t.Errorf("a timeline of no tree: exit %d, %q, %q", code, out, errs)
	}
	if code, out, _ := invoke(t, nil, "verify", dir+"/src"); code != 0 || !strings.Contains(out, "CAR run-through passed") {
		t.Errorf("verify: exit %d, %q", code, out)
	}
	if code, _, errs := invoke(t, nil, "verify", absent); code != 2 || !strings.HasPrefix(errs, "no materialised CAR under "+absent) {
		t.Errorf("verify of no tree: exit %d, %q", code, errs)
	}
	for _, argv := range [][]string{{"build", "--batch", dir + "/none"}, {"--batch", dir + "/none"}} {
		if code, out, errs := invoke(t, nil, argv...); code != 1 || out != "[]\n" || errs != "" {
			t.Errorf("%v: exit %d, %q, %q", argv, code, out, errs)
		}
	}
	for argv, want := range map[string]int{"--help": 0, "build --help": 0, "timeline -h": 0, "verify --help": 0, "nonsense": 2, "build --in x": 2, "timeline a b": 2, "--no-such-flag": 2} {
		if code, out, errs := invoke(t, nil, strings.Fields(argv)...); code != want || out != "" || errs == "" {
			t.Errorf("%s: exit %d (want %d), stdout %q, stderr %q", argv, code, want, out, errs)
		}
	}
}

// What a command stopped on is logged once, in the contract's words.
func TestAStoppedEngineIsLoggedOnce(t *testing.T) {
	out := t.TempDir()
	code, printed, logged := invoke(t, map[string]string{"BYAKUGAN_TIMELINE_INPUT_DIR": t.TempDir(), "BYAKUGAN_TIMELINE_OUT_DIR": out}, "timeline")
	s := summary(t, printed)
	if code != exitNothing || strings.Count(logged, "no materialised CAR") != 1 || !strings.HasPrefix(logged, "byakugan timeline: engine: no materialised CAR under '") {
		t.Errorf("exit %d, %s, logged %q", code, field(t, s, "error"), logged)
	}
	code, _, logged = invoke(t, map[string]string{"BYAKUGAN_TIMELINE_INPUT_DIR": t.TempDir(), "BYAKUGAN_TIMELINE_OUT_DIR": out, "BYAKUGAN_TIMELINE_ARGS": "--no-such-flag"}, "timeline")
	if code != exitConfig || !strings.Contains(logged, "flag provided but not defined: -no-such-flag") || !strings.Contains(logged, "byakugan timeline: engine: engine exited 2 (rejected arguments: ") {
		t.Errorf("a refused argument: exit %d, logged %q", code, logged)
	}
}

func TestBuildFromItsVariablesWithNothingToBuild(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()+"/car"
	code, printed, logged := invoke(t, map[string]string{"BYAKUGAN_BUILD_INPUT_DIR": in, "BYAKUGAN_BUILD_OUT_DIR": out}, "build")
	s := summary(t, printed)
	if code != exitNothing || field(t, s, "status") != `"nothing"` || field(t, s, "engine") != "[]" || field(t, s, "outputs") != fmt.Sprintf("[%q]", out) {
		t.Errorf("exit %d: %s", code, printed)
	}
	if logged != "byakugan build: 0 sources: 0 processed, 0 skipped, 0 failed\n" {
		t.Errorf("logged %q", logged)
	}
	if _, err := os.Stat(out); err != nil {
		t.Errorf("the output directory was not made: %v", err)
	}
}

// python stands in for the interpreter: a script that notes how it was
// started in a file, says what the test tells it to on stdout and stderr, and
// exits as told. started returns the note.
func python(t *testing.T, stdout, stderr string, exit int) (started func() string) {
	t.Helper()
	dir := t.TempDir()
	note := dir + "/started"
	write(t, dir+"/stdout", stdout)
	write(t, dir+"/stderr", stderr)
	write(t, dir+"/python", fmt.Sprintf("#!/bin/sh\necho \"$*\" >> %[1]s/started\n"+
		"echo \"key=$BYAKUGAN_LOAD_ES_API_KEY password=$BYAKUGAN_LOAD_ES_PASSWORD\" >> %[1]s/started\n"+
		"cat %[1]s/stdout\ncat %[1]s/stderr >&2\nexit %[2]d\n", dir, exit))
	if err := os.Chmod(dir+"/python", 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BYAKUGAN_PYTHON", dir+"/python")
	return func() string {
		text, err := os.ReadFile(note)
		if err != nil {
			t.Fatalf("the interpreter was not started: %v", err)
		}
		return string(text)
	}
}

func TestLoadFromItsVariables(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	env := map[string]string{"BYAKUGAN_LOAD_INPUT_DIR": in, "BYAKUGAN_LOAD_OUT_DIR": out, "BYAKUGAN_LOAD_NAMESPACE": "Case 7!"}
	started := python(t, `{"status": "ok", "mode": "bundle", "records": 12, "processed": 2, "skipped": 0, "failed": 0, "sources": ["a", "b"]}`+"\n", "the loader's report\n", 0)
	code, printed, logged := invoke(t, env, "load")
	s := summary(t, printed)
	if want := "-m elastic.loader.load " + in + " --out " + out + " --namespace case-7-\nkey= password=\n"; started() != want {
		t.Errorf("the loader was started as %q, want %q", started(), want)
	}
	for key, want := range map[string]string{"status": `"ok"`, "exit": "0", "records": "12", "processed": "2", "inputs": "2", "outputs": fmt.Sprintf("[%q]", out+"/elastic")} {
		if got := field(t, s, key); got != want {
			t.Errorf("%s = %s, want %s", key, got, want)
		}
	}
	if code != exitOK || logged != "the loader's report\nbyakugan load: 2 source(s), 12 record(s): bundle mode, status ok\n" {
		t.Errorf("exit %d, logged %q", code, logged)
	}
}

// The two secrets reach the loader by its environment, and are neither on
// its command line nor in the log.
func TestLoadPushesWithItsSecretsOffTheCommandLine(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	env := map[string]string{
		"BYAKUGAN_LOAD_INPUT_DIR": in, "BYAKUGAN_LOAD_OUT_DIR": out, "BYAKUGAN_LOAD_FORCE": "1", "BYAKUGAN_LOAD_LOG_LEVEL": "debug",
		"BYAKUGAN_LOAD_ES_URL": "https://es:9200", "BYAKUGAN_LOAD_ES_API_KEY": "s3cret-key", "BYAKUGAN_LOAD_ES_USER": "elastic",
		"BYAKUGAN_LOAD_ES_PASSWORD": "s3cret-pw", "BYAKUGAN_LOAD_ES_PASSWORD_FILE": "/run/pw", "BYAKUGAN_LOAD_ES_CA_FILE": "/my/ca.crt",
		"BYAKUGAN_LOAD_KIBANA_URL": "https://kb:5601", "BYAKUGAN_LOAD_SETUP": "yes", "BYAKUGAN_LOAD_ARGS": "--extra  flag",
	}
	started := python(t, `{"status": "partial", "mode": "push", "records": 5, "processed": 1, "failed": 2, "sources": ["a"], `+
		`"streams": {"logs-car.file-default": {"failed": 2, "errors": ["HTTP 429", "HTTP 503"]}, `+
		`"logs-car.process-default": {"failed": 0, "verified": false}, "logs-car.rel-default": {"failed": 0, "verified": true}}}`+"\n", "", 0)
	code, printed, logged := invoke(t, env, "load")
	s := summary(t, printed)
	want := "-m elastic.loader.load " + in + " --out " + out + " --namespace default --force --es-url https://es:9200 --es-user elastic " +
		"--es-password-file /run/pw --es-ca-file /my/ca.crt --kibana-url https://kb:5601 --setup --extra flag\nkey=s3cret-key password=s3cret-pw\n"
	if started() != want {
		t.Errorf("the loader was started as %q, want %q", started(), want)
	}
	if strings.Contains(logged+printed, "s3cret") || !strings.Contains(logged, "byakugan load: engine argv: "+in+" --out ") {
		t.Errorf("the log or the summary holds a secret, or no argv: %q", logged)
	}
	failures := `[{"item": "logs-car.file-default", "error": "HTTP 429; HTTP 503"}, {"item": "logs-car.process-default", "error": "verification shortfall"}]`
	if code != exitPartial || field(t, s, "status") != `"partial"` || field(t, s, "failed") != "2" || field(t, s, "failures") != failures {
		t.Errorf("exit %d, failures %s", code, field(t, s, "failures"))
	}
}

func TestLoadThatDoesNotLoad(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	env := func(more ...string) map[string]string {
		e := map[string]string{"BYAKUGAN_LOAD_INPUT_DIR": in, "BYAKUGAN_LOAD_OUT_DIR": out}
		for i := 0; i < len(more); i += 2 {
			e[more[i]] = more[i+1]
		}
		return e
	}
	python(t, "", "reading\nno materialised CAR under '"+in+"'\n", 1)
	code, printed, logged := invoke(t, env(), "load")
	if s := summary(t, printed); code != exitNothing || field(t, s, "status") != `"nothing"` || logged != "reading\nbyakugan load: nothing to load under "+in+"\n" {
		t.Errorf("no tree: exit %d, %s, logged %q", code, printed, logged)
	}
	python(t, "", "Traceback (most recent call last):\nValueError: broken\n", 1)
	code, printed, logged = invoke(t, env(), "load")
	if s := summary(t, printed); code != exitConfig || field(t, s, "error") != `"ValueError: broken"` || !strings.HasSuffix(logged, "byakugan load: engine: ValueError: broken\n") {
		t.Errorf("a loader that broke: exit %d, %s, logged %q", code, printed, logged)
	}
	python(t, "", "usage: load\nload: error: unrecognized arguments: --nope\n", 2)
	code, printed, logged = invoke(t, env("BYAKUGAN_LOAD_ARGS", "--nope"), "load")
	s := summary(t, printed)
	if want := `"engine exited 2 (rejected arguments: ` + in + ` --out ` + out + ` --namespace default --nope)"`; code != exitConfig || field(t, s, "error") != want {
		t.Errorf("a refused argument: exit %d, error %s, want %s", code, field(t, s, "error"), want)
	}
	if !strings.Contains(logged, "load: error: unrecognized arguments: --nope\n") {
		t.Errorf("what the loader said of its arguments is lost: %q", logged)
	}
	python(t, `{"status": "failed", "records": 0, "failed": 1, "sources": ["a"]}`, "", 0)
	if code, printed, _ = invoke(t, env(), "load"); code != exitNothing || field(t, summary(t, printed), "status") != `"failed"` {
		t.Errorf("a failed load: exit %d, %s", code, printed)
	}
	started := python(t, "{}", "", 0)
	for name, want := range map[string]string{"+++": `"BYAKUGAN_LOAD_NAMESPACE: '+++' has no usable slug"`, "_x": `"BYAKUGAN_LOAD_NAMESPACE: '_x' has no usable slug"`} {
		code, printed, _ = invoke(t, env("BYAKUGAN_LOAD_NAMESPACE", name), "load")
		if s := summary(t, printed); code != exitConfig || field(t, s, "error") != want {
			t.Errorf("namespace %q: exit %d, %s", name, code, printed)
		}
	}
	code, printed, _ = invoke(t, env("BYAKUGAN_LOAD_ES_URL", "http://es", "BYAKUGAN_LOAD_SETUP", "perhaps"), "load")
	if s := summary(t, printed); code != exitConfig || !strings.Contains(field(t, s, "error"), "BYAKUGAN_LOAD_SETUP") {
		t.Errorf("a bad switch: exit %d, %s", code, printed)
	}
	if _, err := os.Stat(os.Getenv("BYAKUGAN_PYTHON") + "/../started"); err == nil {
		t.Errorf("the loader was started on a config error: %q", started())
	}
	t.Setenv("BYAKUGAN_PYTHON", in+"/no-python")
	code, printed, _ = invoke(t, env(), "load")
	if s := summary(t, printed); code != exitConfig || !strings.Contains(field(t, s, "error"), "could not be started") {
		t.Errorf("with no interpreter: exit %d, %s", code, printed)
	}
}

func TestExchangeVerbsFromTheirVariables(t *testing.T) {
	in, out, bundles := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, in+"/b/hits.jsonl", "")
	write(t, in+"/a.jsonl", "")
	write(t, bundles+"/src1/stix_bundle.json", "{}")
	write(t, bundles+"/src1/other.json", "{}")
	for verb, c := range map[string]struct {
		env  map[string]string
		argv string
	}{
		"stix-export": {map[string]string{"BUNDLES_DIR": bundles, "RULES_DIR": "/my/rules", "CASE": "C-7", "TLP": "amber", "CONFIG": "/c.yml", "PUSH": "on", "ARGS": "--x"},
			"--hits " + in + "/a.jsonl --hits " + in + "/b/hits.jsonl --bundle " + bundles + "/src1/stix_bundle.json --rules-dir /my/rules --case C-7 --tlp amber --config /c.yml --push --out " + out + "/bundle.json --compact --x"},
		"stix-behaviour": {map[string]string{"DETECTIONS_DIR": "/det", "CASE": "C-7", "TLP": "green", "PRODUCER": "me", "ATTACK_INDEX": "/idx.json"},
			"--car " + in + " --detections /det --case C-7 --tlp green --producer me --attack-index /idx.json --out " + out + "/behaviour-sightings.json --compact"},
		"cti-pull": {map[string]string{"INPUT_DIR": in + "/absent", "SINCE": "2026-01-01", "INDEX": "i", "FROM_BUNDLE": "/b.json", "BUNDLE_OUT": "/o.json", "CONFIG": "/c.yml", "PAGE_SIZE": "50", "MAX_PAGES": "3"},
			"--since 2026-01-01 --index i --from-bundle /b.json --bundle-out /o.json --config /c.yml --page-size 50 --max-pages 3 --out " + out + "/cti-bulk.ndjson --compact"},
		"cti-sightings": {map[string]string{"CASE": "C-7"},
			"--alerts " + in + "/a.jsonl --alerts " + in + "/b/hits.jsonl --case C-7 --out " + out + "/sightings.json --compact"},
	} {
		prefix := "BYAKUGAN_" + strings.ReplaceAll(strings.ToUpper(verb), "-", "_") + "_"
		env := map[string]string{prefix + "INPUT_DIR": in, prefix + "OUT_DIR": out}
		for k, v := range c.env {
			env[prefix+k] = v
		}
		started := python(t, `{"ok": true, "summary": {"objects": 9}, "inputs": ["x", "y", "z"]}`+"\n", "the exchange's own summary\n", 0)
		code, printed, logged := invoke(t, env, verb)
		s := summary(t, printed)
		if want := "-m SSOT.utils.stix_export.exchange " + verb + " " + c.argv + "\n"; !strings.HasPrefix(started(), want) {
			t.Errorf("%s was started as %q, want %q", verb, started(), want)
		}
		if code != exitOK || field(t, s, "records") != "9" || field(t, s, "inputs") != "3" || field(t, s, "processed") != "1" || field(t, s, "outputs") != fmt.Sprintf("[%q]", out) {
			t.Errorf("%s: exit %d, %s", verb, code, printed)
		}
		if want := "the exchange's own summary\nbyakugan " + verb + ": " + verb + ": ok (9 objects)\n"; logged != want {
			t.Errorf("%s logged %q, want %q", verb, logged, want)
		}
	}
}

func TestExchangeThatRefuses(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	env := map[string]string{"BYAKUGAN_CTI_SIGHTINGS_INPUT_DIR": in, "BYAKUGAN_CTI_SIGHTINGS_OUT_DIR": out}
	problems := make([]string, 10)
	for i := range problems {
		problems[i] = fmt.Sprintf(`"problem %d"`, i)
	}
	python(t, `{"ok": false, "pull": {"indicators": 4}, "validation": {"errors": [`+strings.Join(problems, ", ")+`]}}`, "", 1)
	code, printed, _ := invoke(t, env, "cti-sightings")
	s := summary(t, printed)
	failures, _ := get(s, "failures").([]pyjson.Value)
	if code != exitNothing || field(t, s, "status") != `"failed"` || field(t, s, "records") != "4" || field(t, s, "inputs") != "1" || field(t, s, "failed") != "1" || len(failures) != 8 {
		t.Errorf("a refusal: exit %d, %s", code, printed)
	}
	if got := field(t, s, "failures"); !strings.HasPrefix(got, `[{"item": "cti-sightings", "error": "problem 0"}, `) {
		t.Errorf("failures = %s", got)
	}
	python(t, "", "cti-sightings: no OPENCTI endpoint\n", 2)
	code, printed, logged := invoke(t, env, "cti-sightings")
	s = summary(t, printed)
	if want := `"engine exited 2 (rejected arguments: cti-sightings --out ` + out + `/sightings.json --compact)"`; code != exitConfig || field(t, s, "error") != want || field(t, s, "engine") != "{}" {
		t.Errorf("a config-shaped exit: exit %d, %s", code, printed)
	}
	if !strings.HasPrefix(logged, "cti-sightings: no OPENCTI endpoint\n") {
		t.Errorf("what the exchange said is lost: %q", logged)
	}
	for name, c := range map[string]struct{ verb, key, value, want string }{
		"no detections": {"stix-behaviour", "BYAKUGAN_STIX_BEHAVIOUR_CASE", "C", `"BYAKUGAN_STIX_BEHAVIOUR_DETECTIONS_DIR and BYAKUGAN_STIX_BEHAVIOUR_CASE are required"`},
		"no bundles":    {"stix-export", "BYAKUGAN_STIX_EXPORT_BUNDLES_DIR", in + "/absent", `"BYAKUGAN_STIX_EXPORT_BUNDLES_DIR ` + in + `/absent: not a readable directory"`},
		"a bad switch":  {"stix-export", "BYAKUGAN_STIX_EXPORT_PUSH", "maybe", `"BYAKUGAN_STIX_EXPORT_PUSH: 'maybe' is not a boolean (1/true/yes/on or 0/false/no/off)"`},
	} {
		prefix := "BYAKUGAN_" + strings.ReplaceAll(strings.ToUpper(c.verb), "-", "_") + "_"
		code, printed, _ := invoke(t, map[string]string{prefix + "INPUT_DIR": in, prefix + "OUT_DIR": out, c.key: c.value}, c.verb)
		if s := summary(t, printed); code != exitConfig || field(t, s, "error") != c.want {
			t.Errorf("%s: exit %d, error %s, want %s", name, code, field(t, s, "error"), c.want)
		}
	}
}

// A Python sub-tool followed by arguments is the tool's own command line,
// with this command's streams and the tool's exit code.
func TestPythonSubtoolsWithArgumentsAreTheToolsOwn(t *testing.T) {
	for argv, want := range map[string]string{
		"load dir --force":            "-m elastic.loader.load dir --force\n",
		"cti-pull --since x":          "-m SSOT.utils.stix_export.exchange cti-pull --since x\n",
		"stix-export --hits h --push": "-m SSOT.utils.stix_export.exchange stix-export --hits h --push\n",
	} {
		started := python(t, "its own output\n", "its own log\n", 3)
		code, out, errs := invoke(t, nil, strings.Fields(argv)...)
		if code != 3 || out != "its own output\n" || errs != "its own log\n" || !strings.HasPrefix(started(), want) {
			t.Errorf("%s: exit %d, %q, %q, started as %q", argv, code, out, errs, started())
		}
	}
	t.Setenv("BYAKUGAN_PYTHON", t.TempDir()+"/no-python")
	if code, out, errs := invoke(t, nil, "load", "dir"); code != exitConfig || out != "" || !strings.Contains(errs, "could not be started") {
		t.Errorf("with no interpreter: exit %d, %q, %q", code, out, errs)
	}
}

// A timeline from Elasticsearch takes its entries from the loader's reader,
// and is then the same timeline: filtered, ordered and written here.
func TestTimelineFromElasticsearch(t *testing.T) {
	out := t.TempDir()
	entries := `{"timestamp": "2020-01-01T00:00:02Z", "kind": "object", "object": "process", "source_host": "H", "guid": "p-2"}` + "\n" +
		`{"timestamp": "2020-01-01T00:00:01Z", "kind": "relationship", "relationship": "created", "source_host": "H"}` + "\n" +
		`{"timestamp": "2020-01-01T00:00:01Z", "kind": "object", "object": "process", "source_host": "H", "guid": "p-1"}` + "\n"
	started := python(t, entries, "", 0)
	env := map[string]string{"BYAKUGAN_TIMELINE_INPUT_DIR": t.TempDir(), "BYAKUGAN_TIMELINE_OUT_DIR": out,
		"BYAKUGAN_TIMELINE_ARGS": "--elastic http://es:9200 --namespace case-7 --es-api-key k --objects-only"}
	code, printed, logged := invoke(t, env, "timeline")
	s := summary(t, printed)
	if code != exitOK || field(t, s, "records") != "2" || logged != "byakugan timeline: timeline "+out+"/timeline.jsonl: 2 entries\n" {
		t.Fatalf("exit %d, %s, logged %q", code, printed, logged)
	}
	// the reader's own flags are passed on in name order, which is nothing to it
	if want := "-m elastic.loader.entries --elastic http://es:9200 --es-api-key k --namespace case-7\n"; !strings.HasPrefix(started(), want) {
		t.Errorf("the reader was started as %q, want %q", started(), want)
	}
	written, err := os.ReadFile(out + "/timeline.jsonl")
	if err != nil || strings.Count(string(written), "\n") != 2 || !strings.HasPrefix(string(written), `{"timestamp": "2020-01-01T00:00:01Z", "kind": "object"`) {
		t.Errorf("the timeline is %q (%v)", written, err)
	}

	python(t, entries[:40], "--elastic http://es:9200: <urlopen error [Errno 111] Connection refused>\n", 1)
	env["BYAKUGAN_TIMELINE_FORCE"] = "1"
	code, printed, logged = invoke(t, env, "timeline")
	s = summary(t, printed)
	want := "--elastic http://es:9200: <urlopen error [Errno 111] Connection refused>"
	if code != exitConfig || field(t, s, "error") != fmt.Sprintf("%q", want) || logged != "byakugan timeline: engine: "+want+"\n" {
		t.Errorf("a reader that could not connect: exit %d, %s, logged %q", code, printed, logged)
	}
	// by itself the command says the same, once, and exits 1
	if code, printed, logged = invoke(t, nil, "timeline", out, "--elastic", "http://es:9200"); code != 1 || printed != "" || logged != want+"\n" {
		t.Errorf("as its own command: exit %d, %q, %q", code, printed, logged)
	}
}
