// Package helper finds and runs the programs the engine needs beside itself:
// the binaries of sibling modules that read what this module cannot. This
// module has no dependencies, so a SQLite file is read by a program of a
// module that has the driver, which prints what it holds one JSON object a
// line.
package helper

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// A Program is one helper: the binary's name, the environment variable that
// names another to run in its place, what it is, what needs it, and how it is
// built.
type Program struct {
	Name, Env   string
	What, Needs string
	Build       string
}

func executable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

// Path finds the program: the one its environment variable names, else the
// one beside this binary, else one on PATH.
func (p Program) Path() (string, error) {
	if env := os.Getenv(p.Env); env != "" {
		if executable(env) {
			return env, nil
		}
		return "", fmt.Errorf("%s=%q is not an executable file: build the reader with %s, "+
			"or unset %s to use the one beside this binary or on PATH", p.Env, env, p.Build, p.Env)
	}
	if self, err := os.Executable(); err == nil {
		if beside := filepath.Join(filepath.Dir(self), p.Name); executable(beside) {
			return beside, nil
		}
	}
	if found, err := exec.LookPath(p.Name); err == nil {
		return found, nil
	}
	return "", fmt.Errorf("%s (%s) not found: %s. Build it with %s, or set %s to an existing binary",
		p.Name, p.What, p.Needs, p.Build, p.Env)
}

// Objects runs the program and returns the JSON objects it prints, one a
// line. It fails when the program does, with what the program said.
func (p Program) Objects(args ...string) ([]*pyjson.Object, error) {
	bin, err := p.Path()
	if err != nil {
		return nil, err
	}
	ran := p.Name + " " + strings.Join(args, " ")
	var stderr bytes.Buffer
	cmd := exec.Command(bin, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", ran, err, strings.TrimSpace(stderr.String()))
	}
	objects := []*pyjson.Object{}
	for n, line := range bytes.Split(out, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		v, derr := pyjson.Decode(line)
		o, isObject := v.(*pyjson.Object)
		if derr != nil || !isObject {
			return nil, fmt.Errorf("%s: line %d is not a JSON object", ran, n+1)
		}
		objects = append(objects, o)
	}
	return objects, nil
}
