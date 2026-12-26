package pipeline

import (
	"bytes"
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/anamnesis"
	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/kinds"
	"github.com/Get-Sybers/Byakugan/go/internal/oddvalue"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
	"github.com/Get-Sybers/Byakugan/go/internal/timeline"
	"github.com/Get-Sybers/Byakugan/go/internal/verify"
)

// Evidence can be made by whoever is being looked for. So whatever a record says,
//
//   - it does not stop the build, and with it every other record of the source;
//   - what is written can be read, and holds only what the model has, as it has it;
//   - building the same file again gives the same tree.

// FuzzBuild builds a source out of whatever a file holds, by the maps that its name
// routes it to.
func FuzzBuild(f *testing.F) {
	files := validFiles(f)
	for _, file := range files {
		for _, record := range file.records {
			f.Add(file.name, []byte(record+"\n"))
		}
	}
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		i := slices.IndexFunc(files, func(file validFile) bool { return file.name == name })
		if i < 0 { // a name made up has no maps: any other will do
			h := fnv.New32a()
			_, _ = h.Write([]byte(name))
			i = int(h.Sum32() % uint32(len(files)))
		}
		buildTwice(t, files[i].name, data)
	})
}

// FuzzOddValue builds a valid source of which one value, anywhere in one record, is
// another. Random bytes are hardly ever a record; these always are.
func FuzzOddValue(f *testing.F) {
	files := validFiles(f)
	for i, odd := range oddvalue.Seeds {
		f.Add(uint16(i*len(files)/len(oddvalue.Seeds)), uint16(i), uint16(i*3), odd)
	}
	f.Fuzz(func(t *testing.T, whichFile, whichRecord, whichValue uint16, odd string) {
		file := files[int(whichFile)%len(files)]
		record := decoded(t, file.records[int(whichRecord)%len(file.records)])
		changed := withOddValue(t, record, int(whichValue), oddvalue.Read(odd))
		buildTwice(t, file.name, []byte(changed+"\n"+strings.Join(file.records, "\n")+"\n"))
	})
}

// FuzzMemoryImage builds a memory image of which one value of one row is another. Its
// rows are finished CAR, which no map has been over (testdata/memory.jsonl).
func FuzzMemoryImage(f *testing.F) {
	lines := validLines(f, "testdata/memory.jsonl")
	for i, odd := range oddvalue.Seeds {
		f.Add(uint16(i), uint16(i*3), odd)
	}
	f.Fuzz(func(t *testing.T, whichRow, whichValue uint16, odd string) {
		var trees [2]string
		for i := range trees {
			rows := make([]*pyjson.Object, len(lines))
			for n, line := range lines {
				rows[n] = decoded(t, line)
			}
			oddvalue.Put(get(rows[int(whichRow)%len(rows)], "row"), int(whichValue), oddvalue.Read(odd))
			events, err := anamnesis.Events(rows, "IMG-7")
			if err != nil {
				t.Fatalf("a row stops the build: %v", err)
			}
			trees[i] = t.TempDir()
			if _, err := tree("car.db", trees[i], events, nil, Options{Derive: true}); err != nil {
				t.Fatalf("a row stops the build: %v", err)
			}
		}
		if err := checkTree(trees[0], false); err != nil {
			t.Fatal(err)
		}
		sameFiles(t, trees[0], trees[1])
	})
}

// validFile is a file with one record for each thing that the maps of its name make
// of one (testdata/records.jsonl).
type validFile struct {
	name    string
	records []string
}

func validFiles(f *testing.F) (files []validFile) {
	f.Helper()
	for _, line := range validLines(f, "testdata/records.jsonl") {
		entry := decoded(f, line)
		record, err := pyjson.Dumps(get(entry, "record"))
		if err != nil {
			f.Fatal(err)
		}
		if name := text(entry, "file"); len(files) == 0 || files[len(files)-1].name != name {
			files = append(files, validFile{name: name})
		}
		last := &files[len(files)-1]
		last.records = append(last.records, record)
	}
	return files
}

func validLines(f *testing.F, path string) []string {
	f.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func decoded(t testing.TB, s string) *pyjson.Object {
	t.Helper()
	v, err := pyjson.DecodeString(s)
	o, ok := v.(*pyjson.Object)
	if err != nil || !ok {
		t.Fatalf("%s: %v", s, err)
	}
	return o
}

// withOddValue is a record of which one value is another. The payload of an event is
// JSON in a text, and its values are among those that can be.
func withOddValue(t *testing.T, record *pyjson.Object, n int, odd pyjson.Value) string {
	t.Helper()
	whole := pyjson.NewObject()
	whole.Set("record", record)
	inside, has := get(record, "Payload").(string)
	if has {
		whole.Set("payload", decoded(t, inside))
	}
	oddvalue.Put(whole, n, odd)
	changed, ok := get(whole, "record").(*pyjson.Object)
	if !ok {
		return dumps(t, record) // the record itself, in the place of which nothing else is one
	}
	if payload := get(whole, "payload"); has && dumps(t, payload) != inside {
		changed.Set("Payload", dumps(t, payload))
	}
	return dumps(t, changed)
}

// buildTwice builds a source of one file, checks its tree, and builds it again.
func buildTwice(t *testing.T, name string, data []byte) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, name)
	if err := os.WriteFile(source, data, 0o600); err != nil {
		t.Fatal(err)
	}
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	if _, err := ProcessFile(source, first, Options{Derive: true}); err != nil {
		t.Fatalf("the file stops the build: %v", err)
	}
	if err := checkTree(first, true); err != nil {
		t.Fatal(err)
	}
	if _, err := ProcessFile(source, second, Options{Derive: true}); err != nil {
		t.Fatalf("the second build of the same file: %v", err)
	}
	sameFiles(t, first, second)
}

// checkTree reads a tree back, as the timeline and the check of a build do too: every
// row has each value of the kind and in the form of its column already, and, when maps
// made it, does what its object can do.
func checkTree(dir string, mapped bool) error {
	if _, err := timeline.Build(dir, timeline.Options{}); err != nil {
		return fmt.Errorf("the timeline: %w", err)
	}
	if _, err := verify.Run(dir); err != nil {
		return fmt.Errorf("the check of the build: %w", err)
	}
	model, err := carmodel.Load()
	if err != nil {
		return err
	}
	for _, object := range model.Objects() {
		file := "car_" + object.Name + ".jsonl"
		data, err := os.ReadFile(filepath.Join(dir, file))
		if errors.Is(err, os.ErrNotExist) {
			continue // it has no rows
		}
		rows, err := store.ReadObjectJSONL(dir, object.Name)
		if err != nil {
			return err
		}
		if lines := bytes.Count(data, []byte("\n")); lines != len(rows) {
			return fmt.Errorf("%s: %d lines, of which %d can be read", file, lines, len(rows))
		}
		for _, row := range rows {
			before, err := pyjson.Dumps(row)
			if err != nil {
				return err
			}
			if action := text(row, "car_action"); mapped && !slices.Contains(object.Actions, action) {
				return fmt.Errorf("%s: there is no action %q: %s", file, action, before)
			}
			if err := kinds.Apply(row); err != nil {
				return err
			}
			if after, err := pyjson.Dumps(row); err != nil {
				return err
			} else if after != before {
				return fmt.Errorf("%s: a value is not as its column has it:\n%s\n%s", file, before, after)
			}
		}
	}
	return nil
}

// sameFiles compares two trees, byte for byte.
func sameFiles(t *testing.T, first, second string) {
	t.Helper()
	entries, err := os.ReadDir(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		a, err := os.ReadFile(filepath.Join(first, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(second, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("%s is not the same in two builds of one file:\n%.2000s\n%.2000s", entry.Name(), a, b)
		}
	}
}
