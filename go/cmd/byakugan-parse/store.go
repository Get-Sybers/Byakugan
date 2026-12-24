package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
)

// cmdStoreExport reads one event per line (the lines `parse` writes), stores
// them and writes the car_<object>.jsonl tree. Stdout gets one line:
// {"exported": {object: rows, ...}}, in model order.
func cmdStoreExport(args []string) int {
	fs := flag.NewFlagSet("store-export", flag.ExitOnError)
	in := fs.String("in", "", "events file, one JSON object per line; - reads stdin (required)")
	outDir := fs.String("out-dir", "", "directory the tree is written to (required)")
	_ = fs.Parse(args)
	if *in == "" || *outDir == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse store-export: --in and --out-dir are required")
		return 2
	}
	events, err := readEvents(*in)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse store-export: %v\n", err)
		return 1
	}
	st, err := store.New()
	if err == nil {
		_, err = st.InsertEvents(events)
	}
	var written []store.Count
	if err == nil {
		written, err = st.ExportJSONL(*outDir)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse store-export: %v\n", err)
		return 1
	}
	exported := pyjson.NewObject()
	for _, c := range written {
		exported.Set(c.Object, pyjson.Int(int64(c.Rows)))
	}
	summary := pyjson.NewObject()
	summary.Set("exported", exported)
	line, err := pyjson.Dumps(summary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse store-export: %v\n", err)
		return 1
	}
	fmt.Println(line)
	return 0
}

// readEvents reads a strict events file: every non-empty line must be a JSON
// object. A handoff between stages has no room for a line to be skipped.
func readEvents(path string) ([]*pyjson.Object, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	var events []*pyjson.Object
	for n, line := range bytes.Split(data, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		v, derr := pyjson.Decode(line)
		if derr != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, n+1, derr)
		}
		ev, ok := v.(*pyjson.Object)
		if !ok {
			return nil, fmt.Errorf("%s line %d: not a JSON object", path, n+1)
		}
		events = append(events, ev)
	}
	return events, nil
}

// cmdStoreRead reads a written tree back as events, one per stdout line, in
// model order or in the order --objects names.
func cmdStoreRead(args []string) int {
	fs := flag.NewFlagSet("store-read", flag.ExitOnError)
	carDir := fs.String("car-dir", "", "directory holding car_<object>.jsonl (required)")
	objects := fs.String("objects", "", "comma-separated objects to read (default: every object)")
	_ = fs.Parse(args)
	if *carDir == "" {
		fmt.Fprintln(os.Stderr, "byakugan-parse store-read: --car-dir is required")
		return 2
	}
	var names []string
	for _, o := range splitComma(*objects) {
		if s := record.Strip(o); s != "" {
			names = append(names, s)
		}
	}
	events, err := store.ReadEvents(*carDir, names)
	if err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse store-read: %v\n", err)
		return 1
	}
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	for _, ev := range events {
		line, derr := pyjson.Dumps(ev)
		if derr != nil {
			fmt.Fprintf(os.Stderr, "byakugan-parse store-read: %v\n", derr)
			return 1
		}
		_, _ = out.WriteString(line)
		_ = out.WriteByte('\n')
	}
	if err := out.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "byakugan-parse store-read: %v\n", err)
		return 1
	}
	return 0
}
