package pipeline

import (
	"io/fs"
	"os"
	"sort"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// Source is one input the engine builds on its own: a file or a directory of
// files, the name its output is filed under, and the host to assume where a
// map derives none (nil for none).
type Source struct {
	Name string
	Path string
	Host pyjson.Value
}

// staging is a lane's `_`-prefixed directory: the raw artefacts the tools
// parse, never their output. It is not walked.
func staging(name string) bool { return strings.HasPrefix(name, "_") }

// isDir is os.path.isdir: true for a directory, and for a link to one.
func isDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// list reads a directory the way os.walk does: its sub-directories and its
// files, each in name order. A link to a directory is neither: os.walk lists
// it with the directories and never enters it.
func list(path string) (dirs, files []string) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, nil
	}
	for _, e := range entries {
		switch {
		case e.IsDir():
			dirs = append(dirs, e.Name())
		case e.Type()&fs.ModeSymlink != 0 && isDir(join(path, e.Name())):
		default:
			files = append(files, e.Name())
		}
	}
	return dirs, files
}

// walk visits root and every directory under it, parents first and siblings
// in name order, passing over staging directories. parts is the directory's
// path below root.
func walk(root string, visit func(cur string, parts, files []string)) {
	var descend func(cur string, parts []string)
	descend = func(cur string, parts []string) {
		dirs, files := list(cur)
		visit(cur, parts, files)
		for _, d := range dirs {
			if !staging(d) {
				descend(join(cur, d), extend(parts, d))
			}
		}
	}
	if isDir(root) {
		descend(root, nil)
	}
}

// extend is parts with one more, in a slice of its own.
func extend(parts []string, last string) []string {
	out := make([]string, len(parts), len(parts)+1)
	copy(out, parts)
	return append(out, last)
}

// subdirs is the names of path's sub-directories that are not staging, in
// name order. Here a link to a directory counts.
func subdirs(path string) []string {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !staging(e.Name()) && isDir(join(path, e.Name())) {
			out = append(out, e.Name())
		}
	}
	return out
}

// relative is os.path.relpath of a walked directory to the root it was
// walked from: its parts, or "." for the root itself.
func relative(parts []string) string {
	if len(parts) == 0 {
		return "."
	}
	return strings.Join(parts, "/")
}

// folded is a path below a lane root as one segment of a source name: the
// same rule the tools use for their item folders.
func folded(parts []string) string {
	return strings.ReplaceAll(relative(parts), "/", "_")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func anySuffix(files []string, suffixes ...string) bool {
	for _, f := range files {
		for _, suffix := range suffixes {
			if strings.HasSuffix(f, suffix) {
				return true
			}
		}
	}
	return false
}

// sorted is Python's sorted() over (name, path, host) tuples.
func sorted(sources []Source) []Source {
	sort.SliceStable(sources, func(i, j int) bool {
		if sources[i].Name != sources[j].Name {
			return sources[i].Name < sources[j].Name
		}
		return sources[i].Path < sources[j].Path
	})
	return sources
}

// evtxSources is every directory under an event-log lane that holds
// event-log output, at any depth: an EvtxECmd export (a host's channels, one
// file each) or one goevtx log.
func evtxSources(lane, prefix string) []Source {
	var out []Source
	walk(lane, func(cur string, parts, files []string) {
		if anySuffix(files, "_EvtxECmd_Output.json", "goevtx.jsonl") {
			out = append(out, Source{prefix + "_" + folded(parts), cur, nil})
		}
	})
	return sorted(out)
}

// zeekSources is every capture directory under zeek/: one that holds Zeek's
// JSON logs. The directory's own name is the host to fall back on.
func zeekSources(lane string) []Source {
	var out []Source
	walk(lane, func(cur string, parts, files []string) {
		if len(parts) > 0 && (contains(files, "zeek.jsonl") || anySuffix(files, ".json")) {
			out = append(out, Source{"zeek_" + folded(parts), cur, basename(cur)})
		}
	})
	return sorted(out)
}

// plasoIndexes are the files the Plaso image writes beside its output. None
// is a raw json_line container.
var plasoIndexes = []string{"timeline.jsonl", "psort.jsonl", "log2timeline.jsonl", "image_export.jsonl"}

// plasoSources is, under a Plaso lane, every per-item folder (its
// timeline.jsonl) and every raw <image>.jsonl container beside the folders.
// stripFirst drops the older layout's jsonl/ or storage/ level from the name.
func plasoSources(lane string, stripFirst bool) []Source {
	var out []Source
	walk(lane, func(cur string, parts, files []string) {
		if stripFirst && len(parts) > 0 && (parts[0] == "jsonl" || parts[0] == "storage") {
			parts = parts[1:]
		}
		if len(parts) > 0 && contains(files, "timeline.jsonl") {
			out = append(out, Source{"l2t_" + strings.Join(parts, "_"), join(cur, "timeline.jsonl"), nil})
		}
		for _, f := range files {
			if name, ok := strings.CutSuffix(f, ".jsonl"); ok && !contains(plasoIndexes, f) {
				out = append(out, Source{"l2t_" + strings.Join(extend(parts, name), "_"), join(cur, f), nil})
			}
		}
	})
	return out
}

// frameworkSources is the sources under a GoDFIR-toolz lane. An item is a
// directory that holds <tool>.jsonl, where <tool> names one of the
// directories above it or one of the tools. A flat run instead writes
// <subtool>/<asset>.jsonl, one file for each piece of evidence, and each such
// file is a source. With legacyHosts, a directory at the top that is neither
// a tool's nor holds items is the older <host>/ tree: one source, and its
// name in upper case is the host to fall back on.
func (t *tables) frameworkSources(lane, prefix string, legacyHosts bool) []Source {
	var out []Source
	seen := map[string]bool{}
	walk(lane, func(cur string, parts, files []string) {
		if len(parts) == 0 {
			return
		}
		if t.subtools[parts[len(parts)-1]] {
			for _, f := range files {
				if asset, ok := strings.CutSuffix(f, ".jsonl"); ok {
					seen[parts[0]] = true
					out = append(out, Source{prefix + "_" + folded(parts) + "_" + asset, join(cur, f), nil})
				}
			}
			return
		}
		for _, f := range files {
			tool, ok := strings.CutSuffix(f, ".jsonl")
			if ok && (contains(parts[:len(parts)-1], tool) || goTools[tool]) {
				seen[parts[0]] = true
				out = append(out, Source{prefix + "_" + folded(parts), cur, nil})
				break
			}
		}
	})
	if !legacyHosts {
		return out
	}
	for _, name := range subdirs(lane) {
		dir := join(lane, name)
		if seen[name] || goTools[name] || toolDirectory(dir, name) {
			continue
		}
		out = append(out, Source{prefix + "_" + name, dir, strings.ToUpper(name)})
	}
	return out
}

// toolDirectory reports whether dir has the shape of a tool's directory: an
// item under it holds <name>.jsonl, finished or still being written.
func toolDirectory(dir, name string) bool {
	for _, item := range subdirs(dir) {
		for _, suffix := range []string{"", ".part"} {
			if _, err := os.Stat(join(join(dir, item), name+".jsonl"+suffix)); err == nil {
				return true
			}
		}
	}
	return false
}

// memorySources is every finished memory image under a memory lane: a
// directory below the lane's root that holds car.db.
func memorySources(lane, prefix string) []Source {
	var out []Source
	walk(lane, func(cur string, parts, files []string) {
		if len(parts) > 0 && contains(files, "car.db") {
			out = append(out, Source{prefix + "_" + folded(parts), join(cur, "car.db"), nil})
		}
	})
	return sorted(out)
}

// DiscoverSources returns the sources under a processed tree, in the order
// they are built. The tree is processed/<tool>/[<collection>/]..., and a
// source is found by the files each tool writes, at any depth, so older
// layouts keep building beside current ones:
//
//   - windowlicker/ and the older windows_logs/: a directory of event-log output;
//   - zeek/: a capture directory;
//   - log2timeline/, and a jsonl/ mounted directly: a per-item folder or a raw container;
//   - windowlicker/, daemonhunter/ and the older godfir-toolz/: a Go tool's item, or a flat asset file;
//   - anamnesis/ and the older memory/: an image's car.db.
//
// A staging directory is never a source, and the engine's own output is
// never walked. A name is used once: the first source found by it is kept.
// It is pipeline.discover_sources.
func DiscoverSources(processedDir string) ([]Source, error) {
	t, err := load()
	if err != nil {
		return nil, err
	}
	lane := func(name string) string { return join(processedDir, name) }
	var found []Source
	for _, leaf := range []string{"windows_logs", "windowlicker"} {
		found = append(found, evtxSources(lane(leaf), leaf)...)
	}
	found = append(found, zeekSources(lane("zeek"))...)
	found = append(found, plasoSources(lane("log2timeline"), true)...)
	found = append(found, plasoSources(lane("jsonl"), false)...)
	found = append(found, t.frameworkSources(lane("godfir-toolz"), "godfir_toolz", true)...)
	found = append(found, t.frameworkSources(lane("windowlicker"), "windowlicker", false)...)
	found = append(found, t.frameworkSources(lane("daemonhunter"), "daemonhunter", false)...)
	for _, leaf := range []string{"memory", "anamnesis"} {
		found = append(found, memorySources(lane(leaf), leaf)...)
	}
	out := []Source{}
	named := map[string]bool{}
	for _, src := range found {
		if !named[src.Name] {
			named[src.Name] = true
			out = append(out, src)
		}
	}
	return out, nil
}

// SourceFiles returns the files that make up one source. A directory is one
// source: every file under it is routed and its rows are enriched together.
// A file is a source of one. Files are in name order within a directory, a
// directory's own files before those of its sub-directories. It is
// pipeline._iter_source_files, which walks sub-directories in whatever order
// the file system lists them; here that is name order too.
func SourceFiles(inPath string) []string {
	if !isDir(inPath) {
		return []string{inPath}
	}
	out := []string{}
	var descend func(cur string)
	descend = func(cur string) {
		dirs, files := list(cur)
		for _, f := range files {
			out = append(out, join(cur, f))
		}
		for _, d := range dirs {
			descend(join(cur, d))
		}
	}
	descend(inPath)
	return out
}
