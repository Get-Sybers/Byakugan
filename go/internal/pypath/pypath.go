// Package pypath is the part of Python's os.path, os.walk and glob the engine
// was written against, for the POSIX systems it runs on: paths are joined,
// split and resolved here the way the Python engine joined, split and
// resolved them, so a path printed by one is the path printed by the other.
package pypath

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Join is os.path.join(a, b).
func Join(a, b string) string {
	switch {
	case strings.HasPrefix(b, "/"):
		return b
	case a == "" || strings.HasSuffix(a, "/"):
		return a + b
	}
	return a + "/" + b
}

// Basename is os.path.basename: what follows the last slash, which is nothing
// for a path that ends in one.
func Basename(path string) string {
	return path[strings.LastIndexByte(path, '/')+1:]
}

// Dirname is os.path.dirname: what precedes the last slash, without the
// slashes that end it unless it is nothing but slashes.
func Dirname(path string) string {
	head := path[:strings.LastIndexByte(path, '/')+1]
	if trimmed := strings.TrimRight(head, "/"); trimmed != "" {
		return trimmed
	}
	return head
}

// IsDir is os.path.isdir: true for a directory, and for a link to one.
func IsDir(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// List reads a directory the way os.walk does: the sub-directories it would
// enter and the files, each in name order. A link to a directory is neither:
// os.walk lists it with the directories and never enters it. A directory that
// cannot be read has nothing.
func List(path string) (dirs, files []string) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, nil
	}
	for _, e := range entries {
		switch {
		case e.IsDir():
			dirs = append(dirs, e.Name())
		case e.Type()&fs.ModeSymlink != 0 && IsDir(Join(path, e.Name())):
		default:
			files = append(files, e.Name())
		}
	}
	return dirs, files
}

// Walk is os.walk(root): it visits root and every directory under it, parents
// first and siblings in name order, with the files of each. Links to
// directories are not entered. A root that is not a directory is not visited.
func Walk(root string, visit func(dir string, files []string)) {
	var descend func(dir string)
	descend = func(dir string) {
		dirs, files := List(dir)
		visit(dir, files)
		for _, d := range dirs {
			descend(Join(dir, d))
		}
	}
	if IsDir(root) {
		descend(root)
	}
}

// Realpath is os.path.realpath(path): the absolute path with every link
// resolved and every "." and ".." taken out. A ".." is taken after the links
// before it are resolved, so "link/.." is the parent of what the link points
// to. What does not exist is kept as written, and so is what follows a link
// that leads back to itself.
func Realpath(path string) string {
	resolved, _ := joinRealpath("", path, map[string]*string{})
	if !strings.HasPrefix(resolved, "/") {
		cwd, err := os.Getwd()
		if err != nil {
			cwd = "/"
		}
		// the working directory as the system names it, not as $PWD does
		cwd, _ = joinRealpath("", cwd, map[string]*string{})
		resolved = Join(cwd, resolved)
	}
	return filepath.Clean(resolved)
}

// joinRealpath is posixpath's _joinrealpath: rest resolved onto path, one
// part at a time. seen holds each link met: what it resolved to, or nil while
// it is being resolved, which is how a loop is known. ok is false for a loop,
// and the path is then the link the loop came back to with the rest as
// written.
func joinRealpath(path, rest string, seen map[string]*string) (resolved string, ok bool) {
	if strings.HasPrefix(rest, "/") {
		rest = rest[1:]
		path = "/"
	}
	for rest != "" {
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		switch name {
		case "", ".":
			continue
		case "..":
			switch {
			case path == "":
				path = ".."
			case Basename(path) == "..":
				path = Join(path, "..")
			default:
				path = Dirname(path)
			}
			continue
		}
		next := Join(path, name)
		st, err := os.Lstat(next)
		if err != nil || st.Mode()&fs.ModeSymlink == 0 {
			path = next
			continue
		}
		if known, met := seen[next]; met {
			if known == nil {
				return Join(next, rest), false
			}
			path = *known
			continue
		}
		target, err := os.Readlink(next)
		if err != nil {
			path = next
			continue
		}
		seen[next] = nil
		into, ok := joinRealpath(path, target, seen)
		if !ok {
			return Join(into, rest), false
		}
		path = into
		seen[next] = &into
	}
	return path, true
}

// Match reports whether name matches the pattern prefix*suffix, as fnmatch
// does on a POSIX system: by case, and with the star taking any run of
// characters, none included.
func Match(name, prefix, suffix string) bool {
	return len(name) >= len(prefix)+len(suffix) && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix)
}

// Glob is sorted(glob.glob(os.path.join(dir, prefix + "*" + suffix))) for a
// dir that holds no pattern of its own: the entries of dir whose name matches,
// whatever they are, joined to dir, in order.
func Glob(dir, prefix, suffix string) []string {
	dir = globRoot(dir)
	entries, err := os.ReadDir(listable(dir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if Match(e.Name(), prefix, suffix) {
			out = append(out, Join(dir, e.Name()))
		}
	}
	sort.Strings(out)
	return out
}

// globRoot is dir as glob spells it in what it returns: without the slashes
// that end it.
func globRoot(dir string) string { return Dirname(Join(dir, "x")) }

// listable is the directory glob reads for dir: the current one for "".
func listable(dir string) string {
	if dir == "" {
		return "."
	}
	return dir
}

// GlobDirs is the directories that hold a match of prefix*suffix anywhere
// under dir, dir itself included:
//
//	sorted({os.path.dirname(p) for p in glob.glob(os.path.join(dir, "**", prefix + "*" + suffix), recursive=True)})
//
// Like the recursive glob, it enters links to directories and passes over
// directories whose name starts with a dot. A link that leads back up the
// tree is entered again and again, until the system refuses a path that
// passes through that many links: each time round is one more directory, as
// it is for the Python glob.
func GlobDirs(dir, prefix, suffix string) []string {
	seen := map[string]bool{}
	var out []string
	var descend func(cur string)
	descend = func(cur string) {
		entries, err := os.ReadDir(listable(cur))
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if Match(name, prefix, suffix) && !seen[cur] {
				seen[cur] = true
				out = append(out, cur)
			}
			if !strings.HasPrefix(name, ".") && IsDir(Join(cur, name)) {
				descend(Join(cur, name))
			}
		}
	}
	descend(globRoot(dir))
	sort.Strings(out)
	return out
}
