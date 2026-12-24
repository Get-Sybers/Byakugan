package pypath

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestJoinBasenameDirnameAreOsPaths(t *testing.T) {
	for _, tc := range []struct{ a, b, want string }{
		{"a", "b", "a/b"}, {"a/", "b", "a/b"}, {"", "b", "b"}, {"a", "/b", "/b"}, {"a//", "b", "a//b"}, {"/", "b", "/b"}, {"a", "", "a/"},
	} {
		if got := Join(tc.a, tc.b); got != tc.want {
			t.Errorf("Join(%q, %q) = %q, os.path.join gives %q", tc.a, tc.b, got, tc.want)
		}
	}
	for _, tc := range []struct{ path, base, dir string }{
		{"a/b", "b", "a"}, {"a/b/", "", "a/b"}, {"b", "b", ""}, {"/b", "b", "/"}, {"//b", "b", "//"}, {"a//b", "b", "a"}, {"", "", ""}, {"/", "", "/"},
	} {
		if got := Basename(tc.path); got != tc.base {
			t.Errorf("Basename(%q) = %q, os.path.basename gives %q", tc.path, got, tc.base)
		}
		if got := Dirname(tc.path); got != tc.dir {
			t.Errorf("Dirname(%q) = %q, os.path.dirname gives %q", tc.path, got, tc.dir)
		}
	}
}

func TestMatchIsFnmatchOfOneStar(t *testing.T) {
	for name, want := range map[string]bool{
		"car_file.jsonl": true, "car_.jsonl": true, "car_a.b.jsonl": true, "car_jsonl": false, "car.jsonl": false,
		"CAR_file.jsonl": false, "car_file.jsonl.bak": false, "xcar_file.jsonl": false, "car_file.JSONL": false, "": false,
	} {
		if Match(name, "car_", ".jsonl") != want {
			t.Errorf("Match(%q) = %v", name, !want)
		}
	}
}

// tree writes files (and the directories they are in) and links under a new
// root, which it returns resolved.
func tree(t *testing.T, files []string, links map[string]string) string {
	t.Helper()
	root := Realpath(t.TempDir())
	for _, f := range files {
		if err := os.MkdirAll(Dirname(Join(root, f)), 0o777); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(f, "/") {
			continue
		}
		if err := os.WriteFile(Join(root, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for from, to := range links {
		if err := os.MkdirAll(Dirname(Join(root, from)), 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, Join(root, from)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func relative(root string, paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = strings.TrimPrefix(p, root)
	}
	return out
}

func TestRealpathResolvesLinksBeforeItStepsUp(t *testing.T) {
	root := tree(t, []string{"real/deep/file", "other/"}, map[string]string{
		"link": "real/deep", "loop-a": "loop-b", "loop-b": "loop-a", "up": "..", "dangling": "nowhere/at/all",
		"sub/three": "../t2", "t2": "t3", "t3": "sub/three",
	})
	if err := os.Symlink(root+"/other", root+"/abs"); err != nil { // a link to an absolute path
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/real/deep":           "/real/deep",
		"/link":                "/real/deep",
		"/link/file":           "/real/deep/file",
		"/link/..":             "/real", // the parent of what the link points to
		"/link/../../other/":   "/other",
		"/abs/x":               "/other/x",
		"/./real//deep/.":      "/real/deep",
		"/missing/below/../it": "/missing/it",
		"/dangling":            "/nowhere/at/all",
		"/dangling/more":       "/nowhere/at/all/more",
		"/real/../real/deep":   "/real/deep",
		"/loop-a/x":            "/loop-a/x", // a loop: the link it came back to, and the rest as written
		"/loop-b/x/../y":       "/loop-b/y",
		"/sub/three/x":         "/sub/three/x", // a loop of three, entered at each of its links
		"/t2/a/../b":           "/t2/b",
		"/t3":                  "/t3",
	} {
		if got := Realpath(root + path); got != root+want {
			t.Errorf("Realpath(%s) = %s, os.path.realpath gives %s", path, strings.TrimPrefix(got, root), want)
		}
	}
	if got := Realpath("/"); got != "/" {
		t.Errorf("Realpath(/) = %s", got)
	}
	if got := Realpath("/../.."); got != "/" {
		t.Errorf("Realpath(/../..) = %s", got)
	}
	if got, want := Realpath(root+"/up/up/real"), Dirname(root)+"/up/real"; got != want {
		t.Errorf("Realpath(/up/up/real) = %s, os.path.realpath gives %s: a link to .. leaves the tree", got, want)
	}
	t.Chdir(root + "/real")
	for path, want := range map[string]string{
		"": root + "/real", ".": root + "/real", "deep/../..": root, "x/../y": root + "/real/y", "../link/file": root + "/real/deep/file",
		// up is the tree's parent, and the .. after it the directory above that
		"../up/../sub/./three/q": Join(Dirname(Dirname(root)), "sub/three/q"),
	} {
		if got := Realpath(path); got != want {
			t.Errorf("Realpath(%q) from real/ = %s, os.path.realpath gives %s", path, got, want)
		}
	}
}

func TestWalkIsOsWalk(t *testing.T) {
	root := tree(t, []string{"a/f1", "a/b/f2", "f0", "empty/", ".hidden/f3"}, map[string]string{"linkdir": "a", "a/linkfile": "f1", "broken": "nothing"})
	seen := map[string][]string{}
	var order []string
	Walk(root, func(dir string, files []string) {
		seen[strings.TrimPrefix(dir, root)] = files
		order = append(order, strings.TrimPrefix(dir, root))
	})
	want := map[string][]string{
		"": {"broken", "f0"}, "/.hidden": {"f3"}, "/a": {"f1", "linkfile"}, "/a/b": {"f2"}, "/empty": nil,
	}
	if !reflect.DeepEqual(seen, want) {
		t.Errorf("Walk saw %v, os.walk sees %v: a link to a directory is not entered and is not a file", seen, want)
	}
	if !reflect.DeepEqual(order, []string{"", "/.hidden", "/a", "/a/b", "/empty"}) {
		t.Errorf("Walk went %v", order)
	}
	Walk(root+"/f0", func(string, []string) { t.Error("walked a file") })
	Walk(root+"/absent", func(string, []string) { t.Error("walked nothing") })
}

func TestGlobAndGlobDirsAreTheGlobs(t *testing.T) {
	root := tree(t, []string{
		"car_a.jsonl", "car_.jsonl", "notes.txt", "car_dir.jsonl/inner", "src/car_b.jsonl", "src/deep/er/car_c.jsonl",
		".hidden/car_d.jsonl", "src/.h/car_e.jsonl", "plain/x",
	}, map[string]string{"car_gone.jsonl": "nothing", "linked": "src/deep"})
	if got, want := relative(root, Glob(root, "car_", ".jsonl")), []string{"/car_.jsonl", "/car_a.jsonl", "/car_dir.jsonl", "/car_gone.jsonl"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Glob = %v, glob gives %v: whatever matches, a directory and a broken link too", got, want)
	}
	if got, want := relative(root, Glob(root+"//", "car_", ".jsonl")), []string{"/car_.jsonl", "/car_a.jsonl", "/car_dir.jsonl", "/car_gone.jsonl"}; !reflect.DeepEqual(got, want) {
		t.Errorf("Glob of a directory named with slashes at its end = %v", got)
	}
	if got := Glob(root+"/absent", "car_", ".jsonl"); got != nil {
		t.Errorf("Glob of nothing = %v", got)
	}
	want := []string{"", "/linked/er", "/src", "/src/deep/er"}
	if got := relative(root, GlobDirs(root, "car_", ".jsonl")); !reflect.DeepEqual(got, want) {
		t.Errorf("GlobDirs = %v, the recursive glob gives %v: links are entered and hidden directories are not", got, want)
	}
	if got := relative(root, GlobDirs(root+"/", "car_", ".jsonl")); !reflect.DeepEqual(got, want) {
		t.Errorf("GlobDirs of a directory named with a slash at its end = %v", got)
	}
}

// A link that leads back up the tree does not hang the recursive glob: the
// system refuses a path through too many links, and that is where it ends.
func TestGlobDirsEndsOnALoop(t *testing.T) {
	root := tree(t, []string{"a/car_x.jsonl"}, map[string]string{"a/up": ".."})
	dirs := GlobDirs(root, "car_", ".jsonl")
	if len(dirs) < 2 || len(dirs) > 200 {
		t.Fatalf("a loop gave %d directories", len(dirs))
	}
	if dirs[0] != root+"/a" || dirs[1] != root+"/a/up/a" {
		t.Errorf("the first directories are %v", dirs[:2])
	}
}
