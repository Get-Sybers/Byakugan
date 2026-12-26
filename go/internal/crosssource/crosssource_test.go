package crosssource

import (
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/spindle"
	"github.com/Get-Sybers/Byakugan/go/internal/treetest"
)

// vectors loads testdata/crosssource_vectors.json: what byakugan/crosssource.py
// and the modules it reads through answer,
// recorded before it was retired.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/crosssource_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc.(*pyjson.Object)
}

func text(o *pyjson.Object, key string) string {
	s, _ := get(o, key).(string)
	return s
}

func objects(t *testing.T, v pyjson.Value, what string, atLeast int) []*pyjson.Object {
	t.Helper()
	items, _ := v.([]pyjson.Value)
	if len(items) < atLeast {
		t.Fatalf("suspiciously few %s vectors: %d", what, len(items))
	}
	out := make([]*pyjson.Object, len(items))
	for i, item := range items {
		out[i] = item.(*pyjson.Object)
	}
	return out
}

func dumps(t *testing.T, v pyjson.Value) string {
	t.Helper()
	s, err := pyjson.Dumps(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// written writes a vector's case to a directory of its own.
func written(t *testing.T, c *pyjson.Object) string {
	t.Helper()
	root := t.TempDir()
	if err := treetest.Write(root, get(c, "entries")); err != nil {
		t.Fatal(err)
	}
	return root
}

// The lists written by hand here name objects and columns of the model.
func TestTheListsNameWhatTheModelHas(t *testing.T) {
	model, err := carmodel.Load()
	if err != nil {
		t.Fatal(err)
	}
	for name := range hashed {
		object, _ := model.Get(name)
		for _, column := range hashFields {
			if !slices.Contains(object.Fields, column) {
				t.Errorf("%s has no column %s", name, column)
			}
		}
		if to, shared := contentBucket[name]; shared && !hashed[to] {
			t.Errorf("%s shares the content of %s, which has none", name, to)
		}
	}
	for name := range imaged {
		if object, _ := model.Get(name); !slices.Contains(object.Fields, "image_path") {
			t.Errorf("%s has no column image_path", name)
		}
	}
	own := []string{"event_id", "_row_index", "car_object", "_native", "_source"} // what a row has here besides its columns
	for column := range meta {
		if !model.InHeader(column) && !slices.Contains(own, column) {
			t.Errorf("no row has a column %s", column)
		}
	}
}

func TestCasesConvergeAsThePythonStageConvergesThem(t *testing.T) {
	groups := 0
	for _, c := range objects(t, get(vectors(t), "cases"), "case", 15) {
		name := text(c, "name")
		var registry []*pyjson.Object
		if rows, hasRegistry := get(c, "registry").([]pyjson.Value); hasRegistry {
			registry = objects(t, rows, "registry row", 0)
		}
		converged, err := Converge(written(t, c), registry)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		lines := make([]pyjson.Value, len(converged))
		for i, group := range converged {
			lines[i] = dumps(t, group)
		}
		groups += len(lines)
		if got, want := dumps(t, lines), dumps(t, get(c, "lines")); got != want {
			t.Errorf("%s: the convergences differ from the Python ones\n--- go ---\n%.2500s\n--- python ---\n%.2500s", name, got, want)
		}
		summary, err := Summary(converged)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got, want := dumps(t, summary), dumps(t, get(c, "summary")); got != want {
			t.Errorf("%s: Summary = %s, the Python stage reports %s", name, got, want)
		}
	}
	if groups < 15 {
		t.Errorf("only %d convergences across the cases", groups)
	}
}

// The Python stage raises on a value it cannot hash or order, and on a file
// that is not UTF-8. The Go stage fails there too.
func TestCasesThePythonStageRaisesOnAreRefused(t *testing.T) {
	for _, c := range objects(t, get(vectors(t), "error_cases"), "error case", 5) {
		if converged, err := Converge(written(t, c), nil); err == nil {
			t.Errorf("%s: gave %d convergences; the Python stage raises %s", text(c, "name"), len(converged), text(c, "raises"))
		}
	}
}

func TestRowsAreEquatableWhenPythonFindsThemSo(t *testing.T) {
	yes := 0
	for _, c := range objects(t, get(vectors(t), "equatable"), "equatable", 60) {
		row := get(c, "row").(*pyjson.Object)
		got, err := spindle.EquatableAcrossSources(row)
		if err != nil {
			t.Fatal(err)
		}
		want := get(c, "want") == true
		if want {
			yes++
		}
		if got != want {
			t.Errorf("EquatableAcrossSources(%.300s) = %v, the Python predicate says %v", dumps(t, row), got, want)
		}
	}
	if yes < 20 {
		t.Errorf("only %d rows that may be equated", yes)
	}
}

func inOrder(list []string) []pyjson.Value {
	sorted := append([]string{}, list...)
	sort.Strings(sorted)
	out := make([]pyjson.Value, len(sorted))
	for i, s := range sorted {
		out[i] = s
	}
	return out
}

func TestTheRegistryIsReconciledAsPythonReconcilesIt(t *testing.T) {
	probes := 0
	for n, c := range objects(t, get(vectors(t), "hosts"), "registry", 3) {
		groups := ReconcileHosts(objects(t, get(c, "rows"), "registry row", 0))
		got := make([]pyjson.Value, len(groups))
		for i, g := range groups {
			o := pyjson.NewObject()
			o.Set("host_id", g.HostID)
			assets := make([]pyjson.Value, len(g.Assets))
			for j, a := range g.Assets {
				assets[j] = a
			}
			o.Set("assets", assets)
			o.Set("labels", inOrder(g.Labels))
			o.Set("volume_guids", inOrder(g.VolumeGUIDs))
			o.Set("disk_serials", inOrder(g.DiskSerials))
			got[i] = o
		}
		if g, w := dumps(t, got), dumps(t, get(c, "groups")); g != w {
			t.Errorf("registry %d: ReconcileHosts = %s, the Python reader gives %s", n, g, w)
		}
		scope := NewHostScope(groups)
		for _, probe := range objects(t, get(c, "scope"), "scope probe", 20) {
			row := get(probe, "row").(*pyjson.Object)
			if _, isObject := get(row, "native").(*pyjson.Object); !isObject {
				row.Set("native", pyjson.NewObject()) // as a row read from a tree has it
			}
			probes++
			if g, w := dumps(t, scope.Of(row)), dumps(t, get(probe, "want")); g != w {
				t.Errorf("registry %d: the machine of %.200s is %s, the Python scope says %s", n, dumps(t, row), g, w)
			}
		}
	}
	if probes < 60 {
		t.Errorf("only %d rows scoped", probes)
	}
}

// Host names are matched by Go's lower-casing. Python's casefold differs for
// a few letters beyond ASCII: this is where, so that the difference is one
// that was chosen.
func TestHostNamesAreMatchedByLowerCasing(t *testing.T) {
	row := func(host string) *pyjson.Object {
		o := pyjson.NewObject()
		o.Set("source_host", host)
		o.Set("native", pyjson.NewObject())
		return o
	}
	scope := NewHostScope([]*HostGroup{
		{HostID: "one", Labels: []string{"Stra\u00dfe"}}, {HostID: "two", Labels: []string{"STRASSE"}},
		{HostID: "three", Labels: []string{"\u0130stanbul"}}, {HostID: "four", Labels: []string{"DESKTOP-ABC"}},
	})
	for host, want := range map[string]string{
		"desktop-abc": "four",
		"stra\u00dfe": "one",   // Python folds the sharp s to ss, finds two machines under it and joins nothing
		"strasse":     "two",   // and the same here
		"istanbul":    "three", // Python folds the dotted capital I to i and a dot, and does not find this name
	} {
		if got := scope.Of(row(host)); got != want {
			t.Errorf("the machine of %q is %v, want %q", host, got, want)
		}
	}
}

// One machine recorded under two names is one group: the registry's rows are
// grouped by the host id, each volume GUID written the one way the engine
// writes it, and a row with no host id is in a group of its own that joins
// nothing.
func TestReconcileHostsReusesNativeIDs(t *testing.T) {
	row := func(fields ...string) *pyjson.Object {
		o := pyjson.NewObject()
		for i := 0; i < len(fields); i += 2 {
			o.Set(fields[i], fields[i+1])
		}
		return o
	}
	groups := ReconcileHosts([]*pyjson.Object{
		row("case_id", "c", "asset_id", "a1", "host_id", "mg-1", "host_label", "WIN-1M3263ACE5D",
			"volume_guid", "09931F21-AAAA-BBBB-CCCC-DDDDDDDDDDDD"),
		row("case_id", "c", "asset_id", "a2", "host_id", "mg-1", "host_label", "DESKTOP-PM6C56D",
			"volume_guid", "09931f21-aaaa-bbbb-cccc-dddddddddddd"),
		row("case_id", "c", "asset_id", "a3", "host_label", "orphan"),
	})
	if len(groups) != 2 || groups[0].HostID != "mg-1" || groups[1].HostID != "" {
		t.Fatalf("groups: %+v", groups)
	}
	host := groups[0]
	if strings.Join(host.Assets, ",") != "a1,a2" || strings.Join(host.Labels, ",") != "WIN-1M3263ACE5D,DESKTOP-PM6C56D" {
		t.Errorf("the machine's assets are %v and its names %v", host.Assets, host.Labels)
	}
	if strings.Join(host.VolumeGUIDs, ",") != "09931f21-aaaa-bbbb-cccc-dddddddddddd" {
		t.Errorf("the two spellings of one volume GUID are %v", host.VolumeGUIDs)
	}
	if strings.Join(groups[1].Assets, ",") != "a3" {
		t.Errorf("the row with no host id is grouped as %v", groups[1].Assets)
	}
}
