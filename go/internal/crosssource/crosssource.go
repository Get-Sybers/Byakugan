// Package crosssource is the port of byakugan/crosssource.py: the optional
// last stage, over a whole case. Every other stage keeps to one source. This
// one reads every source's tree under a case directory and converges the rows
// that describe the same entity in two or more of them, so a process seen in
// an event log, in memory and on disk becomes one view that holds each
// property an artefact could supply, with the source it came from.
//
// Nothing in a source's tree is changed. A convergence is a merged view, with
// the tier it was joined at:
//
//   - definitive_record: the same record parsed by two tools, by the same
//     identity on the same machine;
//   - definitive_content: the same bytes, by content hash;
//   - definitive_native_id: a volume GUID, a hardware MAC or a USB device
//     serial found in the native records;
//   - heuristic_image: the same binary on the same machine. A lead, not a
//     merge.
//
// The two tiers that need a machine take it from the host scope (hosts.go).
//
// What the Python module answered was recorded before it was retired
// (testdata/), and crosssource_test.go replays it.
package crosssource

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/event"
	"github.com/Get-Sybers/Byakugan/go/internal/nativeids"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/pypath"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/spindle"
	"github.com/Get-Sybers/Byakugan/go/internal/store"
)

// File is the name the convergences are written under when no other is given.
const File = "crosssource.jsonl"

// The tiers, strongest first. A group of rows is kept at the strongest tier
// that joined it.
const (
	DefinitiveRecord   = "definitive_record"
	DefinitiveContent  = "definitive_content"
	DefinitiveNativeID = "definitive_native_id"
	HeuristicImage     = "heuristic_image"
)

var tierRank = map[string]int{DefinitiveRecord: 0, DefinitiveContent: 1, DefinitiveNativeID: 2, HeuristicImage: 3}

var (
	// hashed are the objects that carry a content hash.
	hashed = map[string]bool{"file": true, "process": true, "module": true, "driver": true}
	// A content hash is the same bytes whatever object it came in on, so a
	// process's binary, a loaded module and a kernel driver share the file's
	// bucket.
	contentBucket = map[string]string{"process": "file", "module": "file", "driver": "file"}
	// imaged are the objects that run a binary, for which an image is a lead.
	imaged     = map[string]bool{"process": true, "service": true, "module": true, "driver": true}
	hashFields = []string{"sha256_hash", "sha1_hash", "md5_hash"}
	// meta are the columns that say where a row came from, not what it is.
	meta = map[string]bool{
		"event_id": true, "_row_index": true, "car_object": true, "native": true, "_native": true,
		"_source": true, "link_confidence": true, "source_artefact": true,
	}
)

func get(o *pyjson.Object, key string) pyjson.Value {
	v, _ := o.Get(key)
	return v
}

// native is the row's native record. loadCase makes it an object.
func native(row *pyjson.Object) *pyjson.Object {
	if o, ok := get(row, "native").(*pyjson.Object); ok {
		return o
	}
	return pyjson.NewObject()
}

// lower is Python's str(v).lower().
func lower(v pyjson.Value) string { return record.PyLower(record.PyStr(v)) }

// basename is what follows the last slash of either kind.
func basename(v pyjson.Value) string {
	s := record.PyStr(v)
	return s[strings.LastIndexAny(s, `\/`)+1:]
}

// hashable is Python's `v in set_of_strings`: v if it is a string, and an
// error for a list or an object, which Python cannot hash.
func hashable(v pyjson.Value) (s string, isStr bool, err error) {
	if _, kerr := event.Key(v); kerr != nil && !errors.Is(kerr, event.ErrNoKey) {
		return "", false, fmt.Errorf("unhashable type: %w", kerr)
	}
	s, isStr = v.(string)
	return s, isStr, nil
}

// nativeIDs is the identities a row carries that are worth joining on, as
// (class, value) pairs: a volume GUID, a hardware MAC, a USB device serial.
// Each comes from its own column when that holds a valid one, and otherwise
// from the native record, which is also where a row written before the
// columns existed has it.
func nativeIDs(row *pyjson.Object) ([][2]string, error) {
	var out [][2]string
	add := func(class string, column string, ok bool, mined []string, err error) error {
		if err != nil {
			return err
		}
		if ok {
			mined = []string{column}
		}
		for _, v := range mined {
			out = append(out, [2]string{class, v})
		}
		return nil
	}
	text, err := nativeids.Text(native(row))
	if err != nil {
		return nil, err
	}
	vol, ok := nativeids.Canonical(get(row, "volume_guid"))
	if err := add("volume", vol, ok && vol != "", nativeids.VolumeGUIDsIn(text), nil); err != nil {
		return nil, err
	}
	mac, ok, err := nativeids.AsMAC(get(row, "mac_address"))
	if err != nil {
		return nil, err
	}
	mined, err := nativeids.MACAddressesIn(text)
	if err := add("mac", mac, ok && mac != "", mined, err); err != nil {
		return nil, err
	}
	serial, ok := nativeids.AsSerial(get(row, "device_serial"))
	if err := add("serial", serial, ok && serial != "", nativeids.DeviceSerialsIn(text), nil); err != nil {
		return nil, err
	}
	return out, nil
}

// A source is one source's rows, under the name of its directory.
type source struct {
	name string
	rows []*pyjson.Object
}

// loadCase reads every source's tree under the case: its rows, each with its
// source and its place among that source's rows of its object, so that two
// rows of one source and object are told apart even without a guid. Two
// directories of the same name are one source, and the later one's rows are
// the ones kept.
func loadCase(caseDir string) ([]*source, error) {
	model, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	stores := []string{caseDir}
	if len(pypath.Glob(caseDir, "car_", ".jsonl")) == 0 {
		stores = pypath.GlobDirs(caseDir, "car_", ".jsonl")
	}
	var out []*source
	byName := map[string]*source{}
	for _, dir := range stores {
		name := pypath.Basename(strings.TrimRight(dir, "/"))
		if name == "" {
			name = dir
		}
		var rows []*pyjson.Object
		for _, obj := range model.Names() {
			read, err := store.ReadObjectJSONL(dir, obj)
			if err != nil {
				return nil, err
			}
			for i, row := range read {
				row.Set("_source", name)
				row.Set("_row_index", pyjson.Int(int64(i)))
				if _, isObject := get(row, "native").(*pyjson.Object); !isObject {
					row.Set("native", pyjson.NewObject())
				}
				rows = append(rows, row)
			}
		}
		if known, ok := byName[name]; ok {
			known.rows = rows
			continue
		}
		byName[name] = &source{name, rows}
		out = append(out, byName[name])
	}
	return out, nil
}

// contentHash is the strongest content hash a row carries: sha256 before
// sha1 before md5, from the row or from its native record.
func contentHash(row *pyjson.Object) (field, value string, ok bool) {
	for _, f := range hashFields {
		v := get(row, f)
		if !record.Truthy(v) {
			v = get(native(row), f)
		}
		if record.Truthy(v) {
			return f, lower(v), true
		}
	}
	return "", "", false
}

// imageKey is the binary a row runs, as a lead on one machine: the name of
// its image path, or of its exe.
func imageKey(row *pyjson.Object) string {
	v := get(row, "image_path")
	if !record.Truthy(v) {
		v = get(row, "exe")
	}
	if !record.Truthy(v) {
		return ""
	}
	return record.PyLower(basename(v))
}

// A key is one thing a row can be joined on: a tier and what identifies the
// entity at that tier.
type key struct {
	tier  string
	parts []pyjson.Value
}

// keys is the keys a row can be joined on, strongest first.
func keys(row *pyjson.Object, scope *HostScope) ([]key, error) {
	var out []key
	obj := get(row, "car_object")
	host := scope.Of(row)
	if host != nil {
		equatable, err := spindle.EquatableAcrossSources(row)
		if err != nil {
			return nil, err
		}
		if equatable {
			// the same record in two sources: machine, object, guid, and the
			// version of the identity it was minted under
			var version pyjson.Value
			if minted, ok := get(native(row), spindle.NativeKey).(*pyjson.Object); ok {
				version = get(minted, "_v")
			}
			out = append(out, key{DefinitiveRecord, []pyjson.Value{host, obj, record.PyStr(get(row, "guid")), version}})
		}
	}
	name, isName, err := hashable(obj)
	if err != nil {
		return nil, err
	}
	if isName && hashed[name] {
		if field, value, ok := contentHash(row); ok {
			bucket := name
			if shared, folded := contentBucket[name]; folded {
				bucket = shared
			}
			out = append(out, key{DefinitiveContent, []pyjson.Value{bucket, field, value}})
		}
	}
	ids, err := nativeIDs(row)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		out = append(out, key{DefinitiveNativeID, []pyjson.Value{id[0], id[1]}})
	}
	if host != nil && isName && imaged[name] {
		if image := imageKey(row); image != "" {
			out = append(out, key{HeuristicImage, []pyjson.Value{host, obj, image}})
		}
	}
	return out, nil
}

// mergeProperties is the union of the rows' properties as one view. Each
// property records the sources that gave it, and where sources disagree every
// value is kept with who gave it: nothing is collapsed.
func mergeProperties(rows []*pyjson.Object) (props, conflicts *pyjson.Object) {
	props, conflicts = pyjson.NewObject(), pyjson.NewObject()
	held := func(value pyjson.Value, from []pyjson.Value) *pyjson.Object {
		o := pyjson.NewObject()
		o.Set("value", value)
		o.Set("from", from)
		return o
	}
	for _, row := range rows {
		src := get(row, "_source")
		for _, k := range row.Keys() {
			v := get(row, k)
			if s, isStr := v.(string); meta[k] || v == nil || (isStr && s == "") {
				continue
			}
			known, ok := get(props, k).(*pyjson.Object)
			if !ok {
				props.Set(k, held(v, []pyjson.Value{src}))
				continue
			}
			from, _ := get(known, "from").([]pyjson.Value)
			if record.PyStr(get(known, "value")) == record.PyStr(v) {
				if !record.PyIn(src, from) {
					known.Set("from", append(from, src))
				}
				continue
			}
			seen, _ := get(conflicts, k).([]pyjson.Value)
			if seen == nil {
				seen = []pyjson.Value{held(get(known, "value"), append([]pyjson.Value{}, from...))}
			}
			conflicts.Set(k, append(seen, held(v, []pyjson.Value{src})))
		}
	}
	return props, conflicts
}

// A bucket is the rows that share one key.
type bucket struct {
	key  key
	rows []*pyjson.Object
}

// distinct is the values of vs that Python would hold in a set, in the order
// they first appear.
func distinct(vs []pyjson.Value) ([]pyjson.Value, error) {
	seen := map[string]bool{}
	var out []pyjson.Value
	for _, v := range vs {
		k, err := event.Key(v)
		if errors.Is(err, event.ErrNoKey) {
			out = append(out, v)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("unhashable type: %w", err)
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	return out, nil
}

// sorted is Python's sorted(vs): it fails for values of unlike kinds.
func sorted(vs []pyjson.Value) ([]pyjson.Value, error) {
	out := append([]pyjson.Value{}, vs...)
	return out, event.SortStable(out, func(v pyjson.Value) pyjson.Value { return v })
}

func column(rows []*pyjson.Object, field string) []pyjson.Value {
	out := make([]pyjson.Value, len(rows))
	for i, r := range rows {
		out[i] = get(r, field)
	}
	return out
}

// members names the rows of a bucket as a set: two buckets that hold the same
// rows are one group, kept once, at its strongest tier.
func members(rows []*pyjson.Object) (string, error) {
	set := map[string]bool{}
	for _, r := range rows {
		k, err := event.Key(get(r, "_source"), get(r, "_row_index"), get(r, "car_object"))
		if err != nil {
			return "", fmt.Errorf("unhashable type: %w", err)
		}
		set[fmt.Sprintf("%d:%s", len(k), k)] = true
	}
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ""), nil
}

// Converge returns every convergence in the case: each group of rows from two
// or more sources that describe the same entity, with the merged view of
// their properties and the tier it was joined at. registry is the rows of the
// case's L1-physical registry, or nil when it has none: the machines are
// reconciled over them.
func Converge(caseDir string, registry []*pyjson.Object) ([]*pyjson.Object, error) {
	sources, err := loadCase(caseDir)
	if err != nil {
		return nil, fmt.Errorf("crosssource: %w", err)
	}
	scope := NewHostScope(ReconcileHosts(registry))
	// every row goes under each key it can be joined on
	var buckets []*bucket
	byKey := map[string]*bucket{}
	for _, src := range sources {
		for _, row := range src.rows {
			ks, err := keys(row, scope)
			if err != nil {
				return nil, fmt.Errorf("crosssource: %w", err)
			}
			for _, k := range ks {
				name, err := event.Key(append([]pyjson.Value{k.tier}, k.parts...)...)
				if errors.Is(err, event.ErrNoKey) {
					continue // a NaN: equal to nothing, so a bucket of one
				}
				if err != nil {
					return nil, fmt.Errorf("crosssource: unhashable type: %w", err)
				}
				b, ok := byKey[name]
				if !ok {
					b = &bucket{key: k}
					byKey[name] = b
					buckets = append(buckets, b)
				}
				b.rows = append(b.rows, row)
			}
		}
	}
	sort.SliceStable(buckets, func(i, j int) bool { return tierRank[buckets[i].key.tier] < tierRank[buckets[j].key.tier] })

	converged := []*pyjson.Object{}
	seen := map[string]bool{}
	for _, b := range buckets {
		group, err := converge(b, seen)
		if err != nil {
			return nil, fmt.Errorf("crosssource: %w", err)
		}
		if group != nil {
			converged = append(converged, group)
		}
	}
	return converged, nil
}

// converge makes the group of one bucket, or nil when the bucket's rows are
// of one source or were a group already.
func converge(b *bucket, seen map[string]bool) (*pyjson.Object, error) {
	sources, err := distinct(column(b.rows, "_source"))
	if err != nil || len(sources) < 2 {
		return nil, err
	}
	who, err := members(b.rows)
	if err != nil || seen[who] {
		return nil, err
	}
	seen[who] = true
	props, conflicts := mergeProperties(b.rows)
	guids := pyjson.NewObject()
	for _, r := range b.rows {
		src := record.PyStr(get(r, "_source"))
		list, _ := get(guids, src).([]pyjson.Value)
		guids.Set(src, append(list, get(r, "guid")))
	}
	// A content or native-id group can hold rows of several objects, so it is
	// named from its key where the key names an object: the content bucket,
	// or the object of a record or image join. A native id names none, and
	// the group takes the first of its objects in order. car_objects lists
	// them all.
	objects, err := distinct(column(b.rows, "car_object"))
	if err != nil {
		return nil, err
	}
	if objects, err = sorted(objects); err != nil {
		return nil, err
	}
	if sources, err = sorted(sources); err != nil {
		return nil, err
	}
	object := b.key.parts[1]
	switch b.key.tier {
	case DefinitiveContent:
		object = b.key.parts[0]
	case DefinitiveNativeID:
		object = objects[0]
	}
	from := pyjson.NewObject()
	for _, k := range props.Keys() {
		from.Set(k, get(get(props, k).(*pyjson.Object), "from"))
	}
	group := pyjson.NewObject()
	group.Set("car_object", object)
	group.Set("car_objects", objects)
	group.Set("tier", b.key.tier)
	group.Set("join_key", b.key.parts)
	group.Set("sources", sources)
	group.Set("members", guids)
	group.Set("properties", props)
	group.Set("conflicts", conflicts)
	group.Set("property_sources", from)
	return group, nil
}

// WriteJSONL writes the convergences to out, one line of JSON each.
func WriteJSONL(rows []*pyjson.Object, out string) error {
	f, err := os.Create(out)
	if err != nil {
		return fmt.Errorf("crosssource: %w", err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	for _, r := range rows {
		line, derr := pyjson.Dumps(r)
		if derr != nil {
			_ = f.Close()
			return fmt.Errorf("crosssource: %w", derr)
		}
		_, _ = w.WriteString(line)
		_ = w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return fmt.Errorf("crosssource: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("crosssource: %w", err)
	}
	return nil
}

// jsonKey is the key Python's json writes for a dict key that is v.
func jsonKey(v pyjson.Value) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case []pyjson.Value, *pyjson.Object:
		return "", fmt.Errorf("keys must be str, int, float, bool or None, not %s", record.PyStr(v))
	}
	return pyjson.Dumps(v)
}

// tally counts the values of one field of the convergences, in the order
// they first appear: Python's Counter, as json writes it.
func tally(converged []*pyjson.Object, field string) (*pyjson.Object, error) {
	counts := map[string]int64{}
	names := map[string]string{}
	var order []string
	for _, c := range converged {
		v := get(c, field)
		id, err := event.Key(v)
		if err != nil && !errors.Is(err, event.ErrNoKey) {
			return nil, fmt.Errorf("unhashable type: %w", err)
		}
		if _, known := names[id]; !known {
			name, kerr := jsonKey(v)
			if kerr != nil {
				return nil, kerr
			}
			names[id] = name
			order = append(order, id)
		}
		counts[id]++
	}
	out := pyjson.NewObject()
	for _, id := range order {
		out.Set(names[id], pyjson.Int(counts[id]))
	}
	return out, nil
}

// Summary is how many convergences there are, by tier and by object.
func Summary(converged []*pyjson.Object) (*pyjson.Object, error) {
	byTier, err := tally(converged, "tier")
	if err != nil {
		return nil, fmt.Errorf("crosssource: %w", err)
	}
	byObject, err := tally(converged, "car_object")
	if err != nil {
		return nil, fmt.Errorf("crosssource: %w", err)
	}
	out := pyjson.NewObject()
	out.Set("convergences", pyjson.Int(int64(len(converged))))
	out.Set("by_tier", byTier)
	out.Set("by_object", byObject)
	return out, nil
}
