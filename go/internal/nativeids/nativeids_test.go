package nativeids

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
)

// vectors loads testdata/nativeids_vectors.json: what each function of
// byakugan/native_ids.py returns, recorded by tests/gen_go_nativeids_vectors.py.
func vectors(t *testing.T) *pyjson.Object {
	t.Helper()
	raw, err := os.ReadFile("testdata/nativeids_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	doc, err := pyjson.Decode(raw)
	if err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return doc.(*pyjson.Object)
}

func strs(list []string) pyjson.Value {
	out := make([]pyjson.Value, len(list))
	for i, s := range list {
		out[i] = s
	}
	return out
}

func optional(s string, ok bool) pyjson.Value {
	if !ok {
		return nil
	}
	return s
}

// call runs the port of one Python function and returns its result as the
// value the Python function returns.
func call(fn string, arg pyjson.Value) (pyjson.Value, error) {
	switch fn {
	case "volume_guids":
		list, err := VolumeGUIDs(arg)
		return strs(list), err
	case "mac_addresses":
		list, err := MACAddresses(arg)
		return strs(list), err
	case "device_serials":
		list, err := DeviceSerials(arg)
		return strs(list), err
	case "canonical":
		return optional(Canonical(arg)), nil
	case "as_serial":
		return optional(AsSerial(arg)), nil
	case "as_mac":
		s, ok, err := AsMAC(arg)
		return optional(s, ok), err
	case "mac_from_v1_guid":
		s, ok, err := MACFromV1GUID(arg)
		return optional(s, ok), err
	case "v1_guid_time":
		if f, ok := V1GUIDTime(arg); ok {
			return f, nil
		}
		return nil, nil
	}
	return nil, fmt.Errorf("no port of %s", fn)
}

func TestVectors(t *testing.T) {
	v, _ := vectors(t).Get("calls")
	calls := v.([]pyjson.Value)
	if len(calls) < 80 {
		t.Fatalf("suspiciously few vectors: %d", len(calls))
	}
	seen := map[string]int{}
	for i, cv := range calls {
		c := cv.(*pyjson.Object)
		fnv, _ := c.Get("fn")
		fn := fnv.(string)
		arg, _ := c.Get("arg")
		want, _ := c.Get("want")
		got, err := call(fn, arg)
		if err != nil {
			t.Errorf("call %d, %s: %v", i, fn, err)
			continue
		}
		line, err := pyjson.Dumps(got)
		if err != nil {
			t.Fatalf("call %d, %s: %v", i, fn, err)
		}
		if line != want.(string) {
			shown, _ := pyjson.Dumps(arg)
			t.Errorf("call %d, %s(%s):\n got %s\nwant %s", i, fn, shown, line, want)
		}
		seen[fn]++
	}
	if len(seen) != 8 {
		t.Errorf("the vectors cover %d functions, want all 8: %v", len(seen), seen)
	}
}

func TestConstantsMatchTheRecording(t *testing.T) {
	doc := vectors(t)
	for key, want := range map[string]int64{"v1_time_floor": V1TimeFloor, "v1_time_skew": V1TimeSkew} {
		got, _ := doc.Get(key)
		if line, _ := pyjson.Dumps(got); line != fmt.Sprint(want) {
			t.Errorf("%s: the recording has %s, the port %d", key, line, want)
		}
	}
	known, err := wellKnownNodes()
	if err != nil {
		t.Fatal(err)
	}
	count, _ := doc.Get("wellknown_nodes")
	if line, _ := pyjson.Dumps(count); line != fmt.Sprint(len(known)) {
		t.Errorf("well-known nodes: the recording has %s, the embedded file %d", line, len(known))
	}
}

// guidAt is a version-1 GUID that embeds the Unix time unix.
func guidAt(unix int64, node string) string {
	h := fmt.Sprintf("%015x", (unix+gregorianOffset)*10_000_000)
	return h[7:15] + "-" + h[3:7] + "-1" + h[0:3] + "-80b4-" + node
}

// A version-1 GUID's node is a MAC only when its time is one a host can have
// minted: from 2000 to a year after now.
func TestHostMintedWindow(t *testing.T) {
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now = func() time.Time { return fixed }
	defer func() { now = time.Now }()
	cases := []struct {
		name string
		unix int64
		want bool
	}{
		{"the floor itself", V1TimeFloor, true},
		{"a second before the floor", V1TimeFloor - 1, false},
		{"now", fixed.Unix(), true},
		{"300 days ahead", fixed.Unix() + 300*86400, true},
		{"the edge of the skew", fixed.Unix() + V1TimeSkew, true},
		{"a second past the skew", fixed.Unix() + V1TimeSkew + 1, false},
	}
	for _, c := range cases {
		mac, ok, err := MACFromV1GUID(guidAt(c.unix, "001122334455"))
		if err != nil {
			t.Fatal(err)
		}
		if ok != c.want || (ok && mac != "00:11:22:33:44:55") {
			t.Errorf("%s: got %q, %v; want a MAC: %v", c.name, mac, ok, c.want)
		}
	}
}
