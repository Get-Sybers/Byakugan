// Package nativeids finds the identifiers a row carries only as text inside
// its native record: the volume GUID, the hardware MAC address and the USB
// device serial. They are the cross-source join keys MITRE CAR has no field
// for. It is the Go port of byakugan/native_ids.py, and the vectors under
// testdata/ were recorded from that module.
//
// Precision comes before recall throughout: a false key would join rows that
// have nothing to do with each other, which is worse than no key.
//
// How an id is written once it is found is not said here: it has the form of
// its column (SSOT/model/car/types.yaml), as every value of the column does.
package nativeids

import (
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// The columns the three ids have.
const (
	volumeColumn = "volume_guid"
	macColumn    = "mac_address"
	serialColumn = "device_serial"
)

const guidPattern = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

var (
	// Only a GUID inside a Volume{...} token is a volume GUID: a bare GUID is
	// far more often a COM class id, which links nothing.
	volumeRE = regexp.MustCompile(`(?i)Volume\{(` + guidPattern + `)\}`)
	// Six hex pairs separated by ':' or '-'.
	macLiteralRE = regexp.MustCompile(`\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b`)
	// A version-1 GUID of the RFC 4122 variant. Groups: time_low, time_mid,
	// time_hi, node.
	v1GUIDRE = regexp.MustCompile(
		`\b([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-1([0-9a-fA-F]{3})-[89abAB][0-9a-fA-F]{3}-([0-9a-fA-F]{12})\b`)
	// USBSTOR<sep>...Ven_...<sep><serial>&0. The Python pattern ends in a
	// lookahead, which this engine's regexp has not: nextSerial checks it.
	usbstorRE = regexp.MustCompile(`(?i)USBSTOR[\\#/]+[^\\#/]*Ven_[^\\#/]*[\\#/]+([0-9A-Za-z]{4,})&0`)
)

// nonMACNodes are never a hardware MAC whatever GUID carries them: the null
// node, the OLE family node and the RFC 4122 placeholder.
var nonMACNodes = map[string]bool{"000000000000": true, "000000000046": true, "806e6f6e6963": true}

const (
	gregorianOffset = 12219292800 // seconds from 1582-10-15 to the Unix epoch
	// V1TimeFloor and V1TimeSkew bound the time a host-minted version-1 GUID
	// can carry: not before Windows 2000, and not more than a year after now.
	V1TimeFloor = 946684800
	V1TimeSkew  = 366 * 86400
)

// now is the clock hostMinted reads; a test replaces it.
var now = time.Now

//go:embed wellknown_guid_nodes.json
var rawNodes []byte

var (
	nodesOnce sync.Once
	nodes     map[string]bool
	errNodes  error
)

// wellKnownNodes is the nodes that well-known version-1 GUIDs bear. Such a
// node is the NIC of the vendor machine that minted a published constant, the
// same on every install, so it is never an evidence host's MAC.
func wellKnownNodes() (map[string]bool, error) {
	nodesOnce.Do(func() {
		v, err := pyjson.Decode(rawNodes)
		if err != nil {
			errNodes = fmt.Errorf("nativeids: %w", err)
			return
		}
		doc, _ := v.(*pyjson.Object)
		var listed pyjson.Value
		if doc != nil {
			listed, _ = doc.Get("nodes")
		}
		list, ok := listed.([]pyjson.Value)
		if !ok {
			errNodes = fmt.Errorf("nativeids: wellknown_guid_nodes.json has no nodes list")
			return
		}
		nodes = make(map[string]bool, len(list))
		for _, n := range list {
			if s, ok := n.(string); ok {
				nodes[s] = true
			}
		}
	})
	return nodes, errNodes
}

// Text is the text the extractors scan: a string as it is, nothing for null,
// and anything else as the JSON the Python module dumps it to. A caller that
// wants more than one kind of identifier renders a record once and uses the
// ...In forms.
func Text(native pyjson.Value) (string, error) {
	switch x := native.(type) {
	case nil:
		return "", nil
	case string:
		return x, nil
	}
	s, err := pyjson.Dumps(native)
	if err != nil {
		return "", fmt.Errorf("nativeids: %w", err)
	}
	return s, nil
}

// The patterns are slow to run over every record, and most records hold none
// of what they look for. Each has a cheap test of something it cannot match
// without, tried first. The tests read bytes, so text that holds anything
// beyond ASCII is not tested: a pattern that ignores case can match letters
// outside it (a long s for an s).

func ascii(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= 0x80 {
			return false
		}
	}
	return true
}

// holds reports whether ASCII text holds needle, which is lower-case, in any
// mix of cases.
func holds(text, needle string) bool {
	last := len(text) - len(needle)
	for i := 0; i <= last; i++ {
		j := 0
		for j < len(needle) {
			c := text[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != needle[j] {
				break
			}
			j++
		}
		if j == len(needle) {
			return true
		}
	}
	return false
}

func hexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// macShaped reports whether text holds six pairs of hex digits with a colon
// or a hyphen between each: what a written-out MAC is, before its edges are
// looked at.
func macShaped(text string) bool {
	const length = 6*2 + 5
	for i := 0; i+length <= len(text); i++ {
		k := 0
		for ; k < length; k++ {
			c := text[i+k]
			if k%3 == 2 {
				if c != ':' && c != '-' {
					break
				}
			} else if !hexDigit(c) {
				break
			}
		}
		if k == length {
			return true
		}
	}
	return false
}

// v1Shaped reports whether text holds the hyphens of a GUID with a 1 opening
// its third group: where a version-1 GUID could be.
func v1Shaped(text string) bool {
	for i := 8; i+27 < len(text); i++ {
		if text[i] == '-' && text[i+5] == '-' && text[i+6] == '1' && text[i+10] == '-' && text[i+15] == '-' {
			return true
		}
	}
	return false
}

// stripped is Python's str(value).strip().
func stripped(value pyjson.Value) string {
	return record.Strip(record.PyStr(value))
}

// written is an id in the form of its column, and false for a text that is not
// such an id. The model is embedded and generated: one that does not load is a
// broken build.
func written(column, id string) (string, bool) {
	model, err := carmodel.Load()
	if err != nil {
		panic(err.Error())
	}
	return model.FormOf(column).Written(id)
}

// add appends an id that was found to out, in the form of its column.
func add(out []string, seen map[string]bool, column, id string) []string {
	if id, ok := written(column, id); ok {
		return distinct(out, seen, id)
	}
	return out
}

// distinct appends v to out unless seen already holds it.
func distinct(out []string, seen map[string]bool, v string) []string {
	if seen[v] {
		return out
	}
	seen[v] = true
	return append(out, v)
}

// Canonical returns value as a volume GUID is written, and false when it is not
// one. Use it to check a stored volume_guid before trusting it as a join key.
func Canonical(value pyjson.Value) (string, bool) {
	if value == nil {
		return "", false
	}
	return written(volumeColumn, stripped(value))
}

// VolumeGUIDs returns every distinct volume GUID native carries, in first-seen
// order.
func VolumeGUIDs(native pyjson.Value) ([]string, error) {
	text, err := Text(native)
	if err != nil {
		return nil, err
	}
	return VolumeGUIDsIn(text), nil
}

// VolumeGUIDsIn is VolumeGUIDs over a record rendered by Text.
func VolumeGUIDsIn(text string) []string {
	if ascii(text) && !holds(text, "volume{") {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range volumeRE.FindAllStringSubmatch(text, -1) {
		out = add(out, seen, volumeColumn, m[1])
	}
	return out
}

// v1Time is the Unix time a matched version-1 GUID embeds.
func v1Time(m []string) float64 {
	ticks, _ := strconv.ParseUint(m[3]+m[2]+m[1], 16, 64)
	return float64(ticks)/1e7 - gregorianOffset
}

// hostMinted reports whether a version-1 GUID's time is one a host-minted id
// can carry.
func hostMinted(m []string) bool {
	t := v1Time(m)
	return V1TimeFloor <= t && t <= float64(now().UnixNano())/1e9+V1TimeSkew
}

// V1GUIDTime returns the Unix time embedded in a version-1 GUID, and false
// when guid is not one. It is not range-checked.
func V1GUIDTime(guid pyjson.Value) (float64, bool) {
	if guid == nil {
		return 0, false
	}
	m := v1GUIDRE.FindStringSubmatch(stripped(guid))
	if m == nil {
		return 0, false
	}
	return v1Time(m), true
}

// nodeToMAC returns a 12-hex node as a hardware MAC is written, and false when
// it is not one: a synthetic node, a node a well-known GUID bears, or one whose
// first octet has the multicast bit set.
func nodeToMAC(node string) (string, bool, error) {
	node = strings.ToLower(node)
	known, err := wellKnownNodes()
	if err != nil {
		return "", false, err
	}
	if nonMACNodes[node] || known[node] {
		return "", false, nil
	}
	first, err := strconv.ParseUint(node[0:2], 16, 8)
	if err != nil || first&1 == 1 {
		return "", false, nil
	}
	pairs := make([]string, 0, 6)
	for i := 0; i < 12; i += 2 {
		pairs = append(pairs, node[i:i+2])
	}
	mac, ok := written(macColumn, strings.Join(pairs, "-"))
	return mac, ok, nil
}

// MACFromV1GUID returns the NIC MAC embedded in a host-minted version-1 GUID,
// and false when guid is not one or its node is not a hardware MAC.
func MACFromV1GUID(guid pyjson.Value) (string, bool, error) {
	if guid == nil {
		return "", false, nil
	}
	m := v1GUIDRE.FindStringSubmatch(stripped(guid))
	if m == nil || !hostMinted(m) {
		return "", false, nil
	}
	return nodeToMAC(m[4])
}

// MACAddresses returns every distinct hardware MAC native carries: the literal
// ones first, then those embedded in a host-minted version-1 GUID, each group
// in first-seen order.
func MACAddresses(native pyjson.Value) ([]string, error) {
	text, err := Text(native)
	if err != nil {
		return nil, err
	}
	return MACAddressesIn(text)
}

// MACAddressesIn is MACAddresses over a record rendered by Text.
func MACAddressesIn(text string) ([]string, error) {
	literal, embedded := macShaped(text), v1Shaped(text)
	if !literal && !embedded {
		return nil, nil
	}
	var out []string
	seen := map[string]bool{}
	keep := func(node string) error {
		mac, ok, err := nodeToMAC(node)
		if err == nil && ok {
			out = distinct(out, seen, mac)
		}
		return err
	}
	for _, m := range matches(macLiteralRE, text, literal) {
		if err := keep(hexOnly.Replace(m[1])); err != nil {
			return nil, err
		}
	}
	for _, m := range matches(v1GUIDRE, text, embedded) {
		if !hostMinted(m) {
			continue
		}
		if err := keep(m[4]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// hexOnly takes out what is between the pairs of a MAC.
var hexOnly = strings.NewReplacer(":", "", "-", "")

// AsMAC returns value as a hardware MAC is written, and false when it is not
// one. Use it to check a stored mac_address before trusting it as a join key.
func AsMAC(value pyjson.Value) (string, bool, error) {
	if value == nil {
		return "", false, nil
	}
	mac, ok := written(macColumn, stripped(value))
	if !ok {
		return "", false, nil
	}
	return nodeToMAC(hexOnly.Replace(mac))
}

// isSerialChar reports whether c can follow the &0 suffix of a minted
// instance id (7&1e8dc766&0&0), which is not a hardware serial.
func isSerialChar(c byte) bool {
	return c == '&' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// DeviceSerials returns every distinct USB device serial native carries: the
// instance id of a USBSTOR device path, in first-seen order.
func DeviceSerials(native pyjson.Value) ([]string, error) {
	text, err := Text(native)
	if err != nil {
		return nil, err
	}
	return DeviceSerialsIn(text), nil
}

// DeviceSerialsIn is DeviceSerials over a record rendered by Text.
func DeviceSerialsIn(text string) []string {
	if ascii(text) && !(holds(text, "usbstor") && holds(text, "ven_")) {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for pos := 0; pos < len(text); {
		m := usbstorRE.FindStringSubmatchIndex(text[pos:])
		if m == nil {
			break
		}
		start, end := pos+m[0], pos+m[1]
		if end < len(text) && isSerialChar(text[end]) {
			pos = start + 1 // the lookahead fails here: try the next start
			continue
		}
		out = add(out, seen, serialColumn, text[pos+m[2]:pos+m[3]])
		pos = end
	}
	return out
}

// matches is every match of re in text, or none when a cheaper test has
// already shown there can be none.
func matches(re *regexp.Regexp, text string, possible bool) [][]string {
	if !possible {
		return nil
	}
	return re.FindAllStringSubmatch(text, -1)
}

// AsSerial returns value as a bare device serial is written, and false when it
// carries anything else, such as a separator. Use it to check a stored
// device_serial before trusting it as a join key.
func AsSerial(value pyjson.Value) (string, bool) {
	if value == nil {
		return "", false
	}
	return written(serialColumn, stripped(value))
}
