package enrich

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
)

// indexes are the lookups enrichment builds once over the folded events. Every
// join is scoped to one evidence host: the key always starts with source_host.
// The certificate index is the exception, because a certificate is the same
// certificate wherever it is seen.
type indexes struct {
	byGUID      map[string]*pyjson.Object   // (host, guid) -> process create
	byPID       map[string][]*pyjson.Object // (host, pid) -> process creates, oldest first
	exits       map[string]pyjson.Value     // (host, guid) -> earliest terminate time
	sessions    map[string]*pyjson.Object   // (host, LUID) -> user_session
	flows       map[string]*pyjson.Object   // (host, zeek uid) -> flow
	loginLUID   map[string]*pyjson.Object   // (host, LUID) -> session login
	loginSID    map[string]*pyjson.Object   // (host, SessionID) -> session login
	procByImage map[string][]*pyjson.Object // (host, lower image path) -> process creates
	dns         map[string]pyjson.Value     // (host, ip) -> the domain DNS resolved to it
	sni         map[string]pyjson.Value     // (host, zeek uid) -> the SNI of that connection
	certByFP    map[string]pyjson.Value     // fingerprint -> certificate subject
	bitsStarts  map[string][]*pyjson.Object // (host, lower transferId) -> BITS starts, oldest first
}

const (
	bitsStart = 59
	bitsStop  = 60
)

func is(ev *pyjson.Object, key, want string) bool {
	s, ok := get(ev, key).(string)
	return ok && s == want
}

func isProcessCreate(ev *pyjson.Object) bool {
	return is(ev, "car_object", "process") && is(ev, "car_action", "create")
}

// put stores v under the key of (host, part) unless the key can match nothing.
func put[V any](m map[string]V, ev *pyjson.Object, part string, v V, keepFirst bool) error {
	k, err := hostKey(get(ev, "source_host"), part)
	if errors.Is(err, errNoKey) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, has := m[k]; !has || !keepFirst {
		m[k] = v
	}
	return nil
}

// find looks up (host, part); found is false when it is absent.
func find[V any](m map[string]V, host pyjson.Value, part string) (v V, found bool, err error) {
	k, err := hostKey(host, part)
	if errors.Is(err, errNoKey) {
		return v, false, nil
	}
	if err != nil {
		return v, false, err
	}
	v, found = m[k]
	return v, found, nil
}

// connectionUID is Python's `ev.get("guid") or (ev.get("_native") or {}).get("uid")`.
func connectionUID(ev *pyjson.Object) (pyjson.Value, error) {
	if guid := get(ev, "guid"); record.Truthy(guid) {
		return guid, nil
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return nil, err
	}
	return get(nat, "uid"), nil
}

// bitsEvent is the BITS-Client event id of an evtx_bits row that names its
// transfer (59 start, 60 stop), and 0 for any other row.
func bitsEvent(ev *pyjson.Object) (int, error) {
	if !is(ev, "source_artefact", "evtx_bits") {
		return 0, nil
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return 0, err
	}
	eid, ok, err := toInt(get(nat, "EventId"))
	if err != nil || !ok || !record.Truthy(get(nat, "transferId")) {
		return 0, err
	}
	for _, want := range []int64{bitsStart, bitsStop} {
		if eid.Cmp(big.NewInt(want)) == 0 {
			return int(want), nil
		}
	}
	return 0, nil
}

func buildIndexes(events []*pyjson.Object) (*indexes, error) {
	ix := &indexes{
		byGUID: map[string]*pyjson.Object{}, byPID: map[string][]*pyjson.Object{},
		exits: map[string]pyjson.Value{}, sessions: map[string]*pyjson.Object{},
		flows: map[string]*pyjson.Object{}, loginLUID: map[string]*pyjson.Object{},
		loginSID: map[string]*pyjson.Object{}, procByImage: map[string][]*pyjson.Object{},
		dns: map[string]pyjson.Value{}, sni: map[string]pyjson.Value{},
		certByFP: map[string]pyjson.Value{}, bitsStarts: map[string][]*pyjson.Object{},
	}
	adders := []func(*pyjson.Object) error{
		ix.addProcess, ix.addExit, ix.addSession, ix.addFlow, ix.addDNS, ix.addSNI,
		ix.addCertificate, ix.addBITSStart,
	}
	for i, ev := range events {
		for _, add := range adders {
			if err := add(ev); err != nil {
				return nil, fmt.Errorf("event %d: %w", i, err)
			}
		}
	}
	for _, lists := range []map[string][]*pyjson.Object{ix.byPID, ix.bitsStarts} {
		for _, rows := range lists {
			if err := sortByTimestamp(rows); err != nil {
				return nil, err
			}
		}
	}
	return ix, nil
}

// appendTo appends ev to the list under (host, part).
func appendTo(m map[string][]*pyjson.Object, ev *pyjson.Object, part string) error {
	rows, _, err := find(m, get(ev, "source_host"), part)
	if err != nil {
		return err
	}
	return put(m, ev, part, append(rows, ev), false)
}

func (ix *indexes) addProcess(ev *pyjson.Object) error {
	if !isProcessCreate(ev) {
		return nil
	}
	if guid := get(ev, "guid"); record.Truthy(guid) {
		if err := put(ix.byGUID, ev, record.PyStr(guid), ev, false); err != nil {
			return err
		}
	}
	if pid, ok, err := toInt(get(ev, "pid")); err != nil {
		return err
	} else if ok {
		if err := appendTo(ix.byPID, ev, pid.Text(10)); err != nil {
			return err
		}
	}
	// A file whose path is a process's image path is the binary it executed.
	image := get(ev, "image_path")
	if !record.Truthy(image) {
		image = get(ev, "exe")
	}
	if record.Truthy(image) {
		return appendTo(ix.procByImage, ev, lower(image))
	}
	return nil
}

// addExit keeps the earliest terminate time of a process, so that a pid match
// can refuse an owner that had already exited.
func (ix *indexes) addExit(ev *pyjson.Object) error {
	guid := get(ev, "guid")
	if !is(ev, "car_object", "process") || !record.Truthy(guid) ||
		(!is(ev, "car_action", "terminate") && !is(ev, "car_action", "exit")) {
		return nil
	}
	ts := timestampOrEmpty(ev)
	prior, has, err := find(ix.exits, get(ev, "source_host"), record.PyStr(guid))
	if err != nil {
		return err
	}
	if has {
		if !record.Truthy(ts) {
			return nil
		}
		if c, err := compare(ts, prior); err != nil || c >= 0 {
			return err
		}
	}
	return put(ix.exits, ev, record.PyStr(guid), ts, false)
}

func (ix *indexes) addSession(ev *pyjson.Object) error {
	if !is(ev, "car_object", "user_session") {
		return nil
	}
	luid := ""
	if v := get(ev, "login_id"); record.Truthy(v) {
		var err error
		if luid, err = logonID(v); err != nil {
			return err
		}
		if err := put(ix.sessions, ev, luid, ev, false); err != nil {
			return err
		}
	}
	if !is(ev, "car_action", "login") && !is(ev, "car_action", "reconnect") && !is(ev, "car_action", "unlock") {
		return nil
	}
	if luid != "" {
		if err := put(ix.loginLUID, ev, luid, ev, true); err != nil {
			return err
		}
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	if sid := get(nat, "SessionID"); !missing(sid) {
		return put(ix.loginSID, ev, record.PyStr(sid), ev, true)
	}
	return nil
}

// addFlow indexes a flow by the Zeek connection uid that conn, http and files
// rows all carry: the first flow of a uid wins.
func (ix *indexes) addFlow(ev *pyjson.Object) error {
	if !is(ev, "car_object", "flow") {
		return nil
	}
	uid, err := connectionUID(ev)
	if err != nil || !record.Truthy(uid) {
		return err
	}
	return put(ix.flows, ev, record.PyStr(uid), ev, true)
}

// addDNS records, from a zeek_dns row, the domain each answered IP resolved
// from. The first resolution of an IP wins.
func (ix *indexes) addDNS(ev *pyjson.Object) error {
	domain := get(ev, "fqdn")
	if !is(ev, "source_artefact", "zeek_dns") || !record.Truthy(domain) {
		return nil
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	answers, err := each(get(nat, "answers"))
	if err != nil {
		return err
	}
	for _, a := range answers {
		ip, ok, err := asColumn("dest_ip", a)
		if err != nil {
			return err
		}
		if !ok {
			continue // a name, or a text
		}
		if err := put(ix.dns, ev, ip, domain, true); err != nil {
			return err
		}
	}
	return nil
}

// addSNI records, from a zeek_ssl row, the server name its connection asked for.
func (ix *indexes) addSNI(ev *pyjson.Object) error {
	sni := get(ev, "dest_fqdn")
	if !is(ev, "source_artefact", "zeek_ssl") || !record.Truthy(sni) {
		return nil
	}
	uid, err := connectionUID(ev)
	if err != nil || !record.Truthy(uid) {
		return err
	}
	return put(ix.sni, ev, record.PyStr(uid), sni, true)
}

func (ix *indexes) addCertificate(ev *pyjson.Object) error {
	if !is(ev, "source_artefact", "zeek_x509") {
		return nil
	}
	fp := get(ev, "guid")
	if !record.Truthy(fp) {
		fp = get(ev, "sha256_hash")
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	subject := get(nat, "certificate.subject")
	if !record.Truthy(fp) || !record.Truthy(subject) {
		return nil
	}
	if _, has := ix.certByFP[record.PyStr(fp)]; !has {
		ix.certByFP[record.PyStr(fp)] = subject
	}
	return nil
}

func (ix *indexes) addBITSStart(ev *pyjson.Object) error {
	kind, err := bitsEvent(ev)
	if err != nil || kind != bitsStart {
		return err
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	return appendTo(ix.bitsStarts, ev, lower(get(nat, "transferId")))
}
