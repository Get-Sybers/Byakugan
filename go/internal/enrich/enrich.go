package enrich

import (
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/Get-Sybers/Byakugan/go/internal/carmodel"
	"github.com/Get-Sybers/Byakugan/go/internal/nativeids"
	"github.com/Get-Sybers/Byakugan/go/internal/pyjson"
	"github.com/Get-Sybers/Byakugan/go/internal/record"
	"github.com/Get-Sybers/Byakugan/go/internal/rules"
)

// ruleSet is the part of relationships.yml the links work by.
type ruleSet struct {
	fromOwner      []string       // fields a spoke inherits from its owning process
	fromParent     *pyjson.Object // parent field -> the process field it fills
	fromFlow       *pyjson.Object // spoke field -> the flow field that fills it
	wellKnownLUIDs map[string]bool
	nullLUIDs      map[string]bool
	wellKnownSIDs  *pyjson.Object // SID -> canonical account name
	aliases        map[string]bool
}

func set(list []string) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, s := range list {
		m[s] = true
	}
	return m
}

func loadRules() (*ruleSet, error) {
	doc, err := rules.Load()
	if err != nil {
		return nil, err
	}
	r := &ruleSet{fromFlow: pyjson.NewObject()}
	lists := map[string][]string{}
	for name, path := range map[string][]string{
		"owner": {"inheritance", "from_owning_process"},
		"known": {"joins", "auth_session_luid", "well_known_luids"},
		"null":  {"joins", "auth_session_luid", "null_luids"},
	} {
		if lists[name], err = rules.Strings(doc, path...); err != nil {
			return nil, err
		}
	}
	r.fromOwner, r.wellKnownLUIDs = lists["owner"], set(lists["known"])
	r.nullLUIDs = set(lists["null"])
	accounts, err := rules.Accounts()
	if err != nil {
		return nil, err
	}
	aliases, err := rules.Strings(accounts, "canonical_aliases")
	if err != nil {
		return nil, err
	}
	r.aliases = set(aliases)
	var ok bool
	if r.fromParent, ok = rules.Get(doc, "inheritance", "from_parent_process").(*pyjson.Object); !ok {
		return nil, errors.New("rules: inheritance.from_parent_process is not an object")
	}
	if r.wellKnownSIDs, ok = rules.Get(accounts, "well_known_sids").(*pyjson.Object); !ok {
		return nil, errors.New("rules: accounts.well_known_sids is not an object")
	}
	if flow, isObj := rules.Get(doc, "inheritance", "from_owning_flow").(*pyjson.Object); isObj {
		r.fromFlow = flow
	}
	return r, nil
}

// linker carries what one Enrich call works with.
type linker struct {
	rules *ruleSet
	ix    *indexes
	// exits is when each process that has been asked about exited (nil for
	// one with no exit on record): a process is asked about once for every
	// row that names its pid, and neither its host nor its guid changes.
	exits map[*pyjson.Object]pyjson.Value
}

// fieldSets is, for each CAR object, the set of fields it has: a row inherits
// only into a field its object defines.
func fieldSets(model *carmodel.Model) map[string]map[string]bool {
	objects := model.Objects()
	sets := make(map[string]map[string]bool, len(objects))
	for _, o := range objects {
		sets[o.Name] = set(o.Fields)
	}
	return sets
}

// Enrich folds the events, links them and fills what they inherit, and returns
// the final list. It is enrich.enrich of byakugan/enrich.py: process is the
// hub, every join is scoped to one evidence host, and inheritance fills only
// what a row lacks. The events are changed in place.
func Enrich(events []*pyjson.Object) ([]*pyjson.Object, error) {
	model, err := carmodel.Load()
	if err != nil {
		return nil, err
	}
	rs, err := loadRules()
	if err != nil {
		return nil, err
	}
	if events, err = Fold(events, ""); err != nil {
		return nil, err
	}
	ix, err := buildIndexes(events)
	if err != nil {
		return nil, fmt.Errorf("enrich: %w", err)
	}
	l := &linker{rules: rs, ix: ix, exits: map[*pyjson.Object]pyjson.Value{}}
	sets := fieldSets(model)
	for i, ev := range events {
		name, _ := get(ev, "car_object").(string)
		fields, ok := sets[name]
		if !ok {
			return nil, fmt.Errorf("enrich: event %d: %s is not a CAR object", i, record.PyStr(get(ev, "car_object")))
		}
		if err := l.enrich(ev, name, fields); err != nil {
			return nil, fmt.Errorf("enrich: event %d: %w", i, err)
		}
	}
	return events, nil
}

// enrich runs every pass over one event, in the order the Python module runs
// them: later passes read what earlier ones wrote.
func (l *linker) enrich(ev *pyjson.Object, object string, fields map[string]bool) error {
	if err := liftNativeIDs(ev); err != nil {
		return err
	}
	if err := l.join(ev, object, fields); err != nil {
		return err
	}
	l.canonicalAccount(ev, fields)
	if isProcessCreate(ev) {
		return l.linkParent(ev, fields)
	}
	owner, err := l.linkOwner(ev, fields)
	if err != nil || object != "thread" {
		return err
	}
	return l.linkThreadTarget(ev, owner)
}

// join links an event to its session, its connection, its transfer or the
// process that ran it, whichever its object calls for.
func (l *linker) join(ev *pyjson.Object, object string, fields map[string]bool) error {
	var err error
	switch object {
	case "authentication":
		err = l.linkAuthSessions(ev)
	case "http", "file":
		err = l.linkSpokeToFlow(ev, fields)
	}
	if err == nil {
		err = l.pairBITSTransfer(ev)
	}
	if err != nil {
		return err
	}
	switch object {
	case "flow":
		return l.stampFlow(ev)
	case "file":
		return l.linkFileToProcess(ev)
	case "user_session":
		if is(ev, "car_action", "logout") || is(ev, "car_action", "disconnect") {
			return l.pairSessionLifecycle(ev)
		}
	}
	return nil
}

// stampFlow labels a flow with what DNS, the TLS server name and the
// certificate say about it. Each label is tried only if its index holds
// anything.
func (l *linker) stampFlow(ev *pyjson.Object) error {
	if len(l.ix.dns) > 0 {
		if err := l.stampResolvedFQDN(ev); err != nil {
			return err
		}
	}
	if len(l.ix.sni) > 0 {
		if err := l.stampSNI(ev); err != nil {
			return err
		}
	}
	if len(l.ix.certByFP) > 0 {
		return l.stampFlowCert(ev)
	}
	return nil
}

// liftNativeIDs lifts the volume GUID, the hardware MAC and the USB device
// serial out of native into their own columns: the cross-source keys MITRE CAR
// has no field for. Each fills only an empty column, with the first found.
// The record is rendered once for the three of them.
func liftNativeIDs(ev *pyjson.Object) error {
	var text string
	rendered := false
	for _, lift := range lifts {
		if record.Truthy(get(ev, lift.column)) {
			continue
		}
		if !rendered {
			var err error
			if text, err = nativeids.Text(get(ev, "_native")); err != nil {
				return err
			}
			rendered = true
		}
		found, err := lift.find(text)
		if err != nil {
			return err
		}
		if len(found) > 0 {
			ev.Set(lift.column, found[0])
		}
	}
	return nil
}

// lifts are the identifiers a row carries only as text, and the column each
// is lifted into.
var lifts = []struct {
	column string
	find   func(text string) ([]string, error)
}{
	{"volume_guid", func(text string) ([]string, error) { return nativeids.VolumeGUIDsIn(text), nil }},
	{"mac_address", nativeids.MACAddressesIn},
	{"device_serial", func(text string) ([]string, error) { return nativeids.DeviceSerialsIn(text), nil }},
}

// linkAuthSessions names, on an authentication, the session it opened
// (TargetLogonId, only when it succeeded) and the session it was asked from
// (SubjectLogonId). A match on a well-known LUID is only heuristic, because a
// LUID is unique per boot.
// sessionKeys are the native keys an authentication's sessions are linked
// under, by the side of the logon the session is on: the session's guid, and
// how sure the link is. They are written out in full, so that a search for a
// key finds where it is written.
var sessionKeys = map[string][2]string{
	"target":  {"target_session_guid", "target_session_link"},
	"subject": {"subject_session_guid", "subject_session_link"},
}

func (l *linker) linkAuthSessions(ev *pyjson.Object) error {
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	link := func(source, side string) error {
		v := get(nat, source)
		if !record.Truthy(v) {
			return nil
		}
		luid, err := logonID(v)
		if err != nil || luid == "" || l.rules.nullLUIDs[luid] {
			return err
		}
		sess, found, err := find(l.ix.sessions, get(ev, "source_host"), luid)
		if err != nil || !found {
			return err
		}
		tier := "definitive"
		if l.rules.wellKnownLUIDs[luid] {
			tier = "heuristic"
		}
		keys := sessionKeys[side]
		nat.Set(keys[0], get(sess, "guid"))
		nat.Set(keys[1], tier)
		return nil
	}
	if is(ev, "car_action", "success") {
		if err := link("TargetLogonId", "target"); err != nil {
			return err
		}
	}
	return link("SubjectLogonId", "subject")
}

// linkSpokeToFlow links a Zeek http or file row to its connection by the uid
// they share, and lets it inherit the connection context it lacks.
func (l *linker) linkSpokeToFlow(ev *pyjson.Object, fields map[string]bool) error {
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	uid := get(nat, "uid")
	if !record.Truthy(uid) {
		return nil
	}
	flow, found, err := find(l.ix.flows, get(ev, "source_host"), record.PyStr(uid))
	if err != nil || !found {
		return err
	}
	nat.Set("flow_guid", get(flow, "guid"))
	nat.Set("flow_link", "definitive")
	for _, dst := range l.rules.fromFlow.Keys() {
		src, _ := get(l.rules.fromFlow, dst).(string)
		if fields[dst] && missing(get(ev, dst)) && !missing(get(flow, src)) {
			ev.Set(dst, get(flow, src))
		}
	}
	return nil
}

// pairBITSTransfer closes a BITS transfer: a stop event is paired with the
// latest start of the same transfer at or before it, and both are cross-linked.
func (l *linker) pairBITSTransfer(ev *pyjson.Object) error {
	kind, err := bitsEvent(ev)
	if err != nil || kind != bitsStop {
		return err
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	starts, _, err := find(l.ix.bitsStarts, get(ev, "source_host"), lower(get(nat, "transferId")))
	if err != nil {
		return err
	}
	start, err := l.match(starts, get(ev, "timestamp"), false)
	if err != nil || start == nil {
		return err
	}
	nat.Set("transfer_start_guid", get(start, "guid"))
	nat.Set("transfer_link", "definitive")
	startNat, err := nativeOrEmpty(start)
	if err != nil {
		return err
	}
	startNat.Set("transfer_stop_guid", get(ev, "guid"))
	startNat.Set("transfer_end", get(ev, "timestamp"))
	startNat.Set("transfer_link", "definitive")
	return nil
}

// stampResolvedFQDN labels a flow's endpoints with the domain DNS resolved to
// that IP. A name the row already has is never overwritten.
func (l *linker) stampResolvedFQDN(ev *pyjson.Object) error {
	for _, end := range [][2]string{{"dest_fqdn", "dest_ip"}, {"src_fqdn", "src_ip"}} {
		ip := get(ev, end[1])
		if record.Truthy(get(ev, end[0])) || !record.Truthy(ip) {
			continue
		}
		address, ok, err := asColumn(end[1], ip)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		domain, _, err := find(l.ix.dns, get(ev, "source_host"), address)
		if err != nil {
			return err
		}
		if record.Truthy(domain) {
			ev.Set(end[0], domain)
		}
	}
	return nil
}

// stampSNI labels a flow with the server name its TLS handshake asked for,
// joined by the connection uid. It fills only an empty dest_fqdn.
func (l *linker) stampSNI(ev *pyjson.Object) error {
	if record.Truthy(get(ev, "dest_fqdn")) {
		return nil
	}
	uid, err := connectionUID(ev)
	if err != nil || !record.Truthy(uid) {
		return err
	}
	sni, _, err := find(l.ix.sni, get(ev, "source_host"), record.PyStr(uid))
	if err != nil {
		return err
	}
	if record.Truthy(sni) {
		ev.Set("dest_fqdn", sni)
	}
	return nil
}

// stampFlowCert puts the subject of the first known certificate in a TLS
// flow's chain into its native record.
func (l *linker) stampFlowCert(ev *pyjson.Object) error {
	if !is(ev, "application_protocol", "tls") {
		return nil
	}
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	chain, err := each(get(nat, "cert_chain_fps"))
	if err != nil {
		return err
	}
	for _, fp := range chain {
		if subject := l.ix.certByFP[record.PyStr(fp)]; record.Truthy(subject) {
			target, err := setdefaultNative(ev)
			if err != nil {
				return err
			}
			target.Set("server_cert_subject", subject)
			break
		}
	}
	return nil
}

// linkFileToProcess links a file to the process that executed that exact path
// on the same host (CAR-2014-02-001). Path equality is a heuristic, so the
// link goes into native.
func (l *linker) linkFileToProcess(ev *pyjson.Object) error {
	path := get(ev, "file_path")
	if !record.Truthy(path) {
		return nil
	}
	procs, _, err := find(l.ix.procByImage, get(ev, "source_host"), lower(path))
	if err != nil || len(procs) == 0 {
		return err
	}
	nat, err := setdefaultNative(ev)
	if err != nil {
		return err
	}
	nat.Set("executed_as_process_guid", get(procs[0], "guid"))
	nat.Set("executed_as_process_link", "heuristic")
	if len(procs) > 1 {
		nat.Set("executed_as_process_count", big.NewInt(int64(len(procs))))
	}
	return nil
}

// pairSessionLifecycle pairs a logout with the login it closes, by LUID or
// else by SessionID, and cross-links them. CAR has no session end field, so
// the end time goes into the login's native record.
func (l *linker) pairSessionLifecycle(ev *pyjson.Object) error {
	host := get(ev, "source_host")
	nat, err := setdefaultNative(ev)
	if err != nil {
		return err
	}
	var login *pyjson.Object
	if v := get(ev, "login_id"); record.Truthy(v) {
		luid, err := logonID(v)
		if err != nil {
			return err
		}
		if login, _, err = find(l.ix.loginLUID, host, luid); err != nil {
			return err
		}
	}
	if login == nil {
		if sid := get(nat, "SessionID"); !missing(sid) {
			if login, _, err = find(l.ix.loginSID, host, record.PyStr(sid)); err != nil {
				return err
			}
		}
	}
	if login == nil || login == ev {
		return nil
	}
	nat.Set("session_login_guid", get(login, "guid"))
	loginNat, err := setdefaultNative(login)
	if err != nil {
		return err
	}
	loginNat.Set("session_logout_guid", get(ev, "guid"))
	loginNat.Set("session_end", get(ev, "timestamp"))
	return nil
}

// canonicalAccount gives a well-known account (S-1-5-18 and its like) one
// name everywhere. It fills a blank user and replaces another rendering of the
// same account, never any other value: that value is evidence.
func (l *linker) canonicalAccount(ev *pyjson.Object, fields map[string]bool) {
	id := get(ev, "sid")
	if !record.Truthy(id) {
		id = get(ev, "uid")
	}
	if !record.Truthy(id) {
		id = ""
	}
	canonical := get(l.rules.wellKnownSIDs, record.PyStr(id))
	if !record.Truthy(canonical) || !fields["user"] {
		return
	}
	cur := get(ev, "user")
	if missing(cur) || l.rules.aliases[strings.ToLower(record.Strip(record.PyStr(cur)))] {
		ev.Set("user", canonical)
	}
}

// match is the process a PID means at time ts: the latest candidate created at
// or before ts that had not exited by then. A timestamped event that every
// candidate's window rules out matches nothing; only an event with no
// timestamp falls back to a single unambiguous candidate.
func (l *linker) match(candidates []*pyjson.Object, ts pyjson.Value, boundByExit bool) (*pyjson.Object, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	if !record.Truthy(ts) {
		if len(candidates) == 1 {
			return candidates[0], nil
		}
		return nil, nil
	}
	var eligible *pyjson.Object
	for _, c := range candidates {
		order, err := compare(timestampOrEmpty(c), ts)
		if err != nil {
			return nil, err
		}
		if order > 0 {
			continue
		}
		if boundByExit {
			alive, err := l.aliveAt(c, ts)
			if err != nil {
				return nil, err
			}
			if !alive {
				continue
			}
		}
		eligible = c
	}
	return eligible, nil
}

// aliveAt is false only when owner had terminated strictly before ts.
func (l *linker) aliveAt(owner *pyjson.Object, ts pyjson.Value) (bool, error) {
	exit, known := l.exits[owner]
	if !known {
		var err error
		if exit, _, err = find(l.ix.exits, get(owner, "source_host"), record.PyStr(get(owner, "guid"))); err != nil {
			return true, err
		}
		l.exits[owner] = exit
	}
	if !record.Truthy(exit) {
		return true, nil
	}
	order, err := compare(exit, ts)
	return order >= 0, err
}

// byPID looks up the processes created under pid on the event's host. ok is
// false when pid is not a number.
func (l *linker) byPID(ev *pyjson.Object, pid pyjson.Value) (rows []*pyjson.Object, ok bool, err error) {
	n, ok, err := toInt(pid)
	if err != nil || !ok {
		return nil, false, err
	}
	rows, _, err = find(l.ix.byPID, get(ev, "source_host"), n.Text(10))
	return rows, true, err
}

// linkParent links a process to its parent: by the parent guid the artefact
// carries (definitive), or else by parent pid and creation time (heuristic,
// because pids are reused). It then fills what the process inherits.
func (l *linker) linkParent(ev *pyjson.Object, fields map[string]bool) error {
	var parent *pyjson.Object
	var confidence pyjson.Value
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	if native := get(nat, "ParentProcessGuid"); record.Truthy(native) {
		if parent, _, err = find(l.ix.byGUID, get(ev, "source_host"), record.PyStr(native)); err != nil {
			return err
		}
		if parent != nil {
			confidence = "definitive"
		}
	}
	if parent == nil && get(ev, "parent_pid") != nil {
		confidence = nil
		rows, ok, err := l.byPID(ev, get(ev, "parent_pid"))
		if err != nil {
			return err
		}
		if ok {
			if parent, err = l.match(rows, get(ev, "timestamp"), true); err != nil {
				return err
			}
		}
		if parent != nil {
			confidence = "heuristic"
		}
	}
	if parent == nil || parent == ev {
		return nil
	}
	ev.Set("parent_guid", get(parent, "guid"))
	ev.Set("link_confidence", confidence)
	for _, src := range l.rules.fromParent.Keys() {
		dst, _ := get(l.rules.fromParent, src).(string)
		if fields[dst] && missing(get(ev, dst)) && !missing(get(parent, src)) {
			ev.Set(dst, get(parent, src))
		}
	}
	return nil
}

// linkOwner resolves the process that owns a spoke, in two tiers: the owning
// guid the artefact carries, where a process with that guid exists
// (definitive), or else the owning pid and the creation window (heuristic).
// The spoke then inherits the owner's context, for the fields it has and
// lacks.
func (l *linker) linkOwner(ev *pyjson.Object, fields map[string]bool) (*pyjson.Object, error) {
	var owner *pyjson.Object
	var err error
	confidence := "definitive"
	if native := get(ev, "owning_guid_native"); record.Truthy(native) {
		if owner, _, err = find(l.ix.byGUID, get(ev, "source_host"), record.PyStr(native)); err != nil {
			return nil, err
		}
	}
	if owner == nil && get(ev, "owning_pid") != nil {
		confidence = "heuristic"
		rows, ok, err := l.byPID(ev, get(ev, "owning_pid"))
		if err != nil || !ok {
			return nil, err
		}
		if owner, err = l.match(rows, get(ev, "timestamp"), true); err != nil {
			return nil, err
		}
	}
	if owner == nil {
		return nil, nil
	}
	ev.Set("owning_guid", get(owner, "guid"))
	ev.Set("link_confidence", confidence)
	for _, f := range l.rules.fromOwner {
		if fields[f] && missing(get(ev, f)) && !missing(get(owner, f)) {
			ev.Set(f, get(owner, f))
		}
	}
	return owner, nil
}

// linkThreadTarget names the process a CreateRemoteThread injected into. The
// owner, resolved before, is the acting source; the target is the other one.
func (l *linker) linkThreadTarget(ev, owner *pyjson.Object) error {
	nat, err := nativeOrEmpty(ev)
	if err != nil {
		return err
	}
	native := get(nat, "TargetProcessGuid")
	if !record.Truthy(native) {
		return nil
	}
	target, _, err := find(l.ix.byGUID, get(ev, "source_host"), record.PyStr(native))
	if err != nil || target == nil || target == owner {
		return err
	}
	into, err := setdefaultNative(ev)
	if err != nil {
		return err
	}
	into.Set("target_process_guid", get(target, "guid"))
	into.Set("target_process_link", "definitive")
	return nil
}
