"""Cross-source convergence — the optional end-stage over the aggregate (#41).

The isolation rule keeps every source's materialised tree self-contained (one
source, one set of car_<object>.jsonl files, enriched only within itself).
This stage is the deliberate, separate, scope-gated exception: it reads the
WHOLE case — every source's car_<object>.jsonl under a batch tree — and
CONVERGES rows that describe the SAME entity across sources, so a process seen
in an event log, in memory and on disk becomes one view holding every property
each artefact could supply (the log's `command_line`, memory's recovered
`command_line`/handles, amcache's `sha1_hash`, prefetch's run count). No
SQLite is read — every source's own working store lived only in memory for
the duration of its own build.

**Nothing per-source is mutated.** Convergence is additive: a merged property
view whose every field records WHICH source supplied it, plus the confidence the
join was made at. The per-source materialised trees stand exactly as they were.

Four tiers, honest about certainty (CAR-Relations §: a property may be
attributed across sources only via a key that identifies the same entity beyond
doubt; anything else is heuristic; what cannot be known is an honest null):

  definitive_record   same spindle identity across sources — `equatable_across_sources`
                      with equal `_v`: literally the SAME record two tools parsed
                      (EvtxECmd vs Plaso winevtx). A union.
  definitive_content  same content hash (sha256 > sha1 > md5): the SAME bytes —
                      the amcache/PE/memory file and the log process's binary.
  definitive_native_id  a canonical native identity mined from `native` that the
                      CAR guid columns (minted synthetic ids) never carried: a
                      globally-unique Volume{GUID} (B1 — USN ↔ evtx ↔ registry ↔
                      mount table ↔ cloud-sync), a hardware MAC (B3 — literal, or
                      the NIC MAC in a v1-GUID node, tying a LNK's DLT droid to a
                      NetworkList entry), or a USB device serial (B3 — the USBSTOR
                      iSerialNumber tying a stick across USBSTOR ↔ setupapi ↔
                      DeviceClasses ↔ MountedDevices ↔ EMDMgmt). Token/shape-gated so
                      COM CLSID/interface GUIDs, synthetic nodes and Windows-minted
                      instance ids (linkage noise) are never joined on.
  heuristic_image     same (host, image_path | exe basename): the same BINARY,
                      possibly a different process instance. A lead, never a
                      destructive merge — tagged heuristic so a consumer can weigh it.

The two host-scoped tiers (definitive_record, heuristic_image) need a host
that names a machine: a row whose `source_host` is empty or a shared default
joins nothing on them, so hostless sources never fuse into one phantom host.

**Which machine a row belongs to** is settled in this order (HostScope):
the host id the parser itself stamped on the record (`native.Host.MachineID`,
the imaged machine's MachineGuid); else the host id the case's L1-physical
registry records for the source's evidence asset; else the one host id the
registry lists the row's `source_host` label under; else the label itself.
One machine renders under a different `source_host` on every lane, so only a
host id lets its lanes join; a label the registry lists under two host ids
names no one machine and joins nothing.

    python -m byakugan.crosssource <case-dir> [--out FILE] [--registry DB]

"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys

from . import carmodel, l1physical, native_ids, spindle, store

# the strongest-to-weakest tiers; a converged group keeps the strongest that
# joined it (so a content-hash match outranks a mere image-path lead).
DEFINITIVE_RECORD = "definitive_record"
DEFINITIVE_CONTENT = "definitive_content"
DEFINITIVE_NATIVE_ID = "definitive_native_id"
HEURISTIC_IMAGE = "heuristic_image"
_TIER_RANK = {DEFINITIVE_RECORD: 0, DEFINITIVE_CONTENT: 1,
              DEFINITIVE_NATIVE_ID: 2, HEURISTIC_IMAGE: 3}

# objects that carry a content hash (a binary / file identity)
_HASHED = {"file", "process", "module", "driver"}
# A content hash is the SAME bytes whatever object it rode in on: a disk PE
# (file), a process's on-disk binary, a loaded module and a kernel driver of
# identical bytes are one content. Collapse these objects into a single content
# namespace so a pe_coff/file row's hash converges with — and hydrates — a
# module's / driver's sha256_hash (A4). Without this the bucket was object-
# scoped and only `process` folded into `file`, so a hashed disk PE never
# reached a `module`/`driver` row of the same bytes.
_CONTENT_BUCKET = {"process": "file", "module": "file", "driver": "file"}
# objects an image-path lead is meaningful for (they execute a binary)
_IMAGED = {"process", "service", "module", "driver"}
_HASH_FIELDS = ("sha256_hash", "sha1_hash", "md5_hash")
# header/provenance columns that are not converged as entity properties
_META = {"event_id", "_row_index", "car_object", "native", "_native", "_source",
         "link_confidence", "source_artefact"}


# Host values that name no machine: a blank, the parsers' "-" placeholder and
# the default name every unconfigured Linux image or appliance shares. Sources
# carrying one are unrelated until proven otherwise (CAR-CrossSource.md).
_NO_HOST = {"", "-", "localhost", "localhost.localdomain"}


def _basename(p) -> str:
    import re
    return re.split(r"[\\/]", str(p))[-1]


def _joinable_host(host) -> str | None:
    """`host` when it names a machine, else None. A host-scoped join key
    needs one: an empty or default host is un-joinable, never a match."""
    if host is None or str(host).strip().lower() in _NO_HOST:
        return None
    return host


class HostScope:
    """Host-identity reconciliation at read time (the L1-physical registry's
    R2): the stable host id behind a row, so one machine's lanes share a scope
    whatever each lane called it."""

    def __init__(self, hosts: dict[str, dict] | None = None):
        self.by_asset: dict[str, str] = {}
        self.by_label: dict[str, set[str]] = {}
        for host_id, group in (hosts or {}).items():
            if not host_id:                     # no host id: un-joinable, never fused
                continue
            for asset in group["assets"]:
                self.by_asset[asset] = host_id
            for label in group["labels"]:
                self.by_label.setdefault(label.casefold(), set()).add(host_id)

    @classmethod
    def from_registry(cls, db_path: str | None) -> "HostScope":
        """The scope a case's registry gives; an absent registry gives none."""
        if not db_path or not os.path.exists(db_path):
            return cls()
        conn = l1physical.connect(db_path)
        try:
            return cls(l1physical.reconcile_hosts(conn))
        finally:
            conn.close()

    def _asset_host(self, source: str) -> str | None:
        # a flat-lane source is named <lane>_<subtool>_<asset-id>
        hits = [a for a in self.by_asset if source == a or source.endswith("_" + a)]
        return self.by_asset[max(hits, key=len)] if hits else None

    def of(self, row: dict) -> str | None:
        """The host a row's host-scoped keys are scoped to, or None."""
        stamp = (row.get("native") or {}).get("Host")
        if isinstance(stamp, dict) and stamp.get("MachineID"):
            return str(stamp["MachineID"]).strip().lower()
        by_asset = self._asset_host(row.get("_source") or "")
        if by_asset:
            return by_asset
        label = _joinable_host(row.get("source_host"))
        if label is None:
            return None
        ids = self.by_label.get(str(label).casefold())
        if not ids:
            return label
        return next(iter(ids)) if len(ids) == 1 else None


# --- canonical native GUID join keys (B1) ---------------------------------- #
# Canonical {8-4-4-4-12} GUIDs survive only inside `native` text (the CAR guid
# columns hold minted synthetic ids), so the strongest real cross-source keys —
# the per-host MachineGuid and the per-volume Volume{GUID} — are never joined on.
# Mine them back out, but PRECISELY: each is gated by its own literal token
# (`MachineGuid`, `Volume{`) so the ubiquitous COM CLSID/interface GUIDs (pure
# noise for linkage) are never picked up. Values are case-folded — real data
# mixes `09931F21…`/`09931f21…`. A MachineGuid IS the host identity and a volume
# GUID is globally unique, so both keys are host- AND object-independent (a
# registry row, a USN change and an event-log row of the same volume converge).
def _native_ids(row: dict) -> list[tuple[str, str]]:
    """The canonical native join keys a row carries, as (class, value) with the
    value normalised. Three high-precision classes — a globally-unique `volume`
    GUID, a hardware `mac` address (literal or v1-GUID-embedded) and a USB device
    `serial` (the USBSTOR iSerialNumber) — never a bare GUID (the ubiquitous COM
    CLSID/interface GUIDs are linkage noise).

    Each prefers its first-class column (enrich lifts it there) but only when it
    VALIDATES — a malformed or unexpected column value must not mint a bogus
    join; otherwise it falls back to mining `native` (also the path for rows
    written before the columns existed). The extractors live in `native_ids` so
    enrich and this stage share one precision rule."""
    keys: list[tuple[str, str]] = []
    vol = native_ids.canonical(row.get("volume_guid"))
    for v in ([vol] if vol else native_ids.volume_guids(row.get("native"))):
        keys.append(("volume", v))
    mac = native_ids.as_mac(row.get("mac_address"))
    for m in ([mac] if mac else native_ids.mac_addresses(row.get("native"))):
        keys.append(("mac", m))
    ser = native_ids.as_serial(row.get("device_serial"))
    for s in ([ser] if ser else native_ids.device_serials(row.get("native"))):
        keys.append(("serial", s))
    return keys


def _find_stores(case_dir: str) -> list[str]:
    """The source directories under a case tree, each holding a materialised
    CAR tree (car_<object>.jsonl)."""
    if glob.glob(os.path.join(case_dir, "car_*.jsonl")):
        return [case_dir]
    return sorted({os.path.dirname(p)
                   for p in glob.glob(os.path.join(case_dir, "**", "car_*.jsonl"),
                                      recursive=True)})


def _load_case(case_dir: str) -> dict[str, list[dict]]:
    """{source_name: [rows]} for every source's materialised tree under the
    case. A row is a dict with its canonical columns + `native` (a dict),
    tagged with its source — walked from car_<object>.jsonl (store.read_object_jsonl),
    no SQLite anywhere."""
    out: dict[str, list[dict]] = {}
    for d in _find_stores(case_dir):
        source = os.path.basename(d.rstrip("/")) or d
        rows: list[dict] = []
        for obj in carmodel.load():
            # `_row_index`: a per-(source, object) ordinal — the read-back
            # replacement for the old car.db's SQLite `event_id` autoincrement
            # (itself only ever unique within one object's table), so
            # converge()'s member-set de-dup can still tell two distinct rows
            # of the same source+object apart, including guid-less ones.
            for i, row in enumerate(store.read_object_jsonl(d, obj)):
                row["_source"] = source
                row["_row_index"] = i
                if not isinstance(row.get("native"), dict):
                    row["native"] = {}
                rows.append(row)
        out[source] = rows
    return out


def _content_hash(row: dict) -> tuple[str, str] | None:
    """The strongest content hash a row carries (sha256 > sha1 > md5)."""
    for f in _HASH_FIELDS:
        v = row.get(f) or (row.get("native") or {}).get(f)
        if v:
            return f, str(v).lower()
    return None


def _image_key(row: dict) -> str | None:
    """The binary a row executes, as a host-local lead key: the image_path's
    basename, else the exe's (already a name or a path)."""
    v = row.get("image_path") or row.get("exe")
    return _basename(v).lower() if v else None


def _keys(row: dict, scope: HostScope | None = None) -> list[tuple[str, tuple]]:
    """The convergence keys a row participates in, strongest first."""
    keys: list[tuple[str, tuple]] = []
    obj = row["car_object"]
    host = (scope or HostScope()).of(row)
    if host is not None and spindle.equatable_across_sources(row):
        # same record across sources: host + object + guid (+ version via the key)
        ver = (row.get("native") or {}).get("spindle_key", {})
        v = ver.get("_v") if isinstance(ver, dict) else None
        keys.append((DEFINITIVE_RECORD, (host, obj, str(row.get("guid")), v)))
    if obj in _HASHED:
        h = _content_hash(row)
        if h:
            # content identity is host- AND object-independent (the same bytes
            # anywhere, in whatever object they rode in on) — file / process /
            # module / driver share one content bucket
            keys.append((DEFINITIVE_CONTENT, (_CONTENT_BUCKET.get(obj, obj), *h)))
    for cls, val in _native_ids(row):
        # a canonical native GUID bridges any object on any source (the volume
        # a USN change and a registry mount both name; the host a MachineGuid
        # identifies) — keyed on (class, value), host- and object-independent
        keys.append((DEFINITIVE_NATIVE_ID, (cls, val)))
    if host is not None and obj in _IMAGED:
        ik = _image_key(row)
        if ik:
            keys.append((HEURISTIC_IMAGE, (host, obj, ik)))
    return keys


def _merge_properties(rows: list[dict]) -> tuple[dict, dict]:
    """Union the rows' canonical properties into one view; each property records
    which source(s) supplied it, and disagreements are kept (never silently
    collapsed) — the literal 'grab different properties from different
    artefacts'. Returns (properties, conflicts)."""
    props: dict[str, dict] = {}
    conflicts: dict[str, list] = {}
    for row in rows:
        src = row["_source"]
        for k, v in row.items():
            if k in _META or v in (None, ""):
                continue
            if k not in props:
                props[k] = {"value": v, "from": [src]}
            elif str(props[k]["value"]) == str(v):
                if src not in props[k]["from"]:
                    props[k]["from"].append(src)
            else:
                conflicts.setdefault(k, [{"value": props[k]["value"],
                                          "from": list(props[k]["from"])}])
                conflicts[k].append({"value": v, "from": [src]})
    return props, conflicts


def registry_path(case_dir: str) -> str | None:
    """The case's L1-physical registry, when one sits in the case directory."""
    path = os.path.join(case_dir, l1physical.DB_FILE_NAME)
    return path if os.path.exists(path) else None


def converge(case_dir: str, registry: str | None = None) -> list[dict]:
    """Every cross-source convergence in the case: a group of rows from ≥2
    DIFFERENT sources that describe the same entity, with the merged property
    view and the tier it was joined at (the strongest tier wins a group).
    `registry` is the case's L1-physical registry (default: the one in
    `case_dir`, if any); host identity is reconciled over it."""
    by_source = _load_case(case_dir)
    scope = HostScope.from_registry(registry or registry_path(case_dir))
    # bucket every row under each key it participates in
    buckets: dict[tuple[str, tuple], list[dict]] = {}
    for rows in by_source.values():
        for row in rows:
            for key in _keys(row, scope):
                buckets.setdefault(key, []).append(row)

    converged: list[dict] = []
    seen: set[frozenset] = set()               # a member-set emitted once, at its strongest tier
    for (tier, kv), rows in sorted(buckets.items(), key=lambda kv: _TIER_RANK[kv[0][0]]):
        sources = {r["_source"] for r in rows}
        if len(sources) < 2:                   # not cross-source
            continue
        member = frozenset((r["_source"], r.get("_row_index"), r["car_object"]) for r in rows)
        if member in seen:                     # already emitted at a stronger tier
            continue
        seen.add(member)
        props, conflicts = _merge_properties(rows)
        members: dict[str, list] = {}
        for r in rows:
            members.setdefault(r["_source"], []).append(r.get("guid"))
        # A content-hash or native-GUID group may legitimately hold MIXED
        # car_objects (the same bytes seen as a disk `file`, a running `process`,
        # a `module` and a `driver`; or a `registry` row and a `file` USN change
        # sharing one volume GUID), so `rows[0]` would label the group
        # non-deterministically by iteration order. Label it from the join key
        # where the key names an object: the content bucket object (`kv[0]`) for
        # a content join; the shared object component (`kv[1]`) for a record/image
        # join; and for a native-GUID bridge — whose key is (class, value), not an
        # object — the deterministic first member object. `car_objects` always
        # carries the full folded set so nothing is lost.
        objects_here = sorted({r["car_object"] for r in rows})
        if tier == DEFINITIVE_CONTENT:
            group_object = kv[0]
        elif tier == DEFINITIVE_NATIVE_ID:
            group_object = objects_here[0]
        else:
            group_object = kv[1]
        converged.append({
            "car_object": group_object,
            "car_objects": objects_here,
            "tier": tier,
            "join_key": list(kv),
            "sources": sorted(sources),
            "members": members,
            "properties": props,
            "conflicts": conflicts,
            "property_sources": {k: v["from"] for k, v in props.items()},
        })
    return converged


def write_jsonl(rows: list[dict], out: str) -> int:
    with open(out, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, default=str) + "\n")
    return len(rows)


def summary(converged: list[dict]) -> dict:
    import collections
    by_tier = collections.Counter(c["tier"] for c in converged)
    by_object = collections.Counter(c["car_object"] for c in converged)
    return {"convergences": len(converged),
            "by_tier": dict(by_tier), "by_object": dict(by_object)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="byakugan.crosssource",
        description="cross-source convergence over a case's aggregate materialised CAR trees")
    ap.add_argument("case_dir", help="a batch output tree (one <source>/car_<object>.jsonl set per source)")
    ap.add_argument("--out", help="output path (default: <case_dir>/crosssource.jsonl)")
    ap.add_argument("--registry", help="the case's L1-physical registry "
                    f"(default: <case_dir>/{l1physical.DB_FILE_NAME}, when present)")
    a = ap.parse_args(argv)
    converged = converge(a.case_dir, a.registry)
    out = a.out or os.path.join(a.case_dir, "crosssource.jsonl")
    write_jsonl(converged, out)
    rep = summary(converged)
    rep["case_dir"] = a.case_dir
    rep["out"] = out
    json.dump(rep, sys.stdout, default=str)
    sys.stdout.write("\n")
    return 0 if converged else 1


if __name__ == "__main__":
    raise SystemExit(main())
