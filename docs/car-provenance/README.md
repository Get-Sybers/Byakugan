# CAR property-provenance catalogue

> **Record of 2026-09-07**, with the audits made after it in the two folders
> beside these pages. The pages were written in DX_DFIR against the Python
> engine of that day, which the Go engine replaced on 2026-12-25, and nothing
> generates them. In the table below the counts are of that day, and a headline
> that has become false since is corrected and says what changed. The pages
> themselves are as they were written, each with a line at its top that says so.

For every MITRE CAR object and every canonical field, **every artefact/source
in the DFIR pipeline that can supply it** — grounded in the engine's maps of
that day (not the upstream CAR sensor cards, which overclaim), in Anamnesis's
memory maps, and in real processed evidence. What the pages have that no
generated page has: why a field is null, the caveats of each source, and what
was deliberately refused.

**What a path in these pages is now.** They cite the engine as it lay inside
a DX_DFIR checkout:

| the pages say | now |
| --- | --- |
| `byakugan/byakugan/mappings/<family>.py` | `go/internal/authoring/maps_<family>.go` |
| `byakugan/sources/*.yaml` | generated: [Model-Mapping.md](../ingest-sources/Model-Mapping.md) |
| `byakugan/byakugan/enrich.py`, `crosssource.py`, `normalize.py` | `go/internal/enrich`, `go/internal/crosssource`, `go/internal/normalize` |
| `byakugan/byakugan/relationships.yml` | `SSOT/model/relationships/relationships.yml` |
| `byakugan/third_party/car` | `SSOT/model/sources/car` |
| `car_data_model.json`, `model/car/objects/<object>.yml` | `SSOT/model/car/objects/<object>.yaml` |
| `byakugan/to-be-validated/` | [`docs/to-be-validated/`](../to-be-validated/README.md) |
| `Anamnesis …` | the [Anamnesis](https://github.com/Get-Sybers/Anamnesis) repository |

Two later audits are in folders of their own:
[lonewolf-fs-recheck/](lonewolf-fs-recheck/BACKLOG.md), what a dead disk can
fill that the engine did not take, and [crosslink/](crosslink/SUMMARY.md), the
values that join one artefact to another.

One file per object (all 13). Each has a per-field table
(`field | sources (source → native field) | action(s) | currently mapped? | confidence & caveats`)
plus a source×field coverage matrix.

| object | fields | active producers (2026-09-07) | headline |
| --- | ---: | ---: | --- |
| [process](process.md) | 29 | 13 (+1 inert) | `env_vars`/`uid` memory-only, `cwd` from Sysmon 1 and memory; `sid` from 4688/memory not Sysmon1; 67/102 analytics use it |
| [file](file.md) | 26 | 18 | best-covered; `timestomp`/`previous_creation_time` from $SI/$FN unused; 4663/5140 write path quarantined |
| [flow](flow.md) | 27 | 5 | endpoint identity (`exe`/`user`/`pid`) only from Sysmon 3 / memory / WFP 5156, never from pcap |
| [user_session](user_session.md) | 10 | 7 | `login_id` LUID is the cross-artefact join; `login_successful=false` unsourced (`lock` and `unlock` are mapped since, from 4800/4801) |
| [registry](registry.md) | 11 | 5 (+1 inert) | live writer (`pid`/`user`/`image_path`) only from Sysmon/4657; dead hives are honest nulls |
| [authentication](authentication.md) | 19 | 1 | two maps since (4624/4625/4672, and Kerberos 4768/4769/4771 with NTLM 4776); Zeek ssh/kerberos/ntlm and Linux auth unwired |
| [module](module.md) | 13 | 3 | `base_address` memory-only; injection (ldrmodules) + hash-hydration unused |
| [thread](thread.md) | 15 | 2 | stacks memory-only (TEB); `remote_create` Sysmon8; `src_tid`/`suspend`/`terminate` no-source |
| [service](service.md) | 10 | 3 | the registry `Services` key makes the object from a dead disk since (Plaso lane, as `metadata`); the RECmd lane is still registry-only; `pid` svcscan-only |
| [driver](driver.md) | 11 | 2 | `base_address` memory-only, hashes Sysmon6-only; `unload`/`pid` structural no-source |
| [socket](socket.md) | 10 | 1 | memory netscan → `listen` only; WFP 5158 (`bind`) inert; `remote_*`/`close` by-design no-source |
| [http](http.md) | 17 | 6 | zeek_http spine; UA→name/version/device unparsed; no analytic consumes http |
| [email](email.md) | 21 | 1 | zeek_smtp only, STARTTLS → empty in practice; needs a mail-store/server-log parser |

## How to read it

- **"currently mapped?"** is the gap column — a `NO` where a genuine source exists is a completeness gap (see [COMPLETENESS-BACKLOG.md](COMPLETENESS-BACKLOG.md)); a `NO` with no source is an **honest null** (documented, never faked).
- Grounded in the engine's maps and source manifests of 2026-09-07, `Anamnesis internal/normalize/mappings.yaml` (memory), `docs/to-be-validated/evtx_audit.yml` (the quarantined audit family), and the CAR data model.
- **Do not trust the upstream `*.yaml` `coverage_map`s** — the audit found driver/thread/flow sensor cards overclaim (`pid`, `src_tid`, `uid` listed but not on the wire).
- A row's "currently mapped?" is of 2026-09-07. Of the 170 gap rows that name a source, 26 have been mapped since: the list is in [COMPLETENESS-BACKLOG.md](COMPLETENESS-BACKLOG.md).

Made on 2026-09-07 by a per-object audit; §1 of [CAR-Extraction-Rules.md](../CAR-Extraction-Rules.md) (extract every field the artefact can supply) is the governing principle.
