# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- CI is a thin caller of [BalrogsGate](https://github.com/Get-Sybers/BalrogsGate)
  v0.1.0 (`.github/workflows/ci.yml`, replacing `lint.yml`): the lint tier
  (every hook in `.github/.pre-commit-config.yaml` over every file — YAML, the
  Ansible controller manifest, workflows, editorconfig, secrets — a gitleaks
  scan of history, a comment budget and the PR-title check), the docs tier
  (Markdown, offline links, spelling), BalrogsGate's native Go gate over `go/`
  and `go/l1physical/`, and this repository's Python harness gate, all behind
  one `all_green` check. All CI configuration lives in `.github/`: the
  handbook's mandatory files (`.pre-commit-config.yaml`, `.yamllint`,
  `.markdownlint-cli2.yaml`, `lychee.toml`, `.gitleaks.toml`, `pinact.yaml`,
  `zizmor.yml`), `.golangci.yml`, `.ansible-lint`, `_typos.toml`,
  `.editorconfig-checker.json`, `SECURITY.md` and the `get_sybers.ci_deployment`
  manifest in `.github/ci-deployment/`; only `.editorconfig`, `.gitattributes`
  and `.gitignore`, which git and editors read from the root, stay there. Run
  the hooks with `prek run --config .github/.pre-commit-config.yaml`.
  Dependabot now also updates `go/l1physical`.
- The repository-level pieces of the get-sybers standard (DX_DFIR
  `docs/reference/build-and-test.md`): golangci-lint v2 over the Go engine
  (`.golangci.yml`, `make -C go lint`) in the `lint-and-test` workflow, with
  `all_green` as the one required status check; Dependabot (actions, the Go
  module and the Python inventory, weekly, grouped); `CODEOWNERS`, a security
  policy, a pull-request template, `.editorconfig` and `.gitattributes`.

### Changed

- The workflows run with a read-only token that is never persisted in the
  checkout, and superseded runs of the same ref are cancelled.

### Fixed

- The `model/sources/car` submodule points at upstream
  `https://github.com/mitre-attack/car` (the same pinned commit):
  `Get-Sybers/car` no longer exists, so every checkout with submodules, and
  with it CI, failed.
- Markdown across `docs/`, `go/`, `model/` and `rules/` passes markdownlint:
  table rows whose unescaped `|` dropped cells now escape it, wrapped lines
  that began with `+` no longer render as stray bullets, and code fences
  declare a language.
- The CAR build now reads the **flat lane layout** DX_DFIR's output flatten
  produces: `<lane>/<subtool>/<asset-id>.jsonl` — one file per (parser, evidence
  asset), named for the asset. Previously both source discovery
  (`_framework_sources`, `_evtx_sources`) and `route()` keyed on the old
  `<subtool>.jsonl` filename, so a file named for the asset matched nothing and
  no `car_*.jsonl` was written. `route()` now falls back to the `<subtool>/`
  parent directory, and `_framework_sources` yields one source per flat
  `<subtool>/<asset-id>.jsonl` file (the sub-tool set `_SUBTOOL_DIRS` derived
  from the `<tool>.jsonl` routes). The older nested
  `<subtool>/<item>/<subtool>.jsonl` tree still discovers unchanged.
- `tests/test_schema_wire.py` imported `from tests.test_stix import …`, but the
  suite runs with `pythonpath = ["tests"]` (every other helper import is
  top-level), so `tests` is not an importable package and collection of the
  WHOLE suite aborted with `ModuleNotFoundError` (pre-existing since #133).
  Switched to the top-level `from test_stix import …`; all 564 tests collect.
- The findings the new Go lint surfaced, none of which changes behaviour:
  `errors.As` for the `*strconv.NumError` check; the two `ir.json` writer
  calls explicitly discarded; a test local that shadowed the `max` builtin
  renamed; `d.i++`; a redundant nil check; comment spellings.

## [0.2.1] - 2026-10-03

The last release before this changelog was started; see the git history for
this and the earlier tags.

## [0.2.0] - 2026-10-03

## [0.1.0] - 2026-08-30

[Unreleased]: https://github.com/Get-Sybers/Byakugan/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Get-Sybers/Byakugan/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Get-Sybers/Byakugan/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Get-Sybers/Byakugan/releases/tag/v0.1.0
