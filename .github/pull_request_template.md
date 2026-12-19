<!-- The title becomes the squash commit: `type(scope): summary` (Conventional Commits). -->

## What and why

<!-- What changes, and the reasoning that is not in the diff. -->

## Checklist

- [ ] `make ci` is green locally: every drift gate, the Go gate and `pytest -q` (`make check`), golangci-lint and the prek hooks (`make lint`), links and spelling (`make docs-lint`) — the checks CI runs
- [ ] `CHANGELOG.md` has an entry under `## [Unreleased]` (Keep a Changelog)
- [ ] A model or projection change re-renders `elastic/` and `go/internal/ir/ir.json` (the drift checks gate it)
- [ ] No evidence, credentials or generated output is committed
- [ ] Documentation (`README.md`, `docs/`) matches the behaviour
