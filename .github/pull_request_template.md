<!-- The title becomes the squash commit: `type(scope): summary` (Conventional Commits). -->

## What and why

<!-- What changes, and the reasoning that is not in the diff. -->

## Checklist

- [ ] `prek run --config .github/.pre-commit-config.yaml --all-files` and `pytest -q` are green locally, and `go vet`, `go test` and `make lint` pass in `go/` and `go/l1physical/` (the checks CI runs)
- [ ] `CHANGELOG.md` has an entry under `## [Unreleased]` (Keep a Changelog)
- [ ] A model or projection change re-renders `elastic/` and `go/internal/ir/ir.json` (the drift checks gate it)
- [ ] No evidence, credentials or generated output is committed
- [ ] Documentation (`README.md`, `docs/`) matches the behaviour
