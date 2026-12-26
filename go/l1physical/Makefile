# The L1-physical registry module. It is its OWN Go module (own go.mod and
# go.sum, pulls modernc.org/sqlite) so the parse engine at ../ stays
# stdlib-only; `go` there never descends into it. `make conform` is the gate.
GO ?= go
PYTHON ?= python
GOLANGCI_CONFIG := ../../.github/.golangci.yml

.PHONY: build test vet fmt fmt-check tidy tidy-check ddl-check cross conform lint vuln

build: ## the module, and the registry reader's binary beside the engine's
	$(GO) build ./...
	$(GO) build -o ../bin/byakugan-l1physical ./cmd/byakugan-l1physical

test: ## go vet, then the tests
	$(GO) vet ./...
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt: ## gofmt -w (writes)
	gofmt -l -w .

fmt-check: ## fail if any Go file needs gofmt (gates)
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	$(GO) mod tidy

tidy-check: ## fail if go.mod or go.sum is not tidy
	$(GO) mod tidy -diff

# The embedded schema.sql is written by `python -m SSOT.utils.generator.l1physical_ddl`; the
# Python side owns the DDL.
ddl-check: ## fail if schema.sql has drifted from the DDL's source (SSOT/utils/generator/l1physical_ddl.py)
	cd ../.. && $(PYTHON) -m SSOT.utils.generator.l1physical_ddl --check

cross: ## the arm64 build CI also runs
	GOOS=linux GOARCH=arm64 $(GO) build ./...

conform: fmt-check tidy-check test ddl-check cross ## the gate
	@echo "go/l1physical: conform ok"

lint: ## golangci-lint with the repository's configuration
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint is not installed: see https://golangci-lint.run/docs/welcome/install/ (CI pins $$(sed -n '/golangci-lint$$/{n;s/^ *rev: *//p;}' ../../.github/.pre-commit-config.yaml))"; exit 1; }
	golangci-lint config verify --config $(GOLANGCI_CONFIG)
	golangci-lint run --config $(GOLANGCI_CONFIG) ./...

vuln: ## govulncheck against the current vulnerability database
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...
