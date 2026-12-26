# The parse engine's module. `make conform` is the gate: what CI's Go gate
# runs here, plus the two IR checks. The repository root's Makefile calls
# these; ../.github/.pre-commit-config.yaml pins the golangci-lint version.
GO ?= go
BINARY := bin/byakugan-parse
COMMAND := bin/byakugan
# what `byakugan --version` says where BYAKUGAN_VERSION does not: the package's version
VERSION := $(shell sed -n 's/^version *= *"\(.*\)"/\1/p' ../pyproject.toml)
IR := internal/ir/ir.json
GOLANGCI_CONFIG := ../.github/.golangci.yml

.PHONY: build test vet fmt fmt-check tidy tidy-check generate gen-ir gen-ir-check ir-check cross conform lint vuln clean

build: ## the engine's stage binary and its container command, with the committed ir.json embedded
	$(GO) build -o $(BINARY) ./cmd/byakugan-parse
	$(GO) build -ldflags "-X github.com/Get-Sybers/Byakugan/go/internal/contract.Version=$(VERSION)" -o $(COMMAND) ./cmd/byakugan

test: ## go vet, then the tests
	$(GO) vet ./...
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt: ## gofmt -w (writes)
	gofmt -l -w ./carmodel ./cmd ./internal

fmt-check: ## fail if any Go file needs gofmt (gates)
	@out=$$(gofmt -l ./carmodel ./cmd ./internal); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	$(GO) mod tidy

tidy-check: ## fail if go.mod is not tidy (the module is stdlib-only: no go.sum)
	$(GO) mod tidy -diff

# The engine embeds ir.json, so it is built twice: once to compile the
# authoring tables that write the file, once more to embed what was written.
# Without the second build the binary still carries the old IR.
gen-ir: build ## re-serialise ir.json from internal/authoring, then rebuild around it
	./$(BINARY) gen-ir --out $(IR)
	$(GO) build -o $(BINARY) ./cmd/byakugan-parse

generate: gen-ir ## the standard name for gen-ir

gen-ir-check: build ## fail if ir.json has drifted from the authoring tables
	./$(BINARY) gen-ir --check $(IR)

ir-check: build ## fail if the embedded IR is stale or a predicate has no Go port
	./$(BINARY) ir-check --in $(IR)

cross: ## the arm64 build CI also runs
	GOOS=linux GOARCH=arm64 $(GO) build ./...

conform: fmt-check tidy-check test gen-ir-check ir-check cross ## the gate
	@echo "go: conform ok"

lint: ## golangci-lint with the repository's configuration
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint is not installed: see https://golangci-lint.run/docs/welcome/install/ (CI pins $$(sed -n '/golangci-lint$$/{n;s/^ *rev: *//p;}' ../.github/.pre-commit-config.yaml))"; exit 1; }
	golangci-lint config verify --config $(GOLANGCI_CONFIG)
	golangci-lint run --config $(GOLANGCI_CONFIG) ./...

vuln: ## govulncheck against the current vulnerability database
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...

clean:
	rm -rf bin
