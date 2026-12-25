# The data model, as a Go module of its own for programs outside the engine
# (Anamnesis imports it). It has no dependency and builds no binary; `go` at
# ../ never descends into it. `make conform` is the gate.

GO ?= go
GOLANGCI_CONFIG := ../../.github/.golangci.yml

.PHONY: build test vet fmt fmt-check tidy tidy-check cross conform lint vuln

build: ## the package (it has no binary)
	$(GO) build ./...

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

tidy-check: ## fail if go.mod is not tidy
	$(GO) mod tidy -diff

cross: ## the arm64 build CI also runs
	GOOS=linux GOARCH=arm64 $(GO) build ./...

conform: fmt-check tidy-check test cross ## the gate
	@echo "go/carmodel: conform ok"

lint: ## golangci-lint with the repository's configuration
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint is not installed: see https://golangci-lint.run/docs/welcome/install/"; exit 1; }
	golangci-lint config verify --config $(GOLANGCI_CONFIG)
	golangci-lint run --config $(GOLANGCI_CONFIG) ./...

vuln: ## govulncheck against the current vulnerability database
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...
