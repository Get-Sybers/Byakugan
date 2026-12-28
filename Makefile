# Byakugan — the one entry point for building, regenerating and proving the
# repository. `make check` needs only Python and Go and is what to run before
# every push; `make ci` adds the linters CI runs. The Go targets live in
# go/Makefile, go/l1physical/Makefile and go/anamnesis/Makefile; this file
# calls them.
PYTHON ?= python
PREK_CONFIG := .github/.pre-commit-config.yaml
LINKML_LINT := $(PYTHON) -m linkml.linter.cli --config .github/linkmllint.yaml
GO_MODULES := go go/l1physical go/anamnesis

.DEFAULT_GOAL := help
.PHONY: help setup deps build regen drift golden test test-py test-go conform lint docs-lint check ci clean

help: ## list the targets
	@awk -F':.*## ' '/^[a-z-]+:.*## /{printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

setup: ## the CAR submodule, the dev install and the parse engine
	git submodule update --init SSOT/model/sources/car
	$(MAKE) deps
	$(MAKE) build

deps: ## the Python packages, each held to its checksums, and this package itself
	$(PYTHON) -m pip install --require-hashes -r requirements-build.txt
	$(PYTHON) -m pip install --require-hashes --no-build-isolation -r requirements-lock.txt
	$(PYTHON) -m pip install --no-deps --no-build-isolation -e .

build: ## the Go engine and its two SQLite readers (go/bin/)
	$(MAKE) -C go build
	$(MAKE) -C go/anamnesis build
	$(MAKE) -C go/l1physical build

# gen_sources, evidence_pages and sigma_fields read the maps that gen-ir writes, and gen-ir what the
# build writes: each comes after.
regen: ## regenerate every generated layer, in dependency order, then run drift
	$(PYTHON) -m SSOT.utils.generator.build
	$(PYTHON) SSOT/utils/generator/go_inputs.py
	$(MAKE) -C go gen-ir
	$(PYTHON) -m SSOT.utils.generator.gen_sources --write-go
	$(PYTHON) SSOT/utils/generator/sigma_fields.py
	$(PYTHON) -m SSOT.utils.generator.evidence_pages
	$(PYTHON) -m SSOT.utils.generator.relationship_pages
	$(PYTHON) -m SSOT.utils.generator.model_pages
	$(PYTHON) -m SSOT.utils.generator.l1physical_ddl
	$(MAKE) drift

# Not part of regen: the record is what the engine is held to, so it moves only
# when a change to what the engine writes is meant. Review the diff it leaves.
golden: build ## record again what the engine writes for the real sources (tests/golden/), after a change that is meant
	rm -rf tests/golden
	BYAKUGAN_RECORD_GOLDEN=1 $(PYTHON) -m pytest -q -p no:cacheprovider tests/test_go_*.py

drift: ## every drift gate and validator: the generated layers match their sources
	$(MAKE) -C go gen-ir-check ir-check
	$(MAKE) -C go/l1physical ddl-check
	$(LINKML_LINT) SSOT/model/byakugan.yaml
	$(LINKML_LINT) SSOT/model/relationships/rules.yaml
	$(LINKML_LINT) SSOT/model/spindle/registry.yaml
	$(LINKML_LINT) SSOT/model/schema/evidence.yaml
	$(PYTHON) -m SSOT.utils.generator.build --check
	$(PYTHON) -m SSOT.utils.generator.compat
	$(PYTHON) -m SSOT.utils.generator.gen_sources --check-go
	$(PYTHON) SSOT/utils/generator/go_inputs.py --check
	$(PYTHON) SSOT/utils/generator/sigma_fields.py --check
	$(PYTHON) -m SSOT.utils.generator.spindle
	$(PYTHON) -m SSOT.utils.generator.evidence_pages --check
	$(PYTHON) -m SSOT.utils.generator.relationship_pages --check
	$(PYTHON) -m SSOT.utils.generator.model_pages --check
	$(PYTHON) rules/validate.py > /dev/null

test-py: build ## the pytest suite (the CAR map tests drive the built engine)
	$(PYTHON) -m pytest -q

test-go: ## go vet and go test in every Go module
	@set -e; for m in $(GO_MODULES); do $(MAKE) -C $$m test; done

test: test-py test-go ## every test

conform: ## the Go gate in every module: gofmt, vet, tidy, build, test, arm64 build
	@set -e; for m in $(GO_MODULES); do $(MAKE) -C $$m conform; done

lint: ## golangci-lint in every Go module, then every prek hook (Markdown included)
	@set -e; for m in $(GO_MODULES); do $(MAKE) -C $$m lint; done
	@command -v prek >/dev/null 2>&1 || { echo "prek is not installed: uv tool install prek (or pipx install prek)"; exit 1; }
	prek run --config $(PREK_CONFIG) --all-files

docs-lint: ## offline links and anchors (lychee) and Markdown spelling (typos)
	@command -v lychee >/dev/null 2>&1 || { echo "lychee is not installed: https://lychee.cli.rs/installation/"; exit 1; }
	@command -v typos >/dev/null 2>&1 || { echo "typos is not installed: https://github.com/crate-ci/typos#install"; exit 1; }
	lychee --offline --include-fragments --no-progress --config .github/lychee.toml .
	git ls-files -z -- '*.md' | xargs -0 -r typos --format brief --force-exclude --config .github/_typos.toml --

check: drift conform test-py ## drift, the Go gate and pytest: needs only Python and Go
	@echo "check: ok"

ci: check lint docs-lint ## everything CI's all_green covers that can run locally
	@echo "ci: ok"

clean: ## remove the built engine
	$(MAKE) -C go clean
