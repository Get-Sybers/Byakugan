# Byakugan — the one entry point for building, regenerating and proving the
# repository. `make check` needs only Python and Go and is what to run before
# every push; `make ci` adds the linters CI runs. The Go targets live in
# go/Makefile, go/l1physical/Makefile and go/anamnesis/Makefile; this file
# calls them.
PYTHON ?= python
PREK_CONFIG := .github/.pre-commit-config.yaml
GO_MODULES := go go/l1physical go/anamnesis

.DEFAULT_GOAL := help
.PHONY: help setup build regen drift test test-py test-go conform lint docs-lint check ci clean

help: ## list the targets
	@awk -F':.*## ' '/^[a-z-]+:.*## /{printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

setup: ## the CAR submodule, the dev install and the parse engine
	git submodule update --init SSOT/model/sources/car
	$(PYTHON) -m pip install -e '.[dev]'
	$(MAKE) build

build: ## the Go engine and its two SQLite readers (go/bin/)
	$(MAKE) -C go build
	$(MAKE) -C go/anamnesis build
	$(MAKE) -C go/l1physical build

# SSOT/model/generate.py comes before schema_gen: schema_gen reads the SSOT/model/car,
# SSOT/model/superset and SSOT/model/relationships snapshots it writes.
regen: ## regenerate every generated layer, in dependency order, then run drift
	$(PYTHON) -m byakugan.build_data_model --write-go-model
	$(PYTHON) -m byakugan.gen_sources --write-go
	$(PYTHON) SSOT/utils/generator/go_inputs.py
	$(MAKE) -C go gen-ir
	$(PYTHON) SSOT/utils/generator/sigma_fields.py
	$(PYTHON) tests/gen_go_store_vectors.py
	$(PYTHON) tests/gen_go_anamnesis_vectors.py
	$(PYTHON) tests/gen_go_fold_vectors.py
	$(PYTHON) tests/gen_go_nativeids_vectors.py
	$(PYTHON) tests/gen_go_enrich_vectors.py
	$(PYTHON) tests/gen_go_superset_vectors.py
	$(PYTHON) tests/gen_go_derive_vectors.py
	$(PYTHON) tests/gen_go_pipeline_vectors.py
	$(PYTHON) tests/gen_go_verify_vectors.py
	$(PYTHON) tests/gen_go_timeline_vectors.py
	$(PYTHON) tests/gen_go_crosssource_vectors.py
	$(PYTHON) tests/gen_go_analytics_vectors.py
	$(PYTHON) tests/gen_go_sigma_vectors.py
	$(PYTHON) SSOT/model/generate.py
	$(PYTHON) -m byakugan.schema_gen
	$(PYTHON) SSOT/model/projection/render_elastic.py
	$(MAKE) drift

drift: ## every drift gate and validator: the generated layers match their sources
	$(MAKE) -C go gen-ir-check ir-check
	$(MAKE) -C go/l1physical ddl-check
	$(PYTHON) -m byakugan.build_data_model --check-go-model
	$(PYTHON) -m byakugan.gen_sources --check-go
	$(PYTHON) SSOT/utils/generator/go_inputs.py --check
	$(PYTHON) SSOT/utils/generator/sigma_fields.py --check
	$(PYTHON) tests/gen_go_store_vectors.py --check
	$(PYTHON) tests/gen_go_anamnesis_vectors.py --check
	$(PYTHON) tests/gen_go_fold_vectors.py --check
	$(PYTHON) tests/gen_go_nativeids_vectors.py --check
	$(PYTHON) tests/gen_go_enrich_vectors.py --check
	$(PYTHON) tests/gen_go_superset_vectors.py --check
	$(PYTHON) tests/gen_go_derive_vectors.py --check
	$(PYTHON) tests/gen_go_pipeline_vectors.py --check
	$(PYTHON) tests/gen_go_verify_vectors.py --check
	$(PYTHON) tests/gen_go_timeline_vectors.py --check
	$(PYTHON) tests/gen_go_crosssource_vectors.py --check
	$(PYTHON) tests/gen_go_analytics_vectors.py --check
	$(PYTHON) tests/gen_go_sigma_vectors.py --check
	$(PYTHON) -m byakugan.spindle --check
	$(PYTHON) SSOT/model/generate.py --check
	$(PYTHON) -m byakugan.schema_gen --check
	$(PYTHON) -m byakugan.conform --strict
	$(PYTHON) SSOT/model/projection/validate.py
	$(PYTHON) SSOT/model/projection/render_elastic.py --check
	$(PYTHON) SSOT/utils/stix_validator/validate.py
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
