# OPA Rego training course - task runner for macOS and Linux.
# On Windows, use make.ps1 (same targets): .\make.ps1 test

OPA   ?= opa
REGAL ?= regal
PORT  ?= 8181

MODULES   := $(sort $(wildcard modules/0*))
SOLUTIONS := $(sort $(wildcard solutions/0*))
# Folders that hold policies plus their tests. Sample inputs live in
# inputs/ folders and are ignored so they don't load as data.
TEST_DIRS := $(filter-out modules/07-production,$(MODULES)) \
             modules/07-production/conftest \
             $(SOLUTIONS) capstone/solution
IGNORE    := --ignore inputs

.DEFAULT_GOAL := help
.PHONY: help version fmt fmt-check check test coverage lint ci \
        bundle serve query bench capstone capstone-coverage clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

version: ## Print OPA version (needs Rego v1, OPA 1.0+)
	@$(OPA) version

fmt: ## Format all Rego files in place
	$(OPA) fmt -w .

fmt-check: ## Fail if any Rego file needs formatting
	$(OPA) fmt --fail --list .

check: ## Strict static checks on every folder
	@set -e; for d in $(TEST_DIRS) modules/07-production/bundle capstone/starter; do \
		echo "check $$d"; $(OPA) check --strict $(IGNORE) $$d; done

test: ## Run all module, solution and capstone-solution tests
	@set -e; for d in $(TEST_DIRS); do \
		echo "== $$d"; $(OPA) test $(IGNORE) $$d; done

coverage: ## Require 100% coverage in every test folder
	@set -e; for d in $(TEST_DIRS); do \
		echo "== $$d"; $(OPA) test $(IGNORE) --coverage --threshold 100 $$d > /dev/null \
		|| { echo "coverage below 100% in $$d"; exit 1; }; done; echo "coverage OK"

lint: ## Lint with Regal, if installed
	@command -v $(REGAL) >/dev/null 2>&1 || { echo "Regal not installed; skipping (see README)"; exit 0; }; \
	$(REGAL) lint modules solutions capstone/solution

ci: fmt-check check test coverage ## Everything CI runs

bundle: ## Build the Module 7 bundle
	$(OPA) build -b modules/07-production/bundle -o bundle.tar.gz

serve: bundle ## Serve the bundle on localhost (PORT=8181; Ctrl+C to stop)
	$(OPA) run --server --addr 127.0.0.1:$(PORT) bundle.tar.gz

query: ## Query a running server (start `make serve` in another terminal)
	curl -s -X POST localhost:$(PORT)/v1/data/httpapi/rbac/allow \
		-H 'Content-Type: application/json' \
		-d '{"input": {"method": "GET", "path": ["finance", "salary", "alice"], "user": {"name": "alice"}}}'
	@echo

bench: ## Benchmark the Module 3 RBAC decision
	$(OPA) bench -d modules/03-data-rbac --ignore '*_test.rego' \
		-i modules/01-fundamentals/inputs/input.json 'data.httpapi.rbac.allow'

capstone: ## Run the acceptance tests against YOUR capstone/starter policy
	$(OPA) test -v capstone/starter

capstone-coverage: ## Coverage for your capstone policy
	$(OPA) test --coverage --threshold 100 capstone/starter > /dev/null && echo "capstone coverage 100%"

clean: ## Remove build output
	rm -f bundle.tar.gz coverage.json
