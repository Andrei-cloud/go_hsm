# Plugin tools and directories 
WASM_OUT_DIR := ./plugins
PLUGIN_GEN := plugingen

.PHONY: help gen plugins run run-release build dist test bench bench-load clean cli install plugin-gen

help: ## Display this help screen.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } ' $(MAKEFILE_LIST)

bin/plugingen: cmd/plugingen/main.go
	@echo "Building plugin generator..."
	@mkdir -p bin
	@go build -o bin/plugingen ./cmd/plugingen

gen: bin/plugingen ## Generate new plugin code
	@echo "Generating new plugin code..."
	@set -eu; \
	export PATH="$(CURDIR)/bin:$$PATH"; \
	for f in internal/commands/plugins/*/gen.go; do \
		go generate "$$f"; \
	done

plugins: bin/plugingen ## Build WASM plugins
	@echo "Building WASM plugins with TinyGo..."
	@mkdir -p $(WASM_OUT_DIR)
	@set -eu; \
	export PATH="$(CURDIR)/bin:$$PATH"; \
	if [ -n "$(CMD)" ]; then \
		name="$(CMD)"; \
		rm -f "$(WASM_OUT_DIR)/$$name.wasm"; \
		echo "Generating plugin code for $$name..."; \
		go generate "./internal/commands/plugins/$$name/gen.go"; \
		echo "  - $$name.wasm"; \
		if [ ! -f "./internal/commands/plugins/$$name/main.go" ]; then \
			echo "    Error: missing generated main.go for $$name" >&2; \
			exit 1; \
		fi; \
		tinygo build -o "$(WASM_OUT_DIR)/$$name.wasm" \
			-target=wasi -buildmode=c-shared -scheduler=none -opt=z -no-debug \
			"./internal/commands/plugins/$$name/main.go"; \
		rm -f "./internal/commands/plugins/$$name/main.go"; \
		echo "    Cleaned up generated code"; \
	else \
		rm -f $(WASM_OUT_DIR)/*.wasm; \
		$(MAKE) gen; \
		for d in internal/commands/plugins/*; do \
			if [ -d "$$d" ]; then \
				name=$$(basename "$$d"); \
				echo "  - $$name.wasm"; \
				if [ ! -f "./internal/commands/plugins/$$name/main.go" ]; then \
					echo "    Error: missing generated main.go for $$name" >&2; \
					exit 1; \
				fi; \
				tinygo build -o "$(WASM_OUT_DIR)/$$name.wasm" \
					-target=wasi -buildmode=c-shared -scheduler=none -opt=z -no-debug \
					"./internal/commands/plugins/$$name/main.go"; \
				rm -f "./internal/commands/plugins/$$name/main.go"; \
				echo "    Cleaned up generated code"; \
			fi; \
		done; \
	fi

run: ## Start HSM server with debug logging.
	@go run ./cmd/go_hsm/main.go serve --log-level=debug --log-format=human

build: ## Build HSM binary.
	CGO_ENABLED=0 go build -o bin/go_hsm ./cmd/go_hsm/main.go

dist: plugins ## Build release archives with bundled WASM plugins and default config.
	./script/package_release.sh

test: ## Run tests.
	go test -failfast -v ./...

bench: ## Run performance benchmarks.
	go test -bench=. -benchmem ./...

bench-load: ## Run end-to-end throughput and latency load tests.
	go test -v -run=TestThroughputAndLatencyLoadTest ./internal/server/...

clean: ## Clean built binaries, release archives, and plugins.
	rm -rf bin dist $(WASM_OUT_DIR)
