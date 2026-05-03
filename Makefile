# atomos Makefile
#
# This Makefile coordinates a three-step Go build that pure `go build`
# cannot express on its own: cmd/atomos-init and cmd/atomos-testd are
# compiled into static binaries, embedded into cmd/atomos via
# //go:embed, and only then is cmd/atomos itself built. The version
# string baked into the main binary is derived from the current git
# state.
#
# Run `make help` for a list of targets.

GO         ?= go
BIN        := atomos
PKG        := ./...

# VERSION resolves to the most informative git identifier available:
# `git describe --always --dirty` produces the latest tag for tagged
# builds, the short SHA for un-tagged dev builds, and appends `-dirty`
# if the working tree has uncommitted changes. Fallback to `dev` when
# git is unavailable (release tarballs, broken checkouts).
VERSION    ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)

# LDFLAGS strips DWARF + symbol tables (-s -w) and injects the
# version string into the main binary's `version` variable.
LDFLAGS    := -s -w -X main.version=$(VERSION)

# Static-binary ldflags for the embedded helpers. Without
# `-extldflags "-static"` cgo-aware linking can pull in a dynamic
# loader; we always want the helpers fully self-contained.
HELPER_LDFLAGS := -s -w -extldflags "-static"

.PHONY: help build test test-unit test-qemu lint coverage example clean

# Default target: print the help banner.
help: ## Show this help message
	@echo 'atomos build targets:'
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

build: internal/atomosinit/atomos-init.bin internal/atomostestd/atomos-testd.bin ## Build the atomos binary
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/atomos
	@echo "built $(BIN) version=$(VERSION)"

# Each helper is a separate cgo-disabled static binary. The dependency
# rule re-builds the .bin only when its source files change.
internal/atomosinit/atomos-init.bin: $(shell find cmd/atomos-init -name '*.go' 2>/dev/null)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(HELPER_LDFLAGS)' \
		-o $@ ./cmd/atomos-init

internal/atomostestd/atomos-testd.bin: $(shell find cmd/atomos-testd internal/testdproto -name '*.go' 2>/dev/null)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(HELPER_LDFLAGS)' \
		-o $@ ./cmd/atomos-testd

test: test-unit ## Run fast unit tests (alias for test-unit)

test-unit: ## Run the in-process unit suite (no QEMU)
	$(GO) test -short -count=1 $(PKG)

test-qemu: build ## Run the QEMU integration tests (requires qemu + OVMF)
	$(GO) test -count=1 -tags=qemu -timeout=20m ./test/qemu/...

lint: ## Run go vet + golangci-lint (the latter is optional)
	$(GO) vet $(PKG)
	@command -v golangci-lint >/dev/null 2>&1 \
		&& golangci-lint run \
		|| echo 'golangci-lint not installed; ran go vet only'

coverage: ## Produce a coverage profile for ./internal/...
	$(GO) test -short -count=1 -coverprofile=cover.out -covermode=atomic ./internal/...
	$(GO) tool cover -func=cover.out | tail -n 1

example: build ## Build examples/minimal.atomos.yaml against the built binary
	./$(BIN) build examples/minimal.atomos.yaml

clean: ## Remove build outputs and coverage profiles
	rm -f $(BIN) cover.out
	rm -f internal/atomosinit/atomos-init.bin
	rm -f internal/atomostestd/atomos-testd.bin
	rm -rf artifacts
