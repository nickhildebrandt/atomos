# atomos Makefile
#
# Targets:
#   build      — build the static atomos binary into ./atomos
#   test       — run short unit + fast integration tests
#   test-all   — run every test, including QEMU smoke (needs qemu + OVMF)
#   lint       — go vet + golangci-lint
#   coverage   — produce a coverage profile and print summary
#   example    — build examples/minimal.atomos.yaml against the built binary
#   clean      — remove build outputs and cached artifacts

GO          ?= go
BIN         := atomos
PKG         := ./...
LDFLAGS     := -s -w
BUILD_TAGS  ?=
INTEG_TAGS  := integration

.PHONY: build test test-all lint coverage example clean

build: internal/atomosinit/atomos-init.bin internal/atomostestd/atomos-testd.bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/atomos

# Compile the boot-time init binary first; it gets embedded into the
# main atomos binary via go:embed (see internal/atomosinit/embed.go).
internal/atomosinit/atomos-init.bin: $(shell find cmd/atomos-init -name '*.go' 2>/dev/null)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '-s -w -extldflags "-static"' \
		-o internal/atomosinit/atomos-init.bin ./cmd/atomos-init

# Compile the in-VM test daemon; embedded into atomos for the
# `atomos test` subcommand and the QEMU smoke tests (see
# internal/atomostestd/embed.go).
internal/atomostestd/atomos-testd.bin: $(shell find cmd/atomos-testd internal/testdproto -name '*.go' 2>/dev/null)
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '-s -w -extldflags "-static"' \
		-o internal/atomostestd/atomos-testd.bin ./cmd/atomos-testd

test:
	$(GO) test -short -count=1 $(PKG)

test-all:
	$(GO) test -count=1 -tags='$(INTEG_TAGS) qemu' -timeout=20m $(PKG) ./test/...

lint:
	$(GO) vet $(PKG)
	@command -v golangci-lint >/dev/null 2>&1 && golangci-lint run || echo "golangci-lint not installed; skipping"

coverage:
	$(GO) test -short -count=1 -coverprofile=cover.out -covermode=atomic ./internal/...
	$(GO) tool cover -func=cover.out | tail -n 1

example: build
	./$(BIN) build examples/minimal.atomos.yaml

clean:
	rm -f $(BIN) cover.out
	rm -rf artifacts
