# atomos Makefile
#
# This Makefile coordinates a three-step Go build that pure `go build`
# cannot express on its own: cmd/atomos-init and cmd/atomos-testd are
# compiled into static binaries, embedded into cmd/atomos via
# //go:embed, and only then is cmd/atomos itself built.
#
# The version string is a static const in cmd/atomos/root.go; bump it
# manually for releases. No build-time injection.
#
# Run `make help` for a list of targets.

GO         ?= go
BIN        := atomos
PKG        := ./...
PREFIX     ?= /usr/local
DESTDIR    ?=
NAME       := atomos
LDFLAGS    := -s -w
HELPER_LDFLAGS := -s -w -extldflags "-static"

# `make tarball` writes here.
TARBALL    := $(NAME).tar.gz

.PHONY: help build test test-unit test-qemu lint coverage example install uninstall tarball clean

help: ## Show this help message
	@echo 'atomos build targets:'
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN{FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

build: internal/atomosinit/atomos-init.bin internal/atomostestd/atomos-testd.bin ## Build the atomos binary
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN) ./cmd/atomos

# Helpers are statically linked, cgo-disabled binaries; the .bin
# rebuilds only when its source changes.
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

lint: ## Run go vet + gofmt + (optional) goimports + (optional) golangci-lint
	$(GO) vet $(PKG)
	@bad=$$(gofmt -l . | grep -v '^vendor/' || true); \
	if [ -n "$$bad" ]; then \
		echo 'gofmt: the following files need formatting:'; \
		echo "$$bad"; \
		exit 1; \
	fi
	@if command -v goimports >/dev/null 2>&1; then \
		bad=$$(goimports -l -local atomos . | grep -v '^vendor/' || true); \
		if [ -n "$$bad" ]; then \
			echo 'goimports: the following files need import grouping:'; \
			echo "$$bad"; \
			exit 1; \
		fi; \
	else \
		echo 'goimports not installed; install with:'; \
		echo '  go install golang.org/x/tools/cmd/goimports@latest'; \
	fi
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run; \
	else \
		echo 'golangci-lint not installed; install with:'; \
		echo '  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest'; \
	fi

coverage: ## Produce a coverage profile for ./internal/...
	$(GO) test -short -count=1 -coverprofile=cover.out -covermode=atomic ./internal/...
	$(GO) tool cover -func=cover.out | tail -n 1

example: build ## Build examples/minimal.atomos.yaml against the built binary
	./$(BIN) build examples/minimal.atomos.yaml

# `make install` is the recommended way to put atomos on a developer
# machine. PREFIX defaults to /usr/local; DESTDIR is honoured for
# packagers.
install: build ## Install atomos + docs into $(DESTDIR)$(PREFIX) (default /usr/local)
	install -D -m 0755 $(BIN)              $(DESTDIR)$(PREFIX)/bin/$(BIN)
	install -D -m 0644 LICENSE             $(DESTDIR)$(PREFIX)/share/doc/$(NAME)/LICENSE
	install -D -m 0644 README.md           $(DESTDIR)$(PREFIX)/share/doc/$(NAME)/README.md
	install -D -m 0644 CONTRIBUTING.md     $(DESTDIR)$(PREFIX)/share/doc/$(NAME)/CONTRIBUTING.md
	@echo "installed $(NAME) to $(DESTDIR)$(PREFIX)/bin/$(BIN)"

# Mirror of install: same paths, removed.
uninstall: ## Remove atomos + docs from $(DESTDIR)$(PREFIX)
	rm -f  $(DESTDIR)$(PREFIX)/bin/$(BIN)
	rm -rf $(DESTDIR)$(PREFIX)/share/doc/$(NAME)
	@echo "uninstalled $(NAME)"

# `make tarball` produces a Debian-style tarball whose paths are
# relative to / so the operator can extract it directly:
#
#     sudo tar -C / -xzf atomos.tar.gz
#
# The contents land at /usr/local/bin/$(BIN), /usr/local/share/doc/$(NAME)/.
# Other distros work identically because the layout is FHS-standard.
tarball: build ## Build a redistributable tarball extractable over /
	@rm -rf .pkg
	$(MAKE) install DESTDIR=$(CURDIR)/.pkg PREFIX=/usr/local
	tar -C .pkg -czf $(TARBALL) usr
	@rm -rf .pkg
	@echo "wrote $(TARBALL) — extract with: sudo tar -C / -xzf $(TARBALL)"

clean: ## Remove build outputs, coverage profiles, tarball
	rm -f $(BIN) cover.out $(TARBALL)
	rm -f internal/atomosinit/atomos-init.bin
	rm -f internal/atomostestd/atomos-testd.bin
	rm -rf artifacts .pkg
