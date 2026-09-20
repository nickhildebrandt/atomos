#!/usr/bin/env bash
# Shared helpers for the checks that enforce CONTRIBUTING.md.
#
# Every check is a standalone script: it exits 0 when the rule holds and 1 when
# it does not, and it prints what it found. Nothing here depends on the CI
# provider, so ci/run-all.sh and the pipeline run exactly the same code.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO_ROOT

FINDINGS=0

fail() {
    printf '  FAIL  %s\n' "$*" >&2
    FINDINGS=$((FINDINGS + 1))
}

note() {
    printf '        %s\n' "$*"
}

# Print the result line for a check and exit with the right status.
verdict() {
    local rule="$1"
    if [ "$FINDINGS" -eq 0 ]; then
        printf '  ok    %s\n' "$rule"
        exit 0
    fi
    printf '  %d finding(s) violating %s\n' "$FINDINGS" "$rule" >&2
    exit 1
}

# All Rust sources in the workspace, excluding build output.
rust_sources() {
    find "$REPO_ROOT" \
        -path "$REPO_ROOT/.git" -prune -o \
        -path "$REPO_ROOT/target" -prune -o \
        -name '*.rs' -type f -print
}

# All crate manifests, excluding the workspace root manifest.
crate_manifests() {
    find "$REPO_ROOT" \
        -path "$REPO_ROOT/.git" -prune -o \
        -path "$REPO_ROOT/target" -prune -o \
        -name 'Cargo.toml' -type f -print | grep -v "^$REPO_ROOT/Cargo.toml$" || true
}

# Crate roots: lib.rs and main.rs of every crate.
crate_roots() {
    rust_sources | grep -E '/src/(lib|main)\.rs$' || true
}

# Path relative to the repository root, for readable output.
rel() {
    printf '%s' "${1#"$REPO_ROOT"/}"
}
