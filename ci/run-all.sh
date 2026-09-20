#!/usr/bin/env bash
# Runs every check the pipeline runs, locally. CONTRIBUTING.md §10: a check that
# only exists inside the CI provider is a check nobody runs before pushing.
set -uo pipefail

CI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$CI_DIR/.." && pwd)"
cd "$REPO_ROOT"

FAILED=()
SKIPPED=()

run() {
    local label="$1"; shift
    printf '\n\033[1m%s\033[0m\n' "$label"
    if "$@"; then
        return 0
    fi
    FAILED+=("$label")
    return 0
}

# A cargo step is meaningful only once the workspace exists; a tool that is not
# installed is reported as skipped, never silently passed.
have_workspace() { [ -f "$REPO_ROOT/Cargo.toml" ]; }
run_cargo() {
    local label="$1"; shift
    local tool="$1"
    if ! have_workspace; then SKIPPED+=("$label (no workspace yet)"); return 0; fi
    if ! command -v "$tool" >/dev/null 2>&1; then SKIPPED+=("$label ($tool not installed)"); return 0; fi
    run "$label" "$@"
}

printf '\033[1matomos — CONTRIBUTING.md checks\033[0m\n'

for check in "$CI_DIR"/check-*.sh; do
    run "$(basename "$check")" bash "$check"
done

run_cargo "cargo fmt"    cargo cargo fmt --all -- --check
run_cargo "cargo clippy" cargo cargo clippy --workspace --all-targets -- -D warnings -D clippy::pedantic
run_cargo "cargo test"   cargo cargo test --workspace
run_cargo "cargo doc"    cargo env RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --no-deps
run_cargo "cargo deny"   cargo-deny cargo deny check
run_cargo "cargo audit"  cargo-audit cargo audit
run_cargo "cargo udeps"  cargo-udeps cargo +stable udeps --workspace

printf '\n\033[1mSummary\033[0m\n'
for s in "${SKIPPED[@]:-}"; do [ -n "$s" ] && printf '  skip  %s\n' "$s"; done
if [ "${#FAILED[@]}" -eq 0 ]; then
    printf '  \033[32mall checks passed\033[0m\n'
    exit 0
fi
for f in "${FAILED[@]}"; do printf '  \033[31mfailed: %s\033[0m\n' "$f"; done
exit 1
