#!/usr/bin/env bash
# CONTRIBUTING.md §7 — the core is covered 100 %. Core means: planner,
# cache-key derivation, composer expansion, configuration validation, unit
# rendering, UKI section layout.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CORE_PATHS=(
    "crates/atomos-engine/src/planner.rs"
    "crates/atomos-engine/src/keys.rs"
    "crates/atomos-engine/src/compose.rs"
    "crates/atomos-config/src/validate.rs"
    "crates/atomos-modulekit/src/unit.rs"
    "crates/atomos-image/src/uki.rs"
)

present=0
for path in "${CORE_PATHS[@]}"; do
    [ -f "$REPO_ROOT/$path" ] && present=$((present + 1))
done

if [ "$present" -eq 0 ]; then
    note "no core paths exist yet, nothing to measure"
    verdict "§7 core coverage"
fi

if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
    fail "cargo-llvm-cov is not installed; §7 requires the core coverage to be measured, not assumed"
    verdict "§7 core coverage"
fi

report="$(cargo llvm-cov --workspace --json --summary-only 2>/dev/null)" || {
    fail "coverage run failed"
    verdict "§7 core coverage"
}

for path in "${CORE_PATHS[@]}"; do
    [ -f "$REPO_ROOT/$path" ] || continue
    percent="$(printf '%s' "$report" | python3 -c "
import json,sys
data = json.load(sys.stdin)
target = sys.argv[1]
for f in data['data'][0]['files']:
    if f['filename'].endswith(target):
        print(f['summary']['lines']['percent'])
        break
else:
    print('missing')
" "$path")"
    case "$percent" in
        missing) fail "$path has no coverage data; §7 requires the core at 100 %" ;;
        100|100.0|100.00) ;;
        *) fail "$path is at ${percent} % line coverage; §7 requires the core at 100 %" ;;
    esac
done

verdict "§7 core coverage"
