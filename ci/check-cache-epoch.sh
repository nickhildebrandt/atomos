#!/usr/bin/env bash
# CONTRIBUTING.md §13 — every behavioural change to a module raises that
# module's CACHE_EPOCH. Changing a module without touching its epoch requires an
# explicit justification, because the alternative is a stale cached layer that
# nobody can explain later.
#
# Usage: check-cache-epoch.sh [base-ref]   (default: origin/main, else main)
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MODULE_SRC="crates/atomos-modules/src/modules"
JUSTIFICATION='CACHE_EPOCH-UNCHANGED:'

base="${1:-}"
if [ -z "$base" ]; then
    if git -C "$REPO_ROOT" rev-parse --verify -q origin/main >/dev/null; then
        base="origin/main"
    elif git -C "$REPO_ROOT" rev-parse --verify -q main >/dev/null; then
        base="main"
    fi
fi

if [ -z "$base" ] || ! git -C "$REPO_ROOT" rev-parse HEAD >/dev/null 2>&1; then
    note "no base revision to compare against, nothing to check"
    verdict "§13 reproducibility and cache"
fi

changed="$(git -C "$REPO_ROOT" diff --name-only "$base"...HEAD -- "$MODULE_SRC" || true)"
[ -z "$changed" ] && { note "no module sources changed against $base"; verdict "§13 reproducibility and cache"; }

# Which modules were touched.
modules="$(printf '%s\n' "$changed" | awk -F/ -v p="$MODULE_SRC" '{print $(split(p,a,"/") + 1)}' | sort -u)"

for module in $modules; do
    [ -z "$module" ] && continue
    diff="$(git -C "$REPO_ROOT" diff "$base"...HEAD -- "$MODULE_SRC/$module" || true)"
    if printf '%s' "$diff" | grep -qE '^\+.*CACHE_EPOCH'; then
        continue
    fi
    if git -C "$REPO_ROOT" log "$base"...HEAD --format='%B' | grep -q "$JUSTIFICATION $module"; then
        note "module \"$module\" changed without an epoch bump, justified in the commit message"
        continue
    fi
    fail "module \"$module\" changed without raising CACHE_EPOCH (§13); if the behaviour is identical, say so with \"$JUSTIFICATION $module\" in the commit message"
done

verdict "§13 reproducibility and cache"
