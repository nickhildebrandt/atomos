#!/usr/bin/env bash
# CONTRIBUTING.md §12 — hardening is not switchable. A generated unit that
# loses a directive from the baseline is a regression, not a configuration.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MODULES="$REPO_ROOT/crates/atomos-modules"
[ -d "$MODULES" ] || { note "no modules yet, nothing to check"; verdict "§12 the hardening maxim"; }

# The baseline for units atomos generates itself. Units shipped by Debian are
# left untouched (master prompt, section 16) and are not covered here.
SERVICE_BASELINE=(NoNewPrivileges ProtectSystem PrivateTmp ProtectHome RestrictSUIDSGID SystemCallFilter)
CONTAINER_BASELINE=(NoNewPrivileges DropCapability ReadOnly UserNS)

while IFS= read -r file; do
    relpath="$(rel "$file")"
    if grep -q '\[Service\]' "$file"; then
        for directive in "${SERVICE_BASELINE[@]}"; do
            grep -q "$directive" "$file" \
                || fail "$relpath renders a [Service] unit without $directive (§12)"
        done
    fi
    if grep -q '\[Container\]' "$file"; then
        for directive in "${CONTAINER_BASELINE[@]}"; do
            grep -q "$directive" "$file" \
                || fail "$relpath renders a [Container] unit without $directive (§12)"
        done
    fi
done < <(find "$MODULES" -type f \( -name '*.template' -o -name '*.service' -o -name '*.container' \))

# A switch that turns hardening off must not exist in the first place.
if grep -rnE '(disable|skip|no)_hardening|hardening[[:space:]]*[:=][[:space:]]*(false|off)' "$MODULES" 2>/dev/null | grep -v '^\s*//' >/dev/null; then
    fail "a switch to relax hardening exists; §12 allows no such flag, field, or variable"
fi

verdict "§12 the hardening maxim"
