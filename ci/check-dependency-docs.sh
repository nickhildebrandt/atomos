#!/usr/bin/env bash
# CONTRIBUTING.md §4 — every direct dependency has a paragraph in
# docs/decisions/ saying what it does, why this one, and what the alternative was.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

DECISIONS="$REPO_ROOT/docs/decisions"

while IFS= read -r manifest; do
    crate="$(grep -m1 -E '^[[:space:]]*name[[:space:]]*=' "$manifest" | sed -E 's/.*"(.*)".*/\1/')"
    while IFS= read -r dep; do
        [ -z "$dep" ] && continue
        case "$dep" in atomos-*) continue ;; esac
        if ! grep -rqE "(^|[^a-z0-9_-])${dep}([^a-z0-9_-]|$)" "$DECISIONS" 2>/dev/null; then
            fail "$crate depends on \"$dep\" with no entry in docs/decisions/ (§4)"
        fi
    done < <(awk '
        /^\[/ { in_deps = ($0 ~ /^\[(build-)?dependencies\]/) ; next }
        in_deps && /^[[:space:]]*[a-zA-Z]/ { print $1 }
    ' "$manifest" | sort -u)
done < <(crate_manifests)

verdict "§4 dependencies"
