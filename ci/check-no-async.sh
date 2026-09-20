#!/usr/bin/env bash
# CONTRIBUTING.md §14 — synchronous with threads; async is confined to
# atomos-oci, and no async type crosses that crate boundary.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

ASYNC_CRATE="crates/atomos-oci"

while IFS= read -r file; do
    relpath="$(rel "$file")"
    case "$relpath" in
        "$ASYNC_CRATE"/*) continue ;;
    esac
    if grep -nqE '(^|[^[:alnum:]_])async[[:space:]]+(fn|move|\{)' "$file"; then
        fail "$relpath declares async; §14 keeps the engine tree synchronous"
    fi
    if grep -nqE '\.await([^[:alnum:]_]|$)' "$file"; then
        fail "$relpath uses .await; §14 keeps the engine tree synchronous"
    fi
done < <(rust_sources)

while IFS= read -r manifest; do
    relpath="$(rel "$manifest")"
    case "$(dirname "$(rel "$manifest")")" in
        "$ASYNC_CRATE") continue ;;
    esac
    if grep -qE '^[[:space:]]*(tokio|async-std|smol|futures)[[:space:]]*(=|\.)' "$manifest"; then
        fail "$relpath pulls in an async runtime; §14 confines that to atomos-oci"
    fi
done < <(crate_manifests)

# A public async surface in atomos-oci would leak the runtime outward.
if [ -d "$REPO_ROOT/$ASYNC_CRATE" ]; then
    if grep -rnE '^[[:space:]]*pub[[:space:]]+async[[:space:]]+fn' "$REPO_ROOT/$ASYNC_CRATE" >/dev/null 2>&1; then
        fail "atomos-oci exposes a public async fn; §14 requires it to look synchronous from outside"
    fi
fi

verdict "§14 runtime model"
