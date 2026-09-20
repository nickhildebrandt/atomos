#!/usr/bin/env bash
# CONTRIBUTING.md §6 — anyhow lives only at the CLI boundary.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

while IFS= read -r manifest; do
    relpath="$(rel "$manifest")"
    crate_dir="$(dirname "$manifest")"
    crate="$(basename "$crate_dir")"
    [ "$crate" = "atomos-cli" ] && continue
    if grep -qE '^[[:space:]]*anyhow[[:space:]]*(=|\.)' "$manifest"; then
        fail "$relpath depends on anyhow; §6 allows it only in atomos-cli"
    fi
done < <(crate_manifests)

while IFS= read -r file; do
    relpath="$(rel "$file")"
    case "$relpath" in
        crates/atomos-cli/*) continue ;;
    esac
    if grep -qE '(^|[^[:alnum:]_])anyhow::' "$file"; then
        fail "$relpath uses anyhow::; §6 confines it to atomos-cli"
    fi
done < <(rust_sources)

verdict "§6 error handling"
