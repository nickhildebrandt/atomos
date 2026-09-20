#!/usr/bin/env bash
# CONTRIBUTING.md §7 — anything that exposes ports, users, or files to the
# outside needs an L3 or L4 assertion. Level 1 is never proof on its own.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MODULE_SRC="$REPO_ROOT/crates/atomos-modules/src/modules"

[ -d "$MODULE_SRC" ] || { note "no modules yet, nothing to check"; verdict "§7 tests"; }

while IFS= read -r dir; do
    id="$(basename "$dir")"
    sources="$(find "$dir" -name '*.rs' -type f)"
    [ -z "$sources" ] && continue

    exposes=""
    grep -qE 'fn[[:space:]]+host_ports|impl[[:space:]]+PortDeclarer' $sources 2>/dev/null && exposes="ports"
    grep -qE 'useradd|create_user|fn[[:space:]]+users' $sources 2>/dev/null && exposes="${exposes:+$exposes, }users"
    grep -qE 'write_if_changed|fn[[:space:]]+write_file|rootfs\.write' $sources 2>/dev/null && exposes="${exposes:+$exposes, }files"

    [ -z "$exposes" ] && continue

    if ! grep -qE 'Level::(Three|Four)|level:[[:space:]]*[34]' $sources 2>/dev/null; then
        fail "module \"$id\" exposes $exposes but has no L3/L4 assertion (§7); if it deliberately stops lower, document the reason in its tests source"
    fi
done < <(find "$MODULE_SRC" -mindepth 1 -maxdepth 1 -type d)

verdict "§7 tests"
