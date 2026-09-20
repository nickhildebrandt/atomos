#!/usr/bin/env bash
# CONTRIBUTING.md §5 — the dependency direction between the twelve crates is a
# rule the pipeline enforces, not an intention.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The table. Each line is "<crate>: <workspace crates it may depend on>".
# An empty right-hand side means the crate depends on no other workspace crate.
# Adding an edge here is a deliberate, reviewable diff — that is the point.
#
# The four prohibitions §5 states explicitly are all consequences of this table:
#   - atomos-config does not know atomos-engine
#   - atomos-modulekit knows no concrete module
#   - atomos-modules depends on atomos-modulekit, never the reverse
#   - atomos-init, atomos-testd, atomos-vault depend on nothing build-side
ALLOWED=(
    "atomos-cli: atomos-config atomos-engine atomos-modulekit atomos-modules atomos-cache atomos-oci atomos-image atomos-testkit"
    "atomos-config:"
    "atomos-engine: atomos-config atomos-modulekit atomos-cache atomos-oci atomos-image"
    "atomos-modulekit: atomos-config atomos-testkit"
    "atomos-modules: atomos-config atomos-modulekit atomos-testkit atomos-oci"
    "atomos-cache:"
    "atomos-oci:"
    "atomos-image:"
    "atomos-testkit: atomos-config"
    "atomos-init:"
    "atomos-testd:"
    "atomos-vault:"
)

allowed_for() {
    local crate="$1" entry
    for entry in "${ALLOWED[@]}"; do
        if [ "${entry%%:*}" = "$crate" ]; then
            printf '%s' "${entry#*: }"
            return 0
        fi
    done
    return 1
}

while IFS= read -r manifest; do
    crate="$(grep -m1 -E '^[[:space:]]*name[[:space:]]*=' "$manifest" | sed -E 's/.*"(.*)".*/\1/')"
    [ -z "$crate" ] && continue

    if ! allowed="$(allowed_for "$crate")"; then
        fail "$(rel "$manifest") declares crate \"$crate\", which is not one of the twelve crates in §5"
        continue
    fi

    # Only [dependencies] and [build-dependencies] describe the architecture.
    deps="$(awk '
        /^\[/ { in_deps = ($0 ~ /^\[(build-)?dependencies\]/) ; next }
        in_deps && /^[[:space:]]*atomos-/ { print $1 }
    ' "$manifest" | sort -u)"

    while IFS= read -r dep; do
        [ -z "$dep" ] && continue
        case " $allowed " in
            *" $dep "*) ;;
            *) fail "$crate depends on $dep, which §5 does not permit" ;;
        esac
    done <<<"$deps"
done < <(crate_manifests)

verdict "§5 workspace and dependency direction"
