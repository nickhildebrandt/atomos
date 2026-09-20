#!/usr/bin/env bash
# CONTRIBUTING.md §8 — every module has a documentation page, every schema
# field is mentioned, and no internal link is dead.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

MODULE_SRC="$REPO_ROOT/crates/atomos-modules/src/modules"
MODULE_DOCS="$REPO_ROOT/docs/modules"

# 1. A module without a page breaks the build.
if [ -d "$MODULE_SRC" ]; then
    while IFS= read -r dir; do
        id="$(basename "$dir")"
        [ -f "$MODULE_DOCS/$id.md" ] \
            || fail "module \"$id\" has no page at docs/modules/$id.md (§8)"
    done < <(find "$MODULE_SRC" -mindepth 1 -maxdepth 1 -type d)
fi

# 2. A schema field nobody documented breaks the build. Fields are the serde
#    names on the config structs; a field is documented when its name appears
#    in the module's own page.
if [ -d "$MODULE_SRC" ]; then
    while IFS= read -r dir; do
        id="$(basename "$dir")"
        page="$MODULE_DOCS/$id.md"
        [ -f "$page" ] || continue
        while IFS= read -r field; do
            [ -z "$field" ] && continue
            grep -q -- "$field" "$page" \
                || fail "schema field \"$field\" of module \"$id\" is not mentioned in docs/modules/$id.md (§8)"
        done < <(grep -hoE '#\[serde\(rename[[:space:]]*=[[:space:]]*"[^"]+"' "$dir"/*.rs 2>/dev/null | sed -E 's/.*"([^"]+)"/\1/' | sort -u)
    done < <(find "$MODULE_SRC" -mindepth 1 -maxdepth 1 -type d)
fi

# 3. Dead links break the build. Relative Markdown links must resolve to a file
#    that exists; external links are not our business to verify here.
while IFS= read -r doc; do
    docdir="$(dirname "$doc")"
    while IFS= read -r target; do
        [ -z "$target" ] && continue
        case "$target" in
            http://*|https://*|mailto:*|\#*) continue ;;
        esac
        path="${target%%#*}"
        [ -z "$path" ] && continue
        if [ ! -e "$docdir/$path" ] && [ ! -e "$REPO_ROOT/$path" ]; then
            fail "$(rel "$doc") links to \"$target\", which does not exist (§8)"
        fi
    done < <(grep -oE '\]\([^)]+\)' "$doc" | sed -E 's/^\]\((.*)\)$/\1/')
done < <(find "$REPO_ROOT/docs" "$REPO_ROOT" -maxdepth 3 -name '*.md' -type f -not -path "$REPO_ROOT/target/*" 2>/dev/null | sort -u)

verdict "§8 documentation"
