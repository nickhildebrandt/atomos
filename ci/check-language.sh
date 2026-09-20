#!/usr/bin/env bash
# CONTRIBUTING.md §1 — the repository is English; two paths are exempt because
# they exist for coordination with the owner and are never shipped.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# Non-ASCII *letters* are the signal. Typographic characters (§, —, ", ') are
# fine in English prose, so the check looks for letters specifically.
NON_ASCII_LETTER='(?=[^\x00-\x7F])\p{L}'

is_exempt() {
    case "$1" in
        docs/QUESTIONS.md|docs/planning/*|LICENSE) return 0 ;;
        *) return 1 ;;
    esac
}

while IFS= read -r file; do
    relpath="$(rel "$file")"
    is_exempt "$relpath" && continue
    if hits="$(grep -nP "$NON_ASCII_LETTER" "$file" 2>/dev/null | head -3)"; then
        [ -z "$hits" ] && continue
        fail "$relpath contains non-ASCII letters; §1 requires English outside docs/QUESTIONS.md and docs/planning/"
        while IFS= read -r hit; do note "$hit"; done <<<"$hits"
    fi
done < <(find "$REPO_ROOT" \
    -path "$REPO_ROOT/.git" -prune -o \
    -path "$REPO_ROOT/target" -prune -o \
    \( -name '*.rs' -o -name '*.md' -o -name '*.toml' -o -name '*.sh' -o -name '*.yml' -o -name '*.yaml' \) \
    -type f -print)

verdict "§1 language"
