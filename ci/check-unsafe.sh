#!/usr/bin/env bash
# CONTRIBUTING.md §3 — every crate forbids unsafe code, with exactly one
# allowlisted module, and every unsafe block there carries a SAFETY comment.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# The single granted exception (§15.1). Adding an entry here is a visible diff
# in this file, which is the point.
UNSAFE_ALLOWLIST=("crates/atomos-init/src/sys.rs")

# atomos-init cannot carry forbid(unsafe_code) and still contain the syscall
# module: forbid is deliberately not overridable from inside the crate. It
# carries deny instead, and this check is what makes deny as strong as forbid.
# See docs/QUESTIONS.md Q-004.
DENY_CRATE_ROOT="crates/atomos-init/src/main.rs"

is_allowlisted() {
    local candidate="$1" entry
    for entry in "${UNSAFE_ALLOWLIST[@]}"; do
        [ "$entry" = "$candidate" ] && return 0
    done
    return 1
}

while IFS= read -r root; do
    relpath="$(rel "$root")"
    if [ "$relpath" = "$DENY_CRATE_ROOT" ]; then
        grep -qE '^[[:space:]]*#!\[deny\(unsafe_code\)\]' "$root" \
            || fail "$relpath must carry #![deny(unsafe_code)] (§3, Q-004)"
        continue
    fi
    grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "$root" \
        || fail "$relpath must carry #![forbid(unsafe_code)] (§3)"
done < <(crate_roots)

while IFS= read -r file; do
    relpath="$(rel "$file")"
    while IFS=: read -r line _; do
        [ -z "$line" ] && continue
        if ! is_allowlisted "$relpath"; then
            fail "$relpath:$line uses unsafe outside the allowlisted syscall module (§3, §15)"
            continue
        fi
        prev=$((line - 1))
        if [ "$prev" -lt 1 ] || ! sed -n "${prev}p" "$file" | grep -qE '//[[:space:]]*SAFETY:'; then
            fail "$relpath:$line unsafe without a preceding // SAFETY: justification (§3)"
        fi
    done < <(grep -nE '(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)' "$file" || true)
done < <(rust_sources)

verdict "§3 unsafe and the no-C policy"
