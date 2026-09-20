#!/usr/bin/env bash
# CONTRIBUTING.md §10 — a suppressed warning needs a justification on the same
# line. #[allow(...)] without a comment is an error.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

while IFS= read -r file; do
    relpath="$(rel "$file")"
    while IFS=: read -r line text; do
        [ -z "$line" ] && continue
        # An expect attribute or a trailing // comment on the same line counts.
        if ! printf '%s' "$text" | grep -qE '//'; then
            fail "$relpath:$line suppresses a lint without a justification on the same line (§10)"
        fi
    done < <(grep -nE '#!?\[allow\(' "$file" || true)
done < <(rust_sources)

verdict "§10 CI and quality tooling"
