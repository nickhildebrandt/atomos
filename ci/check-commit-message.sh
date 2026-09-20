#!/usr/bin/env bash
# CONTRIBUTING.md §9 — Conventional Commits, machine-checked, and never a
# reference to AI authorship.
#
# Usage: check-commit-message.sh [file-with-message | git-rev-range]
# With no argument it checks HEAD, or reports that there is nothing to check.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

TYPES='feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert'
SUBJECT_RE="^(${TYPES})(\([a-z0-9._-]+\))?!?: [^ ].*$"
SUBJECT_MAX=72

check_message() {
    local label="$1" message="$2"
    local subject
    subject="$(printf '%s\n' "$message" | head -1)"

    if ! printf '%s' "$subject" | grep -qE "$SUBJECT_RE"; then
        fail "$label: subject is not a Conventional Commit: \"$subject\" (§9)"
    fi
    if [ "${#subject}" -gt "$SUBJECT_MAX" ]; then
        fail "$label: subject is ${#subject} characters, limit is $SUBJECT_MAX (§9)"
    fi
    if printf '%s' "$message" | grep -qiE 'co-authored-by:.*(claude|gpt|copilot|assistant|anthropic|openai|\bai\b)'; then
        fail "$label: carries an AI co-author trailer; §9 forbids this without exception"
    fi
    if printf '%s' "$message" | grep -qiE 'generated with .*(claude|copilot|chatgpt)|🤖'; then
        fail "$label: mentions AI authorship; §9 forbids this without exception"
    fi
}

if [ $# -ge 1 ] && [ -f "$1" ]; then
    check_message "$(basename "$1")" "$(cat "$1")"
elif [ $# -ge 1 ]; then
    while IFS= read -r sha; do
        [ -z "$sha" ] && continue
        check_message "${sha:0:8}" "$(git -C "$REPO_ROOT" log -1 --format='%B' "$sha")"
    done < <(git -C "$REPO_ROOT" rev-list "$1")
elif git -C "$REPO_ROOT" rev-parse HEAD >/dev/null 2>&1; then
    check_message "HEAD" "$(git -C "$REPO_ROOT" log -1 --format='%B')"
else
    note "no commits yet, nothing to check"
fi

verdict "§9 commits and git"
