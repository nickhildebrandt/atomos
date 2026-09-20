#!/usr/bin/env bash
# CONTRIBUTING.md §11 — every source file carries the licence header.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

HEADER='SPDX-License-Identifier: Apache-2.0'

while IFS= read -r file; do
    head -5 "$file" | grep -q "$HEADER" \
        || fail "$(rel "$file") is missing the \"$HEADER\" header (§11)"
done < <(rust_sources)

verdict "§11 licence"
