#!/usr/bin/env bash
# CONTRIBUTING.md §2 — the toolchain is pinned to a concrete current stable
# release, and nothing in the tree depends on an unstable feature.
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

PIN_FILE="$REPO_ROOT/rust-toolchain.toml"

if [ ! -f "$PIN_FILE" ]; then
    fail "rust-toolchain.toml is missing; §2 requires the toolchain to be pinned"
    verdict "§2 toolchain and edition"
fi

channel="$(grep -E '^[[:space:]]*channel[[:space:]]*=' "$PIN_FILE" | head -1 | sed -E 's/.*"(.*)".*/\1/')"

case "$channel" in
    stable|beta|nightly|nightly-*|beta-*)
        fail "channel is \"$channel\"; §2 requires a concrete version such as \"1.98.1\", never a floating or unstable channel"
        ;;
    [0-9]*.[0-9]*)
        note "pinned to $channel"
        ;;
    *)
        fail "channel \"$channel\" is not a recognised stable version"
        ;;
esac

# The pin must not lag behind the current stable release. rustup knows; when it
# is unavailable (a container without it) the check reports that rather than
# passing silently.
if command -v rustup >/dev/null 2>&1; then
    if rustup check 2>/dev/null | grep -qE '^stable-.*update available'; then
        latest="$(rustup check 2>/dev/null | grep -E '^stable-' | sed -E 's/.*-> ([0-9.]+).*/\1/')"
        fail "pinned to $channel but current stable is $latest; §2 makes the MSRV the current stable release"
    fi
else
    note "rustup not available, cannot compare against current stable"
fi

while IFS= read -r file; do
    if grep -qE '^[[:space:]]*#!\[feature\(' "$file"; then
        fail "$(rel "$file") uses #![feature(...)]; §2 forbids depending on unstable features"
    fi
done < <(rust_sources)

verdict "§2 toolchain and edition"
