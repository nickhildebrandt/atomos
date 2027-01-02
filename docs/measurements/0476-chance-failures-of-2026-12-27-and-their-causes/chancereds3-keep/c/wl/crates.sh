# SPDX-License-Identifier: Apache-2.0
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname)"
cargo clippy --locked -p atomos-wayland --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)|-->" | head -40; echo "CLIPPY_EXIT=${PIPESTATUS[0]}"
cargo test --locked -p atomos-wayland 2>&1 | grep -E "^test result|FAILED|panicked|error:" | head -60; echo "TEST_EXIT=${PIPESTATUS[0]}"
