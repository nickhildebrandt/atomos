# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname)"
cargo clippy --locked -p atomos-files -p atomos-files-model -p atomos-files-thumbnailer -p atomos-clocks --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)|-->" | head -40; echo "CLIPPY_EXIT=${PIPESTATUS[0]}"
for c in atomos-files-model atomos-files-thumbnailer atomos-clocks atomos-files; do
  cargo test --locked -p $c 2>&1 | grep -E "^test result|FAILED|panicked|left a process|error:" | head -30; echo "TEST_EXIT $c=${PIPESTATUS[0]}"
done
