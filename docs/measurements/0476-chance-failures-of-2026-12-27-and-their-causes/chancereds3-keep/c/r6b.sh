# SPDX-License-Identifier: Apache-2.0
set -u
echo "HEAD=$(git rev-parse --short=10 HEAD) host=$(hostname)"
for i in 1 2 3 4 5 6 7 8 9 10; do nice -n 19 timeout 900 cargo test --locked -p atomos-files-thumbnailer 2>&1 | grep -E "^test result: .* [1-9][0-9]* passed|FAILED|panicked" ; echo "TEST_EXIT[$i]=${PIPESTATUS[0]}"; done
nice -n 19 timeout 900 cargo clippy --locked -p atomos-files-thumbnailer --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)|-->" | head; echo "CLIPPY_EXIT=${PIPESTATUS[0]}"
