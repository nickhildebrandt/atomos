# SPDX-License-Identifier: Apache-2.0
# Strand D, Files port: the crate's tests whole and its clippy
set -u
echo "== $(date -u +%FT%TZ) $(hostname)"
cargo clippy --locked -p atomos-files --all-targets --all-features -- -D warnings 2>&1 | tail -40
echo "clippy exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-files 2>&1 | grep -E "^(test result|     Running|error|failures:|---- )|panicked|FAILED" | tail -80
echo "test exit ${PIPESTATUS[0]}"
echo "== done $(date -u +%FT%TZ)"
