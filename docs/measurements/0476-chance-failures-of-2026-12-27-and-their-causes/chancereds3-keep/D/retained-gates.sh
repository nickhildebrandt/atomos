# SPDX-License-Identifier: Apache-2.0
# Strand D, "retained" mend: clippy and the retained/program tests once
set -u
echo "== $(date -u +%FT%TZ) $(hostname)"
cargo clippy --locked -p atomos-testkit -p atomos-compositor --all-targets --all-features -- -D warnings 2>&1 | grep -E "^(warning|error)" -A6 | head -n 30
echo "clippy exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-testkit --test retained 2>&1 | grep -E "^test result|panicked|FAILED" | head -n 10
echo "testkit retained exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-testkit --lib 2>&1 | grep -E "^test result|panicked|FAILED" | head -n 10
echo "testkit lib exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-compositor --test retained --test program 2>&1 | grep -E "^test result|panicked|FAILED|Running" | head -n 20
echo "compositor retained+program exit ${PIPESTATUS[0]}"
cargo doc --locked --no-deps -p atomos-testkit 2>&1 | grep -E "^(warning|error)" -A4 | head -n 20
echo "doc exit ${PIPESTATUS[0]}"
echo "== done $(date -u +%FT%TZ)"
