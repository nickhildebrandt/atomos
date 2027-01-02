# SPDX-License-Identifier: Apache-2.0
set -u
echo "host $(hostname) loadavg $(cat /proc/loadavg)"
cargo test --locked -p atomos-engine --test upstream 2>&1 | tail -6; echo "engine upstream exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-cli --lib -- testing::building 2>&1 | tail -8; echo "cli building exit ${PIPESTATUS[0]}"
cargo test --locked -p atomos-cli --lib -- lock:: 2>&1 | tail -4; echo "cli lock exit ${PIPESTATUS[0]}"
