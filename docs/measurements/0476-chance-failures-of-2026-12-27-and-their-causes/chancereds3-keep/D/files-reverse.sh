# SPDX-License-Identifier: Apache-2.0
# Strand D, Files port: the new browsing step on the slot without the port (reversed in a copy of the crate's tree), then with it
set -u
P=$1
echo "== $(date -u +%FT%TZ) $(hostname)"
base=$CARGO_TARGET_DIR
export CARGO_TARGET_DIR=$base/chDbase
cp -a crates/atomos-files/src/slot /tmp/chD-slot-kept || exit 7
printf '%s\n' "$P" | patch -R -p1 || { cp -a /tmp/chD-slot-kept/. crates/atomos-files/src/slot/; exit 6; }
cargo test --locked -p atomos-files --test window -- --exact browsing_reads_a_folder_again_once_it_changed 2>&1 | grep -E "panicked|left|right|test result|passed|failed" | head -n 12
echo "without the port: exit ${PIPESTATUS[0]}"
rm -rf crates/atomos-files/src/slot && cp -a /tmp/chD-slot-kept crates/atomos-files/src/slot && rm -rf /tmp/chD-slot-kept
cargo test --locked -p atomos-files --test window -- --exact browsing_reads_a_folder_again_once_it_changed 2>&1 | grep -E "panicked|test result|passed|failed" | head -n 6
echo "with the port: exit ${PIPESTATUS[0]}"
echo "== done $(date -u +%FT%TZ)"
