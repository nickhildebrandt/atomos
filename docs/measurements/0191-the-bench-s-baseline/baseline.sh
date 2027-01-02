#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# baseline (fix round 1): the bench of this block's tree, the same version twice, the scenarios named
set -u; export PATH=$HOME/.cargo/bin:$PATH CARGO_BUILD_JOBS=32
R=$(git rev-parse --show-toplevel)
B=/srv/work/benchgate-base; cd $B
[ -d src ] || git clone -q --no-checkout "$R/.git" src
cd src && git reset -q --hard b653c876f && git clean -qfd -e target && git apply --index $B/work.patch || { echo apply failed; exit 1; }
. ci/release-flags.sh
mapfile -t cfg < <(release_build_config "$PWD")
args=()
while read -r p _; do args+=(-p "$p"); done < <(release_programs "$PWD")
while read -r p; do args+=(-p "$p"); done < <(release_tools)
while read -r p _; do args+=(-p "$p"); done < <(release_desktop_programs)
nice -n 19 timeout 3000 cargo build --quiet "${cfg[@]}" "${args[@]}" --release || { echo "build failed"; exit 1; }
release_manual "$PWD" "$PWD/target" > $B/manual.log 2>&1 || { echo manual failed; exit 1; }
release_desktop "$PWD/target" > $B/desktop.log 2>&1 || { echo desktop failed; exit 1; }
echo "programs built $(date -u +%H:%M:%SZ)"
rm -rf $B/baseline
scenarios=(); for name in "$@"; do scenarios+=(--scenario "$name"); done
timeout 18000 cargo xtask bench --before "$PWD" --candidate "$PWD" --into $B/baseline "${scenarios[@]}"
echo "bench exit=$? $(date -u +%H:%M:%SZ)"
