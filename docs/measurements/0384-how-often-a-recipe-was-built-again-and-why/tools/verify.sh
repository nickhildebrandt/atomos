#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Verification (scratch, never committed): the real build scripts' epochs at
# three commits, read from the out_dir cargo reports for each build script.
set -u
B=$(pwd)
S=/srv/work/slots/$(id -un)/rkverify
rm -rf "$S"
trap 'rm -rf "$S"' EXIT
mkdir -p "$S/hist"
export RUSTUP_TOOLCHAIN=1.101.0
export GIT_INDEX_FILE=$S/index
H=$S/hist
cargo --version
cargo config get build 2>/dev/null | head -5
verify() { # $1 label, $2 dir
    echo "VERIFY-START $1 $(date +%s) $(git -C "$2" rev-parse HEAD 2>/dev/null)"
    (cd "$2" && cargo check --locked -p atomos-modules -p atomos-engine --message-format=json 2> "$S/v.$1.err" > "$S/v.$1.json")
    echo "VERIFY-CHECK-EXIT $1 $?"
    tail -3 "$S/v.$1.err"
    for d in $(grep '"reason":"build-script-executed"' "$S/v.$1.json" | grep -oP '"package_id":"[^"]*atomos-(modules|engine)[^"]*".*?"out_dir":"\K[^"]+'); do
        echo "VERIFY-OUTDIR $1 $d"
        for f in "$d/epochs.rs" "$d/epoch.rs"; do
            [ -f "$f" ] && grep -P '^\s*"(zfs|ingress)" =>|const RECIPES' "$f" | sed "s/^/VERIFY	$1	/"
        done
    done
    echo "VERIFY-END $1 $(date +%s)"
}
verify head "$B"
c0=$(git rev-list --first-parent -n 101 46b25c9926 | tail -1)
c50=$(git rev-list --first-parent --reverse -n 101 46b25c9926 | sed -n 51p)
git --work-tree="$H" read-tree "$c0" && git --work-tree="$H" checkout-index -a -f -u
echo "C0 $c0"
verify c0 "$H"
git --work-tree="$H" update-index -q --refresh
git --work-tree="$H" read-tree -m -u "$c0" "$c50"
echo "C50 $c50"
verify c50 "$H"
echo DONE
