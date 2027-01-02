#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Measurement driver (scratch, never committed), run on a build VM from the
# root of a checkout of 46b25c9926. For each of the 101
# commits of develop ending at 46b25c9926 (oldest first), lays the commit's
# tree in a checkout of its own (only changed files rewritten), works out the
# zfs and ingress module epochs and the engine's RECIPES epoch by the same
# atomos-epoch calls the build scripts make, and each typed recipe's own key;
# prints the numbers, the epochs' file sets' changes and which changed files
# are in them. Then verifies the tool against real build-script output at
# three commits.
set -u
B=$(pwd)
L=$(dirname "$(realpath "$0")")
S=/srv/work/slots/$(id -un)/rkmeasure
H=$S/hist
OUT=$S/out
export CARGO_TARGET_DIR=$S/target
export RUSTUP_TOOLCHAIN=1.101.0
export RUSTFLAGS="--cap-lints warn"
export GIT_INDEX_FILE=$S/index
TIP=46b25c9926
rm -rf "$S"
trap 'rm -rf "$S"' EXIT
mkdir -p "$H" "$OUT" "$S/epochtool/src" "$S/recipetool/src"
cp "$L/epochtool/src/main.rs.txt" "$S/epochtool/src/main.rs"
cp "$L/recipetool/src/main.rs.txt" "$S/recipetool/src/main.rs"
cat > "$S/epochtool/Cargo.toml" <<EOF
[package]
name = "epochtool"
version = "0.0.0"
edition = "2024"
[workspace]
[dependencies]
atomos-epoch = { path = "$H/crates/atomos-epoch" }
atomos-cargo = { path = "$H/crates/atomos-cargo" }
EOF
cat > "$S/recipetool/Cargo.toml" <<EOF
[package]
name = "recipetool"
version = "0.0.0"
edition = "2024"
[workspace]
[dependencies]
atomos-recipe = { path = "$H/crates/atomos-recipe" }
EOF
mapfile -t commits < <(git rev-list --first-parent --reverse -n 101 "$TIP")
echo "MERGES $(git rev-list --merges -n 101 "$TIP" | wc -l) COMMITS ${#commits[@]}"
normalize() { # $1 crate dir; stdin FILE lines -> repo-relative sorted paths
    sed -n 's/^FILE\t//p' | (cd "$H/$1" && xargs -d '\n' realpath -ms --relative-to="$H") | sort -u
}
items() { sed -n 's/^COMMENT\t//p' "$1" | sed 's/: /:\n/; s/, /\n/g'; }
prev=""
i=0
for c in "${commits[@]}"; do
    start=$(date +%s)
    if [ -z "$prev" ]; then
        git --work-tree="$H" read-tree "$c" && git --work-tree="$H" checkout-index -a -f -u \
            || { echo "CHECKOUT-FAIL $c"; exit 4; }
    else
        git --work-tree="$H" update-index -q --refresh
        git --work-tree="$H" read-tree -m -u "$prev" "$c" || { echo "READTREE-FAIL $c"; exit 4; }
    fi
    ver=$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version = "\(.*\)"/\1/p}' "$H/Cargo.toml")
    zid=$(grep -oP 'pub const ID: (ModuleId = ModuleId::new\(|&str = )"\K[^"]+' "$H/crates/atomos-modules/src/zfs.rs")
    iid=$(grep -oP 'pub const ID: (ModuleId = ModuleId::new\(|&str = )"\K[^"]+' "$H/crates/atomos-modules/src/ingress.rs")
    echo "COMMIT $i $c ver=$ver zid=$zid iid=$iid"
    cp "$H/Cargo.lock" "$S/epochtool/Cargo.lock"
    cp "$H/Cargo.lock" "$S/recipetool/Cargo.lock"
    cargo build --offline -q --manifest-path "$S/epochtool/Cargo.toml" > "$OUT/build.log" 2>&1 \
        || { echo "EPOCHTOOL-BUILD-FAIL $i"; tail -30 "$OUT/build.log"; }
    cargo build --offline -q --manifest-path "$S/recipetool/Cargo.toml" > "$OUT/rbuild.log" 2>&1 \
        || { echo "RECIPETOOL-BUILD-FAIL $i"; tail -30 "$OUT/rbuild.log"; }
    (cd "$H/crates/atomos-modules" && "$CARGO_TARGET_DIR/debug/epochtool" atomos-modules "$ver" ID "$zid" zfs) > "$OUT/$i.zfs" 2> "$OUT/$i.zfs.err" || { echo "TOOL-FAIL zfs $i"; tail -5 "$OUT/$i.zfs.err"; }
    (cd "$H/crates/atomos-modules" && "$CARGO_TARGET_DIR/debug/epochtool" atomos-modules "$ver" ID "$iid" ingress) > "$OUT/$i.ingress" 2> "$OUT/$i.ingress.err" || { echo "TOOL-FAIL ingress $i"; tail -5 "$OUT/$i.ingress.err"; }
    (cd "$H/crates/atomos-engine" && "$CARGO_TARGET_DIR/debug/epochtool" atomos-engine "$ver" - RECIPES facility) > "$OUT/$i.recipes" 2> "$OUT/$i.recipes.err" || { echo "TOOL-FAIL recipes $i"; tail -5 "$OUT/$i.recipes.err"; }
    "$CARGO_TARGET_DIR/debug/recipetool" > "$OUT/$i.typed" 2> "$OUT/$i.typed.err" || { echo "TOOL-FAIL typed $i"; tail -5 "$OUT/$i.typed.err"; }
    for n in zfs ingress recipes; do
        dir=crates/atomos-modules; [ $n = recipes ] && dir=crates/atomos-engine
        grep -P '^(EPOCH|STALE)\t' "$OUT/$i.$n"
        normalize $dir < "$OUT/$i.$n" > "$OUT/$i.$n.files"
        echo "COUNT	$n	$(wc -l < "$OUT/$i.$n.files")"
        items "$OUT/$i.$n" > "$OUT/$i.$n.items"
        if [ -n "$prev" ]; then
            p=$((i - 1))
            diff "$OUT/$p.$n.items" "$OUT/$i.$n.items" | grep '^[<>]' | sed "s/^/ITEM	$n	/" | head -40
            comm -13 "$OUT/$p.$n.files" "$OUT/$i.$n.files" | sed "s/^/SET+	$n	/" | head -40
            comm -23 "$OUT/$p.$n.files" "$OUT/$i.$n.files" | sed "s/^/SET-	$n	/" | head -40
            git diff --name-only "$prev" "$c" | sort -u > "$OUT/$i.changed"
            sort -u "$OUT/$p.$n.files" "$OUT/$i.$n.files" | comm -12 - "$OUT/$i.changed" | sed "s/^/HIT	$n	/"
        fi
    done
    cat "$OUT/$i.typed"
    echo "TOOK $(( $(date +%s) - start ))"
    prev=$c
    last=$i
    i=$((i + 1))
done
for n in zfs ingress recipes; do
    sed "s/^/HEADFILE	$n	/" "$OUT/$last.$n.files"
    sed -n 's/^COMMENT\t/HEADCOMMENT\t/p' "$OUT/$last.$n"
done
# Verification against real build scripts: the block itself (HEAD), then the
# checkout at the first commit and at commit 50.
verify() { # $1 label, $2 dir
    echo "VERIFY-START $1 $(date +%s)"
    (cd "$2" && cargo check --locked -q -p atomos-modules -p atomos-engine > "$OUT/v.$1.log" 2>&1)
    echo "VERIFY-CHECK-EXIT $1 $?"
    for f in $(find "$CARGO_TARGET_DIR/debug/build" -newer "$OUT/v.$1.stamp" \( -path '*atomos-modules-*/out/epochs.rs' -o -path '*atomos-engine-*/out/epoch.rs' \)); do
        echo "VERIFY-FILE $1 $f"
        grep -P '^\s*"(zfs|ingress)" =>|const RECIPES' "$f" | sed "s/^/VERIFY	$1	/"
    done
    echo "VERIFY-END $1 $(date +%s)"
}
touch "$OUT/v.head.stamp"; verify head "$B"
git --work-tree="$H" update-index -q --refresh
git --work-tree="$H" read-tree -m -u "${commits[$last]}" "${commits[0]}" || echo "READTREE-FAIL verify 0"
touch "$OUT/v.c0.stamp"; verify c0 "$H"
git --work-tree="$H" update-index -q --refresh
git --work-tree="$H" read-tree -m -u "${commits[0]}" "${commits[50]}" || echo "READTREE-FAIL verify 50"
touch "$OUT/v.c50.stamp"; verify c50 "$H"
rm -rf "$S"
echo "DONE"
