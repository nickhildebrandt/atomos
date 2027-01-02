# SPDX-License-Identifier: Apache-2.0
set -u
rounds=200
block=$PWD
OUT=$block/target/strand-a/dock-$(date +%Y%m%dT%H%M%S); mkdir -p "$OUT/runs" "$OUT/prof"
echo "out=$OUT host=$(hostname) loadavg=$(cat /proc/loadavg)"
executable() { grep -o '"executable":"[^"]*"' "$1" | tail -1 | cut -d'"' -f4; }
build() { local json="$1"; shift; cargo test --locked "$@" --no-run --message-format=json >"$json" 2>"$json.err" || { tail -40 "$json.err"; exit 1; }; }
round() {
    local name="$1" bin="$2" expected="$3" par="$4"
    seq "$rounds" | xargs -P "$par" -I{} env LLVM_PROFILE_FILE="$OUT/prof/$name-{}-%p-%m%c.profraw" \
        sh -c '"$0" >"$1.{}" 2>&1 || echo "FAIL {}"' "$bin" "$OUT/runs/$name" >"$OUT/$name.fails"
    local passed; passed=$(grep -l "test result: ok. $expected passed" "$OUT/runs/$name".* | wc -l)
    echo "ROUND $name: runs $rounds, exit-0-with-'$expected passed' $passed, failed $(wc -l <"$OUT/$name.fails"), profiles $(ls "$OUT/prof" | grep -c "^$name-"), loadavg $(cut -d' ' -f1-3 /proc/loadavg)"
    for f in $(head -3 "$OUT/$name.fails" | cut -d' ' -f2); do echo "--- $name run $f:"; tail -30 "$OUT/runs/$name.$f"; done
    rm -f "$OUT/prof/$name"-*.profraw
}
regressions=crates/atomos-monitor/tests/dock.proptest-regressions
rm -f "$regressions"
export CARGO_TARGET_DIR=$block/target/strand-a-base-layout
cp crates/atomos-monitor/src/layout.rs "$OUT/layout.rs.mended"
git show HEAD:crates/atomos-monitor/src/layout.rs > crates/atomos-monitor/src/layout.rs
build "$OUT/dock-base.json" -p atomos-monitor --test dock
BASE=$(executable "$OUT/dock-base.json")
for t in the_dock_moved_after_a_confirmed_change_shows_the_set_as_it_was_left one_twin_left_of_two_is_shown_alike_on_either_connector; do
    "$BASE" --exact $t >"$OUT/base-$t.log" 2>&1; echo "BASE-LAYOUT $t exit=$?"; grep -A3 "panicked" "$OUT/base-$t.log" | cut -c1-400
done
cp "$OUT/layout.rs.mended" crates/atomos-monitor/src/layout.rs
export CARGO_TARGET_DIR=$block/target
build "$OUT/dock.json" -p atomos-monitor --test dock
DOCK=$(executable "$OUT/dock.json")
for t in the_dock_moved_after_a_confirmed_change_shows_the_set_as_it_was_left one_twin_left_of_two_is_shown_alike_on_either_connector; do
    "$DOCK" --exact $t >/dev/null 2>&1; echo "NAMED $t exit=$?"
done
round dock-alone "$DOCK" 3 16
ls "$regressions" 2>/dev/null && { cat "$regressions"; rm -f "$regressions"; }
export CARGO_TARGET_DIR=$block/target/strand-a-coverage
eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"
export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
build "$OUT/dock-cov.json" -p atomos-monitor --test dock
DOCK=$(executable "$OUT/dock-cov.json")
echo "instrumented: $(grep -c __llvm_prf_cnts "$DOCK") wrapper=${RUSTC_WRAPPER:-none}"
round dock-coverage "$DOCK" 3 16
ls "$regressions" 2>/dev/null && { cat "$regressions"; rm -f "$regressions"; }
unset RUSTC_WRAPPER LLVM_PROFILE_FILE CARGO_LLVM_COV CARGO_LLVM_COV_TARGET_DIR __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTDOCFLAGS 2>/dev/null
export CARGO_TARGET_DIR=$block/target
cargo clippy --locked -p atomos-monitor --all-targets --all-features -- -D warnings; echo "CLIPPY exit=$?"
cargo clippy --locked -p atomos-monitor --no-deps --all-targets --all-features -- -D warnings; echo "CLIPPY no-deps exit=$?"
cargo test --locked -p atomos-monitor; echo "TEST atomos-monitor exit=$?"
