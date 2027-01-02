# SPDX-License-Identifier: Apache-2.0
set -u
# Strand A: the GTK menu test's runs (measurement 0367's method). Arguments: runs, label, mode (all | alone | final).
runs="${1:-300}"; label="${2:-gtk}"; mode="${3:-all}"
block=$PWD; OUT=$block/target/strand-a/$label-$(date +%Y%m%dT%H%M%S); mkdir -p "$OUT/runs" "$OUT/prof"
average() { cut -d' ' -f1-3 /proc/loadavg; }
echo "out=$OUT host=$(hostname) nproc=$(nproc) loadavg=$(average)"
executable() { grep -o '"executable":"[^"]*"' "$1" | tail -1 | cut -d'"' -f4; }
T=a_gtk_menu_opened_by_its_key_again_and_again_leaves_its_window_taking_clicks_and_drags
loaders=()
load_on() { for _ in $(seq $(( $(nproc) * 3 ))); do timeout 3000 yes >/dev/null & loaders+=($!); done; }
load_off() { for pid in "${loaders[@]}"; do kill "$pid" 2>/dev/null; done; wait "${loaders[@]}" 2>/dev/null; loaders=(); }
round() { # name binary parallel
    local name="$1" bin="$2" par="$3"
    seq "$runs" | xargs -P "$par" -I{} env LLVM_PROFILE_FILE="$OUT/prof/$name-{}-%p-%m%c.profraw" \
        sh -c '"$0" --exact "$1" --nocapture >"$2.{}" 2>&1 || echo "FAIL {}"' "$bin" "$T" "$OUT/runs/$name" >"$OUT/$name.fails"
    echo "ROUND $name: runs $runs, exit-0-with-'1 passed' $(grep -l 'test result: ok. 1 passed' "$OUT/runs/$name".* | wc -l), failed $(wc -l <"$OUT/$name.fails"), profiles $(ls "$OUT/prof" | grep -c "^$name-"), loadavg $(average)"
    for f in $(head -4 "$OUT/$name.fails" | cut -d' ' -f2); do
        echo "--- $name run $f"; grep -E "DIAG|panicked" "$OUT/runs/$name.$f" | cut -c1-200 | tail -30
        grep -o '("[a-z ]*", false)' "$OUT/runs/$name.$f" | sort | uniq -c
    done
    rm -f "$OUT/prof/$name"-*.profraw
}
export CARGO_TARGET_DIR=$block/target
cargo test --locked -p atomos-compositor --test gtk --no-run --message-format=json >"$OUT/plain.json" 2>"$OUT/plain.err" || { tail -30 "$OUT/plain.err"; exit 1; }
PLAIN=$(executable "$OUT/plain.json")
round "$label-alone" "$PLAIN" 16
load_on
round "$label-load" "$PLAIN" 32
load_off
[ "$mode" = alone ] && exit 0
export CARGO_TARGET_DIR=$block/target/strand-a-coverage
eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"
export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
cargo test --locked -p atomos-compositor --test gtk --no-run --message-format=json >"$OUT/cov.json" 2>"$OUT/cov.err" || { tail -30 "$OUT/cov.err"; exit 1; }
COV=$(executable "$OUT/cov.json"); echo "instrumented: $(grep -c __llvm_prf_cnts "$COV") wrapper=${RUSTC_WRAPPER:-none}"
round "$label-coverage" "$COV" 16
load_on
round "$label-coverage-load" "$COV" 32
load_off
rm -rf "$OUT/prof"
if [ "$mode" = final ]; then
    unset RUSTC_WRAPPER LLVM_PROFILE_FILE CARGO_LLVM_COV CARGO_LLVM_COV_TARGET_DIR __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTDOCFLAGS 2>/dev/null
    export CARGO_TARGET_DIR=$block/target
    cargo clippy --locked -p atomos-compositor --all-targets --all-features -- -D warnings; echo "CLIPPY exit=$?"
    cargo test --locked -p atomos-compositor --test gtk; echo "TEST atomos-compositor gtk exit=$?"
fi
