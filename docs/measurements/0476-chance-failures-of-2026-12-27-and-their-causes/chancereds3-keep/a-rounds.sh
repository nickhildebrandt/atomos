#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Strand A's rounds (chancereds3): measurement 0367's method -- the test
# programs built once, copies run many at once; load = three `yes` per
# processor at the same nice; a run counts by its exit code and its own
# "N passed" line. Arguments: what to do (base | current), rounds.
set -u
what="$1"; rounds="${2:-200}"
block=$PWD
OUT=$block/target/strand-a/$what-$(date +%Y%m%dT%H%M%S)
mkdir -p "$OUT/runs" "$OUT/prof"
echo "out=$OUT host=$(hostname) nproc=$(nproc) loadavg=$(cat /proc/loadavg)"

executable() { grep -o '"executable":"[^"]*"' "$1" | tail -1 | cut -d'"' -f4; }

build() { # <json> <cargo test args...>
    local json="$1"; shift
    cargo test --locked "$@" --no-run --message-format=json >"$json" 2>"$json.err" \
        || { tail -40 "$json.err"; exit 1; }
}

coverage_env() {
    eval "$(cargo llvm-cov show-env --export-prefix 2>/dev/null)"
    export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
}

loaders=()
load_on() {
    for _ in $(seq $(( $(nproc) * 3 ))); do timeout 3000 yes >/dev/null & loaders+=($!); done
}
load_off() {
    for pid in "${loaders[@]}"; do kill "$pid" 2>/dev/null; done
    wait "${loaders[@]}" 2>/dev/null; loaders=()
}

# round <name> <binary> <filter> <expected passed> <parallel> [exact]
round() {
    local name="$1" bin="$2" filter="$3" expected="$4" par="$5" exact="${6:-}"
    local start; start=$(date +%s)
    seq "$rounds" | xargs -P "$par" -I{} env LLVM_PROFILE_FILE="$OUT/prof/$name-{}-%p-%m%c.profraw" \
        sh -c '"$0" $4 "$1" >"$2.{}" 2>&1 || echo "FAIL {}"' "$bin" "$filter" "$OUT/runs/$name" "$exact" \
        >"$OUT/$name.fails"
    local load; load=$(cut -d' ' -f1-3 /proc/loadavg)
    local passed; passed=$(grep -l "test result: ok. $expected passed" "$OUT/runs/$name".* | wc -l)
    local failed; failed=$(wc -l <"$OUT/$name.fails")
    echo "ROUND $name: runs $rounds, exit-0-with-'$expected passed' $passed, failed $failed, loadavg-at-end $load, $(( $(date +%s) - start )) s"
    for f in $(head -3 "$OUT/$name.fails" | cut -d' ' -f2); do
        echo "--- $name run $f:"; grep -v "^test .* ok$" "$OUT/runs/$name.$f" | tail -25
    done
    rm -f "$OUT/prof/$name"-*.profraw
}

STARVATION=probe::starvation::tests::
NET=net::tests::a_dhcp_discovery_an_arp_probe_and_a_padi_leave_by_one_card_which_alone_is_heard

case "$what" in
base)
    src=$block/target/strand-a-base-src
    rm -rf "$src"; mkdir -p "$src"
    git archive HEAD | tar -x -C "$src"
    cd "$src" || exit 1
    export CARGO_TARGET_DIR=$block/target/strand-a-base-target
    build "$OUT/testd.json" -p atomos-testd --bin atomos-testd
    TESTD=$(executable "$OUT/testd.json")
    n=$("$TESTD" --list "$STARVATION" 2>/dev/null | grep -c ': test$')
    echo "base starvation tests: $n"
    round base-starvation-alone "$TESTD" "$STARVATION" "$n" 16
    load_on; round base-starvation-load "$TESTD" "$STARVATION" "$n" 64; load_off
    ;;
coverage)
    export CARGO_TARGET_DIR=$block/target/strand-a-coverage
    coverage_env
    echo "RUSTC_WRAPPER=${RUSTC_WRAPPER:-none} LLVM_PROFILE_FILE=${LLVM_PROFILE_FILE:-none}"
    build "$OUT/testd-cov.json" -p atomos-testd --bin atomos-testd
    build "$OUT/sys-cov.json" -p atomos-syscall --lib
    TESTD=$(executable "$OUT/testd-cov.json"); SYS=$(executable "$OUT/sys-cov.json")
    echo "instrumented: testd $(grep -c __llvm_prf_cnts "$TESTD") syscall $(grep -c __llvm_prf_cnts "$SYS")"
    n=$("$TESTD" --list "$STARVATION" 2>/dev/null | grep -c ': test$')
    LLVM_PROFILE_FILE="$OUT/prof/probe-%p-%m%c.profraw" "$TESTD" --exact probe::starvation::tests::a_flood_is_sent_to_the_client_s_card_and_its_offers_taken >/dev/null 2>&1
    echo "a run's profiles: $(ls "$OUT/prof" | wc -l)"
    round starvation-coverage "$TESTD" "$STARVATION" "$n" 16
    round net-coverage "$SYS" "$NET" 1 16 --exact
    load_on
    round starvation-coverage-load "$TESTD" "$STARVATION" "$n" 64
    round net-coverage-load "$SYS" "$NET" 1 64 --exact
    load_off
    ;;
current)
    export CARGO_TARGET_DIR=$block/target
    build "$OUT/testd.json" -p atomos-testd --bin atomos-testd
    build "$OUT/sys.json" -p atomos-syscall --lib
    TESTD=$(executable "$OUT/testd.json"); SYS=$(executable "$OUT/sys.json")
    n=$("$TESTD" --list "$STARVATION" 2>/dev/null | grep -c ': test$')
    echo "starvation tests: $n"
    round starvation-alone "$TESTD" "$STARVATION" "$n" 16
    round net-alone "$SYS" "$NET" 1 16 --exact
    load_on
    round starvation-load "$TESTD" "$STARVATION" "$n" 64
    round net-load "$SYS" "$NET" 1 64 --exact
    load_off
    export CARGO_TARGET_DIR=$block/target/strand-a-coverage
    coverage_env
    build "$OUT/testd-cov.json" -p atomos-testd --bin atomos-testd
    build "$OUT/sys-cov.json" -p atomos-syscall --lib
    TESTD=$(executable "$OUT/testd-cov.json"); SYS=$(executable "$OUT/sys-cov.json")
    round starvation-coverage "$TESTD" "$STARVATION" "$n" 16
    round net-coverage "$SYS" "$NET" 1 16 --exact
    load_on
    round starvation-coverage-load "$TESTD" "$STARVATION" "$n" 64
    round net-coverage-load "$SYS" "$NET" 1 64 --exact
    load_off
    ;;
esac
echo "done loadavg=$(cat /proc/loadavg)"
