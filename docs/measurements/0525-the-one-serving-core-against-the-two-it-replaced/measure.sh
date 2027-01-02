#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The oneserving measurement's steps on a build VM, run in the trials
# directory there (the lab's own, the two trees in it as base/ and tree/):
#   measure.sh build            both trees' race harness and small services built
#   measure.sh race <pairs>     the race, case A, <pairs> times base then tree
#                               alternated (ABBA: base,tree,tree,base,...)
#   measure.sh service <rounds> the small service, base and tree interleaved
#   measure.sh racebuild        the race harness alone, of RACE_A and RACE_B
#   RACE_A, RACE_B              the race's two trees (default base and tree)
# Every build target below the block: target/<side> (the harness), and
# target/ss-<side> (the small service). Results between ^MARK$ lines.
set -uo pipefail
B=$(pwd)
load() { echo "load $1 $(date '+%F %T') $(cat /proc/loadavg) nproc $(nproc) host $(hostname)"; }
harness() {
    (cd "$B/$1" && CARGO_TARGET_DIR="$B/target/$1" cargo test --locked --release -p atomos-reactor --test measure "${@:2}")
}
case "$1" in
build)
    load build-start
    for side in base tree; do
        harness "$side" --no-run || { echo "build of $side's harness failed"; exit 1; }
        [ -f "$B/small-service/$side/Cargo.lock" ] || cp "$B/$side/Cargo.lock" "$B/small-service/$side/Cargo.lock"
        (cd "$B/small-service/$side" && RUSTFLAGS="-C target-cpu=x86-64-v3" CFLAGS="-march=x86-64-v3" \
            CARGO_TARGET_DIR="$B/target/ss-$side" cargo build --release) || { echo "build of $side's small service failed"; exit 1; }
    done
    echo "SIZES-BEGIN"
    for side in base tree; do
        bin=$B/target/ss-$side/release/small-service
        cp "$bin" "$B/target/ss-$side/stripped"
        strip "$B/target/ss-$side/stripped"
        echo "size $side built $(stat -c %s "$bin") stripped $(stat -c %s "$B/target/ss-$side/stripped") sha256 $(sha256sum < "$bin" | cut -c1-16)"
        ldd "$bin" | sed "s/^/ldd $side /"
    done
    echo "SIZES-END"
    load build-end
    ;;
racebuild)
    load build-start
    for side in "${RACE_A:-base}" "${RACE_B:-tree}"; do
        harness "$side" --no-run || { echo "build of $side's harness failed"; exit 1; }
    done
    load build-end
    ;;
race)
    a=${RACE_A:-base} b=${RACE_B:-tree}
    order=()
    for ((i = 0; i < $2; i++)); do
        if ((i % 2 == 0)); then order+=("$a" "$b"); else order+=("$b" "$a"); fi
    done
    run=0
    for side in "${order[@]}"; do
        run=$((run + 1))
        echo "RACE-BEGIN $run $side"
        load start
        # case A alone: final2's harness holds a second ignored measurement
        harness "$side" -- --ignored --nocapture --test-threads=1 --exact case_a_the_reactor_serves_within_three_percent_of_a_bare_epoll_loop
        echo "exit $?"
        load end
        echo "RACE-END $run $side"
    done
    ;;
service)
    # SIDES (default "base tree") interleaved; SERVICE_MODE=memory reads memory at each phase.
    echo "SERVICE-BEGIN ${SERVICE_MODE:-time}"
    load start
    services=()
    for side in ${SIDES:-base tree}; do services+=("$side=$B/target/ss-$side/release/small-service"); done
    "$B/target/ss-tree/release/runner" "$2" "$B/sockets" "${services[@]}"
    echo "exit $?"
    load end
    echo "SERVICE-END"
    ;;
ssbuild)
    # The small services (and the key probe) built again after a change of their source.
    load start
    for side in ${SSIDES:-base tree tree-raw}; do
        [ -f "$B/small-service/$side/Cargo.lock" ] || cp "$B/${side}/Cargo.lock" "$B/small-service/$side/Cargo.lock"
        (cd "$B/small-service/$side" && RUSTFLAGS="-C target-cpu=x86-64-v3" CFLAGS="-march=x86-64-v3" \
            CARGO_TARGET_DIR="$B/target/ss-$side" cargo build --release) || { echo "build of $side's small service failed"; exit 1; }
    done
    [ -f "$B/small-service/keys/Cargo.lock" ] || cp "$B/tree/Cargo.lock" "$B/small-service/keys/Cargo.lock"
    (cd "$B/small-service/keys" && RUSTFLAGS="-C target-cpu=x86-64-v3" CARGO_TARGET_DIR="$B/target/ss-keys" cargo build --release) \
        || { echo "build of the key probe failed"; exit 1; }
    echo "SIZES-BEGIN"
    for side in ${SSIDES:-base tree tree-raw}; do
        bin=$B/target/ss-$side/release/small-service
        cp "$bin" "$B/target/ss-$side/stripped"
        strip "$B/target/ss-$side/stripped"
        echo "size $side built $(stat -c %s "$bin") stripped $(stat -c %s "$B/target/ss-$side/stripped") sha256 $(sha256sum < "$bin" | cut -c1-16)"
    done
    echo "SIZES-END"
    load end
    ;;
keys)
    echo "KEYS-BEGIN"
    load start
    for ((i = 0; i < $2; i++)); do
        for mode in std raw; do "$B/target/ss-keys/release/keys-probe" "$mode" || echo "keys-probe $mode exited $?"; done
    done
    load end
    echo "KEYS-END"
    ;;
calls)
    # Each small service's system calls, main's start to its exit, once.
    mkdir -p "$B/target/calls"
    for side in base tree; do
        printf '#!/bin/bash\nexec strace -qq -tt -T -o %q %q "$@"\n' "$B/target/calls/$side.strace" \
            "$B/target/ss-$side/release/small-service" > "$B/target/calls/$side.sh"
        chmod +x "$B/target/calls/$side.sh"
    done
    "$B/target/ss-tree/release/runner" 1 "$B/sockets" "base=$B/target/calls/base.sh" "tree=$B/target/calls/tree.sh"
    echo "exit $?"
    for side in base tree; do
        echo "CALLS-BEGIN $side"
        cat "$B/target/calls/$side.strace"
        echo "CALLS-END $side"
    done
    ;;
*) echo "usage: measure.sh build | race <pairs> | service <rounds>"; exit 2 ;;
esac
