#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Scratch (isabaseline): the workspace's measurement tests on code compiled for
# x86-64-v2 and for x86-64-v3, interleaved case by case, the order of the two
# levels swapped every round, on one machine.
set -u
base=${CARGO_TARGET_DIR:-target}
grep -m1 'model name' /proc/cpuinfo
cases=(
    "4 atomos-image-viewer-model measurements a_slider_drag_is_timed_in_the_processor_time_of_its_threads"
    "2 atomos-image-viewer-model measurements every_adjustment_is_timed_at_24_megapixels"
    "3 atomos-crc measurement the_tables_are_timed_against_the_bitwise_loop"
    "3 atomos-graph measurement the_engine_on_a_project_of_a_hundred_thousand_nodes"
    "3 atomos-config edit an_operation_on_the_largest_file_costs_under_a_millisecond"
    "3 atomos-vault journal what_an_epoch_and_a_file_cost_the_verifier"
)
for level in v3 v2; do
    for case in "${cases[@]}"; do
        set -- $case
        RUSTFLAGS="-C target-cpu=x86-64-$level" CARGO_TARGET_DIR="$base/isa-$level" \
            cargo test --release -q -p "$2" --test "$3" --no-run 2>&1 | tail -3
    done
done
for case in "${cases[@]}"; do
    set -- $case
    for round in $(seq 1 "$1"); do
        order="v3 v2"
        [ $((round % 2)) -eq 0 ] && order="v2 v3"
        for level in $order; do
            echo "=== $2 $4 round $round level $level $(cut -d' ' -f1 /proc/loadavg)"
            RUSTFLAGS="-C target-cpu=x86-64-$level" CARGO_TARGET_DIR="$base/isa-$level" \
                timeout 1800 cargo test --release -q -p "$2" --test "$3" -- \
                --ignored --nocapture --test-threads=1 --exact "$4"
            echo "=== exit $? load $(cut -d' ' -f1 /proc/loadavg)"
        done
    done
done
