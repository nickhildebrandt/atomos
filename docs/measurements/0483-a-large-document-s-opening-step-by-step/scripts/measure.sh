#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Measurement 0483: the opening, step by step, the shipped profile.
set -u
label=$1; rounds=$2; cases=$3
out=$PWD/target/m0483/$label; mkdir -p "$out"
bin=$(nice -n 19 cargo test --locked --release -p atomos-text-editor --test window --no-run 2>&1 | tee "$out/build.log" | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
[ -n "$bin" ] || { tail -30 "$out/build.log"; exit 1; }
bin=$PWD/$bin; echo "binary $bin $(sha256sum "$bin" | cut -c1-16)"
echo "host $(hostname) nproc $(nproc) $(date -u +%FT%TZ)"
for round in $(seq 1 "$rounds"); do
  for case in ${cases//,/ }; do
    ATOMOS_MEASURE_0483=$case timeout 1200 "$bin" --ignored --exact the_opening_of_a_document_is_measured_step_by_step --nocapture 2>&1 | grep -E "^0483|panicked|FAILED" | sed "s/^/round=$round /"
  done
done | tee "$out/0483.log"
