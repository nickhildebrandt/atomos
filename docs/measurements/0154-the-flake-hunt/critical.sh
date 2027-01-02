#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# critical.sh <cpus> <copies> <iterations>: the standalone test alone, copies at once.
set -uo pipefail
cd /srv/work/hunt-dev/h/crates/atomos-text-editor || exit 2
b=$(ls -t ../../target/debug/build/atomos-text-editor/*/out/window-* | grep -v '\.d$' | head -1)
out=/srv/work/hunt-dev/critical; mkdir -p $out
for i in $(seq 1 $3); do
  for c in $(seq 1 $2); do
    CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 300 taskset -c $1 nice -n 19 $b --exact a_standalone_process_keeps_no_session > $out/run-$i-$c.log 2>&1 &
  done
  wait
  echo "iteration $i: $(grep -L 'test result: ok' $out/run-$i-*.log | wc -l) failed, $(grep -l HUNT-STACK $out/run-$i-*.log | wc -l) with a stack"
done
