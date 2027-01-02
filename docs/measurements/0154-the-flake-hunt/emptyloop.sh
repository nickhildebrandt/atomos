#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# jump3.sh <cpus> <tag> <iterations>: the instrumented window test, six at once on <cpus>.
set -uo pipefail
cd /srv/work/hunt-dev/h/crates/atomos-text-editor || exit 2
b=$(ls -t ../../target/debug/build/atomos-text-editor/*/out/window-* | grep -v '\.d$' | head -1)
out=/srv/work/hunt-dev/empty; mkdir -p $out
for i in $(seq 1 $3); do
  for c in 1 2 3 4 5 6; do
    CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 900 taskset -c $1 nice -n 19 $b > $out/$2-$i-$c.log 2>&1 &
  done
  wait
  echo "$2 iteration $i: $(grep -l 'drew nothing' $out/$2-$i-*.log | wc -l) failed narrowest; $(grep -L 'test result: ok' $out/$2-$i-*.log | wc -l) failed"
done
