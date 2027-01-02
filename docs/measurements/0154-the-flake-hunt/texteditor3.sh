#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# texteditor2.sh <iterations>: six copies of the Text Editor's window tests at once, on four
# processors, again and again (instrumented: pictures that differ are saved).
set -uo pipefail
n=$1
cd /srv/work/hunt-dev/f/crates/atomos-text-editor || exit 2
b=$(ls -t /srv/work/hunt-dev/f/target/debug/build/atomos-text-editor/*/out/window-* | grep -v '\.d$' | head -1)
out=/srv/work/hunt-dev/texteditor-$TAG; mkdir -p $out; : > $out/summary
for i in $(seq 1 $n); do
  pids=()
  for c in 1 2 3 4 5 6; do
    CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 900 taskset -c $CPUS nice -n 19 $b > $out/run-$i-$c.log 2>&1 &
    pids+=($!)
  done
  for c in 1 2 3 4 5 6; do wait ${pids[$((c-1))]}; rc=$?; echo "$i $c $rc" >> $out/summary; [ $rc -eq 0 ] && rm -f $out/run-$i-$c.log; done
done
echo "failed $(awk '$3!=0' $out/summary | wc -l) of $((n*6))" >> $out/summary
