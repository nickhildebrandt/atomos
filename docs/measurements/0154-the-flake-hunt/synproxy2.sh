#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# synproxy2.sh <iterations>: eight copies of the synproxy oracle at once on four processors
# (instrumented connect step), again and again.
set -uo pipefail
n=$1
cd /srv/work/hunt-dev/f/crates/atomos-modules || exit 2
b=$(ls -t /srv/work/hunt-dev/f/target/debug/build/atomos-modules/*/out/filtering-* | grep -v '\.d$' | head -1)
out=/srv/work/hunt-dev/synproxy2; mkdir -p $out; : > $out/summary
for i in $(seq 1 $n); do
  pids=()
  for c in 1 2 3 4 5 6 7 8; do
    CARGO_MANIFEST_DIR=$PWD timeout 900 taskset -c 0-3 nice -n 19 $b --ignored --exact a_flood_of_forged_syns_fills_no_table_and_a_client_still_connects > $out/run-$i-$c.log 2>&1 &
    pids+=($!)
  done
  for c in 1 2 3 4 5 6 7 8; do wait ${pids[$((c-1))]}; rc=$?; echo "$i $c $rc" >> $out/summary; [ $rc -eq 0 ] && rm -f $out/run-$i-$c.log; done
done
echo "failed $(awk '$3!=0' $out/summary | wc -l) of $((n*8))" >> $out/summary
