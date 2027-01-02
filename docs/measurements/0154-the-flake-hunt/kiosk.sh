#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# kiosk.sh <binary> <iterations> <out>: sixteen copies of atomos-config's kiosk claim tests at
# once on four processors, again and again; each copy's time said.
set -uo pipefail
b=$1 n=$2 out=$3
cd "$(dirname "$b")" || exit 2
mkdir -p $out; : > $out/summary
for i in $(seq 1 $n); do
  pids=()
  for c in $(seq 1 ${COPIES:-16}); do
    ( s=$(date +%s); timeout 900 taskset -c ${CPUS:-0-3} nice -n 19 $b kiosk:: > $out/run-$i-$c.log 2>&1; rc=$?; echo "$i $c $rc $(( $(date +%s) - s ))" >> $out/summary; [ $rc -eq 0 ] && rm -f $out/run-$i-$c.log ) &
    pids+=($!)
  done
  wait "${pids[@]}"
done
echo "failed $(awk '$3!=0' $out/summary | wc -l) of $((n*${COPIES:-16}))" >> $out/summary
