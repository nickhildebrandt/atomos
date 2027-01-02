#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# sound2.sh <tree> <cpus> <tag> <iterations>: the sound recorder's window and recorder tests, six of each at once.
set -uo pipefail
cd $1/crates/atomos-sound-recorder || exit 2
w=$(ls -t $1/target/debug/build/atomos-sound-recorder/*/out/window-* | grep -v '\.d$' | head -1)
r=$(ls -t $1/target/debug/build/atomos-sound-recorder/*/out/recorder-* | grep -v '\.d$' | head -1)
out=/srv/work/sound-$3; rm -rf $out; mkdir -p $out
for i in $(seq 1 $4); do
  for c in 1 2 3 4 5 6; do
    CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-sound-recorder timeout 900 taskset -c $2 nice -n 19 $w > $out/w-$i-$c.log 2>&1 &
    CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-sound-recorder timeout 900 taskset -c $2 nice -n 19 $r > $out/r-$i-$c.log 2>&1 &
  done
  wait
done
echo "$3: $(grep -L 'test result: ok' $out/*.log | wc -l) of $((12*$4)) failed: $(grep -h -a 'panicked at' $out/*.log | sed 's/.*panicked at //' | sort | uniq -c | tr '\n' ' ')"
