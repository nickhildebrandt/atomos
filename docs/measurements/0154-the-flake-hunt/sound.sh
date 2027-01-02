#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# sound.sh <tree> <copies> <cpus> <tag>: the sound recorder's two refusal tests, copies at once.
set -uo pipefail
cd $1/crates/atomos-sound-recorder || exit 2
w=$(ls -t $1/target/debug/build/atomos-sound-recorder/*/out/window-* | grep -v '\.d$' | head -1)
r=$(ls -t $1/target/debug/build/atomos-sound-recorder/*/out/recorder-* | grep -v '\.d$' | head -1)
out=/srv/work/sound-$4; rm -rf $out; mkdir -p $out
for c in $(seq 1 $2); do
  CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-sound-recorder timeout 600 taskset -c $3 nice -n 19 $w --exact without_a_sound_server_the_default_alone_is_offered > $out/w-$c.log 2>&1 &
  CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-sound-recorder timeout 600 taskset -c $3 nice -n 19 $r --exact the_microphones_follow_the_sound_server_or_leave_the_default > $out/r-$c.log 2>&1 &
done
wait
echo "$4: window $(grep -L 'test result: ok. 1 passed' $out/w-*.log | wc -l) of $2 failed; recorder $(grep -L -e 'test result: ok. 1 passed' $out/r-*.log | wc -l) of $2 failed"
