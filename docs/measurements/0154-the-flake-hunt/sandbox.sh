#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# sandbox.sh <copies> <tmpdir>: the engine's sandbox tests, copies at once, one thread each.
set -uo pipefail
cd /srv/work/hunt/s/crates/atomos-engine || exit 2
b=$(ls /srv/work/hunt/s/target/debug/build/atomos-engine/*/out/sandbox-* | grep -v '\.d$' | head -1)
out=/srv/work/hunt/sandbox-$1; rm -rf $out; mkdir -p $out
for c in $(seq 1 $1); do
  TMPDIR=$2 CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-engine timeout 900 nice -n 19 $b --test-threads=1 > $out/run-$c.log 2>&1 &
done
wait
echo "$1 at once, TMPDIR $2: $(grep -l '^FAILED' $out/run-*.log | wc -l) of $1 failed; $(grep -h -o 'could not be started: [^(]*' $out/*.log | sort | uniq -c | head -3)"
