#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# On the VM: build the samples, then R rounds; in each, every candidate in a
# shuffled order as a fresh process (Georges et al. 2007: process-level
# repetitions; Mytkowicz et al. 2009: randomised order).
set -euo pipefail
R=${R:-12}; W=$PWD; T=$CARGO_TARGET_DIR/lab-target; D=$CARGO_TARGET_DIR/lab-corpus; S=$T/samples; mkdir -p "$S"
python3 -I -c '
import random,sys
fs=[l.strip() for l in open(sys.argv[1]) if l.strip()]
fs.sort(); random.Random(20261223).shuffle(fs); print("\n".join(fs))' "$D/verified.txt" > "$S/pdf.list"
find crates -name '*.png' | sort | head -200 | sed "s|^|$W/|" > "$S/png.list"
[ -s "$S/pdf.sample" ] || "$T/bin/extract" pdf "$S/pdf.sample" 200000000 "$S/pdf.list"
"$T/bin/extract" png "$S/png.sample" "$S/png.list"
ls -l "$S"; sha256sum "$S"/*.sample
cands="libz f2miniz f2zlibrs miniz09 miniz08 fdeflate zlibrs"
for r in $(seq 1 "$R"); do
  echo "round $r load $(cut -d' ' -f1-3 /proc/loadavg)"
  for c in $(printf '%s\n' $cands | shuf); do
    "$T/bin/inflate-$c" "$S/pdf.sample" 3 | sed "s/^/pdf\tround=$r\t/"
    "$T/bin/inflate-$c" "$S/png.sample" 10 | sed "s/^/png\tround=$r\t/"
  done
done
