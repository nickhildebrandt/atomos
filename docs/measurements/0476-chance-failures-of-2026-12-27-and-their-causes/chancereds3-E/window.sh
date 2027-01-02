# SPDX-License-Identifier: Apache-2.0
cd "$(git rev-parse --show-toplevel)/target/e-item8e" || exit 1
for s in r*.samples; do n=${s%.samples}
  for w in $n-*; do
    from=$(grep "Remove package tooling" $w/build.log | grep "✓" | tail -1 | cut -d' ' -f1)
    to=$(grep "✓ \[[0-9/]*\] Build the image's caches" $w/build.log | tail -1 | cut -d' ' -f1)
    st=$(grep "✓ \[[0-9/]*\] Build the image's caches" $w/build.log | tail -1 | grep -oE "[0-9.]+ s$")
    awk -v g="$w" -v from="$from" -v to="$to" -v st="$st" '$2==g && $3=="cpu" && $1>=from-0.2 && $1<=to+0.2 { if (!n++) {c0=$4; i0=$6; m0=$8; u0=$10} c=$4; i=$6; m=$8; u=$10; l=$12 }
      END { printf "%s stage %s, window %.1f s: cpu-stall %.2f s, io-stall %.2f s, mem-stall %.2f s, cpu-used %.2f s, load1 %s (samples %d)\n", g, st, to-from, (c-c0)/1e6, (i-i0)/1e6, (m-m0)/1e6, (u-u0)/1e6, l, n }' $s
  done
done
