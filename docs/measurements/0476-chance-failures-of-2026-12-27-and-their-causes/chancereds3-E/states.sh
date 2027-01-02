# SPDX-License-Identifier: Apache-2.0
cd "$(git rev-parse --show-toplevel)/target/e-item8e" || exit 1
for w in ${WS:-r26-21 r26-24}; do n=${w%-*}
  from=$(grep "Remove package tooling" $w/build.log | grep "✓" | tail -1 | cut -d' ' -f1)
  to=$(grep -E "(✓ \[[0-9/]*\]|failed after.*) Build the image.s caches|Build the image.s caches +failed after" $w/build.log | tail -1 | cut -d' ' -f1)
  echo "== $w: $from .. $to"
  awk -v g="$w" -v from="$from" -v to="$to" '$2==g && $3=="task" && $1>=from && $1<=to { k=$5" "$6" "substr($7,1,40)" "$8; c[k]++ } END { for (k in c) print c[k], k }' $n.samples | sort -rn | head -12
done
