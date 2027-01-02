# SPDX-License-Identifier: Apache-2.0
# Lab: the JPX images with a palette decoded to their indices by atomos,
# compared with OpenJPEG's raw plane (which leaves the palette unresolved).
set -e
cd "${TMPDIR:-/tmp}/scratch-pdfcodecs"
cargo build --profile product -p atombench 2>&1 | tail -1
while IFS=$'\t' read -r name rest; do
  INDICES=1 OUT=target/diff/indices-$name.raw timeout 120 target/product/atombench jpx target/images/$name > /dev/null 2>&1 || echo "atomos FAILED $name"
  python3 -I -c "
import sys
a=open('target/diff/indices-$name.raw','rb').read(); o=open('target/diff/openjpeg-$name.raw','rb').read()
if len(a)!=len(o): print('$name', 'lengths', len(a), len(o)); sys.exit()
d=[abs(x-y) for x,y in zip(a,o)]
print('$name', 'indices vs openjpeg: max diff', max(d), sum(1 for v in d if v>0), 'of', len(d), 'differ')"
done < target/largest-Jpx.tsv
