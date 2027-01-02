# SPDX-License-Identifier: Apache-2.0
# Lab: atomos's codecs against upstream hayro at abc33a272 (both in the
# product's release profile) on the corpus's 20 largest JPX, JBIG2 and
# CCITT images: time and peak RSS, 5 rounds alternating; then each one's
# samples, compared with each other and the JPX ones with OpenJPEG's.
set -e
cd "${TMPDIR:-/tmp}/scratch-pdfcodecs"
cargo build --release -p extract 2>&1 | tail -1
./target/release/extract corpus target/images > /dev/null
for codec in Jpx Jbig2 CcittFax; do
  awk -F'\t' -v c=$codec '$4==c && $5>0 && $6>0 {print $5*$6"\t"$0}' target/images/index.tsv | sort -n -r | head -20 | cut -f2- > target/largest-$codec.tsv
done
cargo build --profile product -p atombench 2>&1 | tail -1
( cd upstream && cargo build --profile product -p upbench --target-dir target/product 2>&1 | tail -1 )
atom=target/product/atombench
up=upstream/target/product/product/upbench
uptime
run() { # impl bin round codec arg name w h parms
  if out=$(timeout 120 $2 $5 target/images/$6 "$9" "$8" 2>/dev/null); then echo -e "$1\t$3\t$4\t$6\t$7\t$8\t$out"; else echo -e "$1\t$3\t$4\t$6\t$7\t$8\tFAILED"; fi
}
for round in 1 2 3 4 5; do
  for codec in Jpx Jbig2 CcittFax; do
    case $codec in Jpx) arg=jpx;; Jbig2) arg=jbig2;; CcittFax) arg=ccitt;; esac
    while IFS=$'\t' read -r name file obj filter w h bpc cs enc parms; do
      if [ $((round % 2)) = 1 ]; then
        run atomos $atom $round $codec $arg $name $w $h "$parms"; run upstream $up $round $codec $arg $name $w $h "$parms"
      else
        run upstream $up $round $codec $arg $name $w $h "$parms"; run atomos $atom $round $codec $arg $name $w $h "$parms"
      fi
    done < target/largest-$codec.tsv
  done
done
uptime
# The samples, once each.
mkdir -p target/diff
for codec in Jpx Jbig2 CcittFax; do
  case $codec in Jpx) arg=jpx;; Jbig2) arg=jbig2;; CcittFax) arg=ccitt;; esac
  while IFS=$'\t' read -r name file obj filter w h bpc cs enc parms; do
    OUT=target/diff/atomos-$name.raw timeout 120 $atom $arg target/images/$name "$parms" "$h" > /dev/null 2>&1 || true
    OUT=target/diff/upstream-$name.raw timeout 120 $up $arg target/images/$name "$parms" "$h" > /dev/null 2>&1 || true
  done < target/largest-$codec.tsv
done
# OpenJPEG on the JPX ones, unpacked from Debian's packages, never installed.
mkdir -p target/openjpeg/debs target/openjpeg/root target/openjpeg/out
( cd target/openjpeg/debs && [ -e libopenjp2-tools_*.deb ] || apt-get download libopenjp2-7 libopenjp2-tools >/dev/null )
for deb in target/openjpeg/debs/*.deb; do dpkg-deb -x "$deb" target/openjpeg/root; done
opj=$(find target/openjpeg/root -name opj_decompress -type f | head -1)
export LD_LIBRARY_PATH=$PWD/$(dirname "$(find target/openjpeg/root -name 'libopenjp2.so.7' | head -1)")
while IFS=$'\t' read -r name rest; do
  magic=$(head -c 12 target/images/$name | od -An -tx1 | tr -d ' \n')
  if [ "$magic" = 0000000c6a5020200d0a870a ]; then ext=jp2; else ext=j2k; fi
  ln -sf "$PWD/target/images/$name" "target/openjpeg/out/$name.$ext"
  timeout 120 $opj -i "target/openjpeg/out/$name.$ext" -o "target/diff/openjpeg-$name.raw" -quiet > /dev/null 2>&1 || echo "openjpeg FAILED $name"
done < target/largest-Jpx.tsv
python3 -I compare/samples.py target/largest-Jpx.tsv target/largest-Jbig2.tsv target/largest-CcittFax.tsv target/images target/diff
