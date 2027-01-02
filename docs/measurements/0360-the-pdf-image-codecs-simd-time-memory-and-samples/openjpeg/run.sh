# SPDX-License-Identifier: Apache-2.0
# Lab: OpenJPEG's opj_decompress on the 20 largest JPX images, unpacked
# from Debian's packages into target/ (never installed): time, peak RSS,
# and its samples kept for the differential against atomos-jpeg2000.
set -e
cd "${TMPDIR:-/tmp}/scratch-pdfcodecs"
cargo build --release -p extract 2>&1 | tail -1
./target/release/extract corpus target/images > /dev/null
awk -F'\t' '$4=="Jpx" && $5>0 && $6>0 {print $5*$6"\t"$0}' target/images/index.tsv | sort -n -r | head -20 | cut -f2- > target/largest-Jpx.tsv
mkdir -p target/openjpeg/debs target/openjpeg/root target/openjpeg/out
( cd target/openjpeg/debs && apt-get download libopenjp2-7 libopenjp2-tools >/dev/null )
for deb in target/openjpeg/debs/*.deb; do dpkg-deb -x "$deb" target/openjpeg/root; done
ls target/openjpeg/debs
opj=$(find target/openjpeg/root -name opj_decompress -type f | head -1)
lib=$(dirname "$(find target/openjpeg/root -name 'libopenjp2.so.7' | head -1)")
export LD_LIBRARY_PATH=$PWD/$lib
$opj -h 2>&1 | head -3 || true
test -s target/largest-Jpx.tsv
for round in 1 2 3 4 5; do
  while IFS=$'\t' read -r name file obj filter w h bpc cs enc parms; do
    magic=$(head -c 12 target/images/$name | od -An -tx1 | tr -d ' \n')
    if [ "$magic" = 0000000c6a5020200d0a870a ]; then ext=jp2; else ext=j2k; fi
    ln -sf "$PWD/target/images/$name" "target/openjpeg/out/$name.$ext"
    out=$(python3 -I openjpeg/measure.py "$PWD/$opj" -i "target/openjpeg/out/$name.$ext" -o "target/openjpeg/out/$name.raw" -quiet)
    echo -e "openjpeg\t$round\tJpx\t$name\t$w\t$h\t$out"
  done < target/largest-Jpx.tsv
done
