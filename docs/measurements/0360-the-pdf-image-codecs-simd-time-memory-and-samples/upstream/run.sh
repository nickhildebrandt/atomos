# SPDX-License-Identifier: Apache-2.0
set -e
cd "${TMPDIR:-/tmp}/scratch-pdfcodecs"
cargo build --release -p extract 2>&1 | tail -1
./target/release/extract corpus target/images > /dev/null
cd upstream
cargo build --release -p upbench --target-dir target/scalar 2>&1 | tail -2
cargo build --release -p upbench --features simd --target-dir target/simd 2>&1 | tail -2
cd ..
# The 20 largest images of each codec by stated area.
for codec in Jpx Jbig2 CcittFax; do
  awk -F'\t' -v c=$codec '$4==c && $5>0 && $6>0 {print $5*$6"\t"$0}' target/images/index.tsv | sort -n -r | head -20 | cut -f2- > target/largest-$codec.tsv
done
uptime
for round in 1 2 3 4 5; do
  for build in scalar simd; do
    if [ $build = scalar ]; then bin=upstream/target/scalar/release/upbench; else bin=upstream/target/simd/release/upbench; fi
    for codec in Jpx Jbig2 CcittFax; do
      case $codec in Jpx) arg=jpx;; Jbig2) arg=jbig2;; CcittFax) arg=ccitt;; esac
      while IFS=$'\t' read -r name file obj filter w h bpc cs enc parms; do
        if out=$(timeout 60 $bin $arg target/images/$name "$parms" "$h" 2>/dev/null); then echo -e "upstream-$build\t$round\t$codec\t$name\t$w\t$h\t$out"; else echo -e "upstream-$build\t$round\t$codec\t$name\t$w\t$h\tFAILED"; fi
      done < target/largest-$codec.tsv
    done
  done
done
uptime
