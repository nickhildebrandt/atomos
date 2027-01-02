# SPDX-License-Identifier: Apache-2.0
set -e
cargo build --release -p extract 2>&1 | tail -1
cargo build --release -p zunebench 2>&1 | tail -1
cargo build --release -p zunebench --features simd --target-dir target/simd 2>&1 | tail -1
./target/release/extract corpus target/images > /dev/null
ls target/images/*.jpg > target/jpegs.txt; ls photos/*.jpg >> target/jpegs.txt
wc -l target/jpegs.txt; nproc; uptime
for order in AB BA; do
  for x in $(echo $order | fold -w1); do
    if [ $x = A ]; then ./target/release/zunebench target/jpegs.txt 7 > target/zune-scalar-$order.tsv; else ./target/simd/release/zunebench target/jpegs.txt 7 > target/zune-simd-$order.tsv; fi
    uptime
  done
done
cat target/zune-*.tsv
