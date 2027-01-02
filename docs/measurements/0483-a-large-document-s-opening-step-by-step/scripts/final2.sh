#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Measurement 0483 on the final tree: before (8e9f68344f), after, and after
# without the move's bound by lines (SLICE_LINES = 2^40), on one host,
# alternating case by case; the shipped build (release profile).
set -u
block=$PWD
out=$block/target/m0483/final2; rm -rf "$out"; mkdir -p "$out"
bin_of() { # tree target-dir -> test binary
  local log; log=$(cd "$1" && CARGO_TARGET_DIR=$2 nice -n 19 cargo test --locked --release -p atomos-text-editor --test window --no-run 2>&1)
  local rel; rel=$(echo "$log" | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
  [ -n "$rel" ] || { echo "$log" | tail -30 >&2; return 1; }
  case "$rel" in /*) echo "$rel" ;; *) echo "$1/$rel" ;; esac
}
old=$block/target/m0483/final/before-bin
if [ -f "$old" ] && [ "$(sha256sum "$old" | cut -c1-16)" = c5928366a4bb5fa2 ]; then
  cp "$old" "$out/before-bin"
else
  before=$block/target/m0483-before-tree; rm -rf "$before"; mkdir -p "$before"
  git archive 8e9f68344f17bf9045b5397537f20d42dc0d240e | tar -x -C "$before"
  b=$(bin_of "$before" "$before/target-release") || { echo "before build failed"; exit 1; }
  cp "$b" "$out/before-bin"
fi
a=$(bin_of "$block" "$block/target") || { echo "after build failed"; exit 1; }
cp "$a" "$out/after-bin"
nobound=$block/target/m0483-nobound-tree; rm -rf "$nobound"; mkdir -p "$nobound"
tar --exclude=./target --exclude='./target-*' --exclude=./.git --exclude=./fuzz -cf - . | tar -x -C "$nobound"
cp -a fuzz "$nobound/fuzz" 2>/dev/null; rm -rf "$nobound/fuzz/target"
sed -i 's/^pub const SLICE_LINES: usize = 8 \* 1024;$/pub const SLICE_LINES: usize = 1 << 40;/' "$nobound/crates/atomos-text-editor/src/document/mod.rs"
grep -c '^pub const SLICE_LINES: usize = 1 << 40;$' "$nobound/crates/atomos-text-editor/src/document/mod.rs" | grep -qx 1 || { echo "the bound was not lifted"; exit 1; }
n=$(bin_of "$nobound" "$nobound/target-release") || { echo "nobound build failed"; exit 1; }
cp "$n" "$out/nobound-bin"
echo "before $(sha256sum "$out/before-bin" | cut -c1-16) after $(sha256sum "$out/after-bin" | cut -c1-16) nobound $(sha256sum "$out/nobound-bin" | cut -c1-16) host $(hostname) $(date -u +%FT%TZ)"
for round in 1 2 3 4 5; do
  for case in prose:1 prose:5 prose:10 short:1 short:5 short:10 rust:1 rust:5 rust:10; do
    for tree in before after nobound; do
      ATOMOS_MEASURE_0483=$case timeout 1200 "$out/$tree-bin" --ignored --exact the_opening_of_a_document_is_measured_step_by_step --nocapture 2>&1 | grep -E "^0483|panicked|FAILED" | sed "s/^/round=$round tree=$tree /"
    done
  done
done
rm -rf "$nobound" "$block/target/m0483-before-tree"
