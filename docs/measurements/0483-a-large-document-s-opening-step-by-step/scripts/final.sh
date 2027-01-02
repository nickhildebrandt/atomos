#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Measurement 0483, before and after on one host, alternating case by case.
set -u
out=$PWD/target/m0483/final; mkdir -p "$out"
old=$PWD/target/release/build/atomos-text-editor/d7866b6bc2e5e624/out/window-d7866b6bc2e5e624
if [ "$(sha256sum "$old" | cut -c1-16)" = c5928366a4bb5fa2 ]; then cp "$old" "$out/before-bin"; else echo "the before binary is gone"; exit 1; fi
new=$(nice -n 19 cargo test --locked --release -p atomos-text-editor --test window --no-run 2>&1 | tee "$out/build.log" | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
[ -n "$new" ] || { tail -30 "$out/build.log"; exit 1; }
cp "$PWD/$new" "$out/after-bin"
echo "before $(sha256sum "$out/before-bin" | cut -c1-16) after $(sha256sum "$out/after-bin" | cut -c1-16) host $(hostname) $(date -u +%FT%TZ)"
for round in 1 2 3 4 5; do
  for case in prose:1 prose:5 prose:10 short:1 short:5 short:10 rust:1 rust:5 rust:10; do
    for tree in before after; do
      ATOMOS_MEASURE_0483=$case timeout 1200 "$out/$tree-bin" --ignored --exact the_opening_of_a_document_is_measured_step_by_step --nocapture 2>&1 | grep -E "^0483|panicked|FAILED" | sed "s/^/round=$round tree=$tree /"
    done
  done
done
