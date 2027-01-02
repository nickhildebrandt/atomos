#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -uo pipefail
cd /srv/work/hunt-dev/g || exit 2
python3 - <<'PY'
p='crates/atomos-text-editor/tests/window/interaction.rs'
s=open(p).read()
old="""fn one_document() {
    let window = window();
    page(&window)"""
new="""fn one_document() {
    let window = window();
    let t0 = std::time::Instant::now();
    if let Some(a) = page(&window).view().vadjustment() {
        eprintln!("HUNT start: value {} upper {} page {}", a.value(), a.upper(), a.page_size());
        a.connect_value_changed(move |a| eprintln!("HUNT {:?} value {} upper {} page {}", t0.elapsed(), a.value(), a.upper(), a.page_size()));
    }
    page(&window)"""
assert old in s
s=s.replace(old,new)
s=s.replace("""    until("the page titled after its text", || {
        page(&window).title() != "New Document"
    });
    narrowest(&window, "one-document");""","""    eprintln!("HUNT {:?} inserted", t0.elapsed());
    until("the page titled after its text", || {
        page(&window).title() != "New Document"
    });
    eprintln!("HUNT {:?} titled", t0.elapsed());
    narrowest(&window, "one-document");""")
open(p,'w').write(s)
PY
grep -c HUNT crates/atomos-text-editor/tests/window/interaction.rs
. "$HOME/.cargo/env"
CARGO_BUILD_JOBS=32 nice -n 19 timeout 1500 cargo test -p atomos-text-editor --test window --no-run 2>&1 | tail -1
b=$(ls -t target/debug/build/atomos-text-editor/*/out/window-* | grep -v '\.d$' | head -1)
cd crates/atomos-text-editor
out=/srv/work/hunt-dev/jump; rm -f $out/*.png $out/*.log
# once alone, once late-jumped, to read the two states
CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 600 nice -n 19 ../../$b > $out/alone.log 2>&1; echo "alone $?"
HUNT_LATE=1 CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 600 nice -n 19 ../../$b > $out/late.log 2>&1; echo "late $?"
for i in 1 2 3 4; do
  for c in 1 2 3 4 5 6; do
    CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-text-editor timeout 900 taskset -c 8-11 nice -n 19 ../../$b > $out/run-$i-$c.log 2>&1 &
  done
  wait
  echo "iteration $i: $(grep -l 'narrowest.png in' $out/run-$i-*.log | wc -l) failed"
done
