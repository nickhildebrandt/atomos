#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Measurement 0483, finding 2 of the review: the move's bound by lines
# against the layout after it, counted in instructions (callgrind's Ir),
# which neither the clock nor the host's load decides. The test build of
# the tree after and of the same tree without the bound
# (SLICE_LINES = 2^40); each case in a process of its own under
# callgrind, the harness's processes followed, the test's own the largest.
set -u
block=$PWD
command -v valgrind >/dev/null && command -v callgrind_annotate >/dev/null || { echo "no valgrind"; exit 3; }
valgrind --version
out=$block/target/m0483/callgrind; rm -rf "$out"; mkdir -p "$out"
bin_of() { # tree target-dir -> test binary
  local log; log=$(cd "$1" && CARGO_TARGET_DIR=$2 nice -n 19 cargo test --locked -p atomos-text-editor --test window --no-run 2>&1)
  local rel; rel=$(echo "$log" | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
  [ -n "$rel" ] || { echo "$log" | tail -30 >&2; return 1; }
  case "$rel" in /*) echo "$rel" ;; *) echo "$1/$rel" ;; esac
}
a=$(bin_of "$block" "$block/target") || { echo "after build failed"; exit 1; }
cp "$a" "$out/after-bin"
nobound=$block/target/m0483-cg-nobound-tree; rm -rf "$nobound"; mkdir -p "$nobound"
tar --exclude=./target --exclude='./target-*' --exclude=./.git --exclude=./fuzz -cf - . | tar -x -C "$nobound"
cp -a fuzz "$nobound/fuzz" 2>/dev/null; rm -rf "$nobound/fuzz/target"
sed -i 's/^pub const SLICE_LINES: usize = 8 \* 1024;$/pub const SLICE_LINES: usize = 1 << 40;/' "$nobound/crates/atomos-text-editor/src/document/mod.rs"
grep -c '^pub const SLICE_LINES: usize = 1 << 40;$' "$nobound/crates/atomos-text-editor/src/document/mod.rs" | grep -qx 1 || { echo "the bound was not lifted"; exit 1; }
n=$(bin_of "$nobound" "$nobound/target-dev") || { echo "nobound build failed"; exit 1; }
cp "$n" "$out/nobound-bin"
echo "after $(sha256sum "$out/after-bin" | cut -c1-16) nobound $(sha256sum "$out/nobound-bin" | cut -c1-16) host $(hostname) $(date -u +%FT%TZ)"
run() { # tree case round
  local dir=$out/$1-${2/:/-}-$3; mkdir -p "$dir"
  ATOMOS_MEASURE_0483=$2 timeout 5400 nice -n 19 valgrind --tool=callgrind --trace-children=yes \
    --trace-children-skip='*weston*,*dbus*,*Xwayland*,*glib-compile*' \
    --callgrind-out-file="$dir/cg.%p" "$out/$1-bin" --ignored --exact the_opening_of_a_document_is_measured_step_by_step --nocapture > "$dir/out.log" 2>&1
  local rc=$?
  local biggest; biggest=$(for f in "$dir"/cg.*; do echo "$(grep -m1 '^summary:' "$f" | cut -d' ' -f2) $f"; done | sort -n | tail -1 | cut -d' ' -f2)
  local total; total=$(grep -m1 '^summary:' "$biggest" | cut -d' ' -f2)
  local incl; incl=$(callgrind_annotate --inclusive=yes "$biggest" 2>/dev/null | grep -E "large_files::(idle_after|turned_until|opened_at_size|steps_measured)\b" | head -8 | sed 's/  */ /g' | cut -c1-160 | tr '\n' ';')
  echo "cg tree=$1 case=$2 round=$3 exit=$rc total_ir=$total $(grep -m1 '^0483' "$dir/out.log" | grep -oE 'steps=[0-9]+|background_turns=[0-9]+|background_ms=[0-9.]+' | tr '\n' ' ') inclusive: $incl"
}
for round in 1 2; do
  for c in short:1 short:5; do
    run after "$c" "$round" &
    run nobound "$c" "$round" &
    wait
  done
done
rm -rf "$nobound"
