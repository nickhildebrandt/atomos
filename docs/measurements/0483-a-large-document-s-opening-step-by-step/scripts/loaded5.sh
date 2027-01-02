#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The three large-size window tests, before and after, in the test build
# and the coverage build, three rounds each beside 2 x nproc busy loops at
# the tests' own niceness (nice 19, as every run of the gates).
set -u
TREES="before after"
block=$PWD; base=$(git rev-parse HEAD)
before=$block/target/m0483-before-tree; rm -rf "$before"; mkdir -p "$before"
git archive "$base" | tar -x -C "$before"
tests="a_document_one_character_below_the_large_size_is_highlighted a_document_of_the_large_size_opens_in_the_large_file_mode_and_says_why a_document_one_character_above_the_large_size_opens_in_the_large_file_mode"
build() { # tree kind -> binary path
  local tree=$1 kind=$2 out
  if [ "$kind" = cov ]; then
    out=$(cd "$tree" && eval "$(cargo llvm-cov show-env --sh)" && CARGO_TARGET_DIR=$tree/target-cov nice -n 19 cargo test --locked -p atomos-text-editor --test window --no-run 2>&1)
  else
    out=$(cd "$tree" && CARGO_TARGET_DIR=$tree/target-dev nice -n 19 cargo test --locked -p atomos-text-editor --test window --no-run 2>&1)
  fi
  local rel; rel=$(echo "$out" | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
  [ -n "$rel" ] || { echo "$out" | tail -20 >&2; return 1; }
  case "$rel" in /*) echo "$rel" ;; *) echo "$tree/$rel" ;; esac
}
declare -A bins
trees=${TREES:-before after}
for tree in $trees; do
  dir=$before; [ $tree = after ] && dir=$block
  for kind in dev cov; do
    bins[$tree-$kind]=$(build "$dir" $kind) || { echo "build $tree $kind failed"; exit 1; }
    echo "built $tree-$kind ${bins[$tree-$kind]}"
  done
done
profiles=$(mktemp -d /tmp/m0483prof.XXXXXX)
busy=()
for _ in $(seq $(( 2 * $(nproc) ))); do nice -n 19 bash -c 'while :; do :; done' & busy+=($!); done
sleep 20
for round in 1 2 3; do
  for key in ${!bins[@]}; do
    for test in $tests; do
      start=$(date +%s%N)
      LLVM_PROFILE_FILE=$profiles/%p-%m.profraw timeout 600 nice -n 19 "${bins[$key]}" --exact "$test" > "$profiles/out.log" 2>&1; rc=$?
      end=$(date +%s%N)
      echo "round=$round build=$key test=$test exit=$rc wall_ms=$(( (end - start) / 1000000 )) load=$(cut -d' ' -f1 /proc/loadavg) $(grep -o 'panicked at.*' "$profiles/out.log" | head -1) $(grep -A1 'panicked at' "$profiles/out.log" | tail -1)"
    done
  done
done
kill "${busy[@]}"; wait 2>/dev/null
rm -rf "$profiles" "$before"
