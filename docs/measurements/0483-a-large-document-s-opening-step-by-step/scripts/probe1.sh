#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(git rev-parse --show-toplevel)"
bin=$(cargo test --locked -p atomos-text-editor --test window --no-run 2>&1 | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
bin=$PWD/$bin
echo "binary $bin"
for t in a_document_one_character_below_the_large_size_is_highlighted a_document_of_the_large_size_opens_in_the_large_file_mode_and_says_why a_document_one_character_above_the_large_size_opens_in_the_large_file_mode; do
  echo "=== $t load $(cut -d' ' -f1 /proc/loadavg)"
  /usr/bin/time -f "wall=%e user=%U sys=%S maxrss=%MkB" "$bin" --exact "$t" 2>&1 | grep -E "PROBE|wall=|test |panicked"
done
echo "=== all three in one process"
/usr/bin/time -f "wall=%e user=%U sys=%S maxrss=%MkB" "$bin" large_size 2>&1 | grep -E "PROBE .*(opened|drained|closed)|wall=|test |panicked"
