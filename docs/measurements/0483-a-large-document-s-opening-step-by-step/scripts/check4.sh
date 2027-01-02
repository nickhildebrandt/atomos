#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
nice -n 19 cargo clippy --locked --all-targets --all-features -p atomos-text-editor 2>&1 | grep -E "^(warning|error)|-->" | head -40; echo "clippy exit=${PIPESTATUS[0]}"
log=$(nice -n 19 cargo test --locked -p atomos-text-editor --test window --no-run 2>&1); rc=$?
bin=$(echo "$log" | grep -o 'Executable tests/window.rs ([^)]*)' | sed 's/.*(//; s/)//')
[ -n "$bin" ] || { echo "$log" | tail -30; echo "build exit=$rc"; exit 1; }
for t in a_file_read_in_an_encoding_named_reads_u_0000_as_the_loader_s_escape_and_says_so a_text_read_with_escapes_is_weighed_as_any_text_read standard_input_no_encoding_reads_is_said; do
  nice -n 19 timeout 900 "$bin" --exact "$t" 2>&1 | grep -E "^test |panicked|left:|right:" ; echo "test $t exit=${PIPESTATUS[0]}"
done
