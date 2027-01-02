#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
nice -n 19 cargo fmt -p atomos-text-editor -p atomos-text-editor-model --check 2>&1 | head -80; echo "fmt exit=${PIPESTATUS[0]}"
nice -n 19 cargo clippy --locked --all-targets --all-features -p atomos-text-editor -p atomos-text-editor-model 2>&1 | grep -E "^(warning|error)|-->" | head -40; echo "clippy exit=${PIPESTATUS[0]}"
nice -n 19 cargo test --locked -p atomos-text-editor-model 2>&1 | grep -E "^test result|FAILED|panicked|^error" ; echo "model exit=${PIPESTATUS[0]}"
start=$(date +%s)
nice -n 19 cargo test --locked -p atomos-text-editor 2>&1 | grep -E "^test result|FAILED|panicked|^error|large_size|short_lines|weight_of" ; echo "editor exit=${PIPESTATUS[0]} $(( $(date +%s) - start ))s"
