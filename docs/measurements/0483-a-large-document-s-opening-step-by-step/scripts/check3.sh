#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
nice -n 19 cargo fmt -p atomos-text-editor -p atomos-text-editor-model --check 2>&1 | head -60; echo "fmt exit=${PIPESTATUS[0]}"
nice -n 19 cargo clippy --locked --all-targets --all-features -p atomos-text-editor -p atomos-text-editor-model 2>&1 | grep -E "^(warning|error)|-->|^\s+\|.*\^|= help|= note" | head -60; echo "clippy exit=${PIPESTATUS[0]}"
start=$(date +%s)
nice -n 19 cargo test --locked -p atomos-text-editor 2>&1 | grep -E "^test result|FAILED|panicked|^error|^---- |left:|right:|escape|fallback_weighed|nul_|weighed_as|large_size" | head -80; echo "editor exit=${PIPESTATUS[0]} $(( $(date +%s) - start ))s"
