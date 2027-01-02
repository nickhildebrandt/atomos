#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
nice -n 19 cargo test --locked -p atomos-text-editor-model 2>&1 | grep -E "^test result|FAILED|panicked|^error|warning: unused" ; echo "model exit=${PIPESTATUS[0]}"
start=$(date +%s)
nice -n 19 cargo test --locked -p atomos-text-editor 2>&1 | grep -E "^test result|FAILED|panicked|^error|^warning|large_size|short_lines|weight_of" ; echo "editor exit=${PIPESTATUS[0]} $(( $(date +%s) - start ))s"
