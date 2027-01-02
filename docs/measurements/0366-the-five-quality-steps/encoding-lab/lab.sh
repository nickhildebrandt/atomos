#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Run lab.py's phase inside the root; print the results file's line count after.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh python3 -I /mnt/bin/lab.py "${LAB_PHASE:-all}" 4800; r=$?
wc -l $L/results.jsonl; exit $r
