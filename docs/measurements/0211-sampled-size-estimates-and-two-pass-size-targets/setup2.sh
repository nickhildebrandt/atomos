#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Part 2 on a second VM: the same throwaway rootfs and corpus, then measure2.
set -uo pipefail
uptime
bash lab/mkroot.sh 2>&1 | grep -vE 'Permission denied' | tail -2
bash lab/fetch.sh
L=/var/tmp/convertdesign-lab; mkdir -p $L/out
cp lab/measure.py lab/measure2.py $L/ && cp lab/results-part1.jsonl $L/results.jsonl
bash lab/run.sh python3 -I /mnt/measure2.py 10
