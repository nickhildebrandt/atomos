#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The control: x264enc through the same GStreamer chain at CRF 23 medium, against 0366's FFmpeg anchor.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh python3 -I /mnt/bin/upstream.py "" x264crf23; r=$?
cat $L/upstream-x264crf23.jsonl; exit $r
