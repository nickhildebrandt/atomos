#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Upstream's encoders and the control, measured from raw decoded pictures (upstream.py).
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh python3 -I /mnt/bin/upstream.py "${VP8_PRESET:-}" openh264,x264,vp8,x264crf23; r=$?
cat $L/upstream-openh264-x264-vp8-x264crf23.jsonl; exit $r
