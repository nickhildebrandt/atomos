#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The control's difference: x264's own option strings in both streams, and whether y4mdec hands on the reference's pixels.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh bash -c '
cd /mnt/diag; R=/mnt/ref/tos_040.y4m
for x in g f; do echo "== $x"; grep -a -o "options: [^\x00]*" $x.mkv | head -1 | tr " " "\n" | sort > $x.opts; wc -l < $x.opts; done
echo "== options that differ (g < > f)"; diff g.opts f.opts
gst-launch-1.0 -q filesrc location=$R ! y4mdec ! filesink location=g.yuv
ffmpeg -nostdin -v error -y -i $R -f rawvideo -pix_fmt yuv420p f.yuv
ls -l g.yuv f.yuv; md5sum g.yuv f.yuv | cut -c1-32
cmp g.yuv f.yuv | head -2
'
