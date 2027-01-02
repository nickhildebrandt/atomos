#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Contact sheet of Tears of Steel at candidate offsets, to pick live-action clips.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; R="bash $L/bin/run.sh"; mkdir -p $L/look
$R ffprobe -v error -show_entries stream=codec_name,width,height,r_frame_rate,pix_fmt,bit_rate:format=duration -of compact src/tos.mov
args=(); n=0
for t in 20 40 60 90 120 150 180 210 240 270 300 330 360 390 420 450 480 510 540 570 600 630; do args+=(-ss $t -i src/tos.mov); n=$((n+1)); done
$R ffmpeg -hide_banner -loglevel error -y "${args[@]}" -filter_complex "$(for i in $(seq 0 $((n-1))); do printf '[%d:v]trim=end_frame=1,scale=320:-2[v%d];' $i $i; done; for i in $(seq 0 $((n-1))); do printf '[v%d]' $i; done; printf 'xstack=inputs=%d:layout=' $n; for i in $(seq 0 $((n-1))); do printf '%s_%s|' $(( (i%4)*320 )) $(( (i/4)*134 )); done | sed 's/|$//'; printf '[o]')" -map '[o]' -frames:v 1 look/tos.jpg 2>&1 | tail -3
ls -l $L/look
