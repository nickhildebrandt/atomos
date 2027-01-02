#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Why the GStreamer chain's control loses XPSNR at the same bytes: frame order and per-frame values on tos_040.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh bash -c '
cd /mnt; mkdir -p diag; R=/mnt/ref/tos_040.y4m
gst-launch-1.0 -q filesrc location=$R ! y4mdec ! x264enc pass=qual quantizer=23 bitrate=2048000 speed-preset=medium ! h264parse ! matroskamux ! filesink location=diag/g.mkv
ffmpeg -nostdin -v error -y -i $R -an -c:v libx264 -preset medium -crf 23 -threads 4 -f matroska diag/f.mkv
for x in g f; do
  echo "== $x frames (pts, type, key) first 12"
  ffprobe -v error -select_streams v -show_entries frame=pts,pict_type,key_frame -of csv diag/$x.mkv | head -12
  ffprobe -v error -show_entries stream=codec_name,width,height,r_frame_rate,avg_frame_rate,time_base,pix_fmt,color_range,has_b_frames,nb_frames -of compact diag/$x.mkv
  ffmpeg -nostdin -v error -i diag/$x.mkv -i $R -lavfi "[0:v]settb=1/24,setpts=N[a];[1:v]settb=1/24,setpts=N[b];[a][b]xpsnr=stats_file=diag/$x.xp" -f null -
  echo "-- per frame y, first 12 and last 3"; grep -E "^n:" diag/$x.xp | head -12 | cut -c1-60; grep -E "^n:" diag/$x.xp | tail -3 | cut -c1-60; grep average diag/$x.xp
done
echo "== gst decode against ref (no ffmpeg decoder)"
gst-launch-1.0 -q filesrc location=diag/g.mkv ! matroskademux ! h264parse ! avdec_h264 ! y4menc ! filesink location=diag/g.y4m 2>&1 | tail -2 || true
gst-inspect-1.0 --exists avdec_h264 || echo "no avdec_h264"
head -c 120 /mnt/ref/tos_040.y4m | head -1
gst-launch-1.0 -v filesrc location=$R ! y4mdec ! fakesink num-buffers=1 2>&1 | grep -o "caps = video/x-raw.*" | head -2
'
