#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Probes before the grid: XPSNR's output form, encoder library versions, GStreamer's negotiated JPEG caps, ssimulacra2 usage.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; R="bash $L/bin/run.sh"; mkdir -p $L/probe
$R bash -c 'cd /mnt/probe
ffmpeg -nostdin -v error -y -i /mnt/src/crowd_run_1080p50.y4m -frames:v 25 ref.y4m
for e in "libx264 -preset medium -crf 23" "libx265 -preset medium -crf 28" "libsvtav1 -preset 8 -crf 35" "libvpx-vp9 -deadline realtime -cpu-used 8 -row-mt 1 -b:v 4M"; do
  ffmpeg -nostdin -hide_banner -y -i ref.y4m -c:v $e t.mkv 2>&1 | grep -iE "x264 - core|x265 \[info\]: HEVC encoder version|SVT \[version\]|SVT-AV1 Encoder Lib|libvpx" | head -3
  ffmpeg -nostdin -hide_banner -i t.mkv -i ref.y4m -lavfi "[0:v][1:v]xpsnr" -f null - 2>&1 | grep -iE "xpsnr" | tail -2
done
ffmpeg -nostdin -hide_banner -i t.mkv -i ref.y4m -lavfi "[0:v][1:v]xpsnr=stats_file=xp.txt" -f null - >/dev/null 2>&1; head -3 xp.txt; tail -2 xp.txt
ffmpeg -nostdin -v error -y -i ref.y4m -vf "select=eq(n\,12),scale=in_color_matrix=bt709:in_range=tv,format=rgb24" -frames:v 1 f.png
for f in /mnt/src/kodak/kodim01.png f.png; do
  gst-launch-1.0 -v filesrc location=$f ! pngdec ! videoconvert ! video/x-raw,format=I420 ! jpegenc quality=90 idct-method=float ! filesink location=q90.jpg 2>&1 | grep -oE "(jpegenc0.GstPad:sink|capsfilter0.GstPad:src|pngdec0.GstPad:src): caps = .*" | head -3
  /mnt/ssim-build/ssimulacra2-2.1/build/ssimulacra2 $f q90.jpg
  gst-launch-1.0 -q filesrc location=$f ! pngdec ! videoconvert ! pngenc ! filesink location=p.png; ls -l $f p.png | awk "{print \$5, \$9}"
  /mnt/ssim-build/ssimulacra2-2.1/build/ssimulacra2 $f p.png
done
/mnt/ssim-build/ssimulacra2-2.1/build/ssimulacra2 2>&1 | head -3
ffprobe -v error -show_entries stream=codec_name,width,height,r_frame_rate,pix_fmt,color_space,color_range:format=duration -of compact /mnt/src/tos.mov
nproc'
