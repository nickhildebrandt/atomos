#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Make the eight references and frames, then check the three JPEG paths once on kodim01 and a 1080 frame.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; R="bash $L/bin/run.sh"
$R python3 -I /mnt/bin/prep.py || exit 1
$R bash -c 'cd /mnt/probe
for f in /mnt/src/kodak/kodim01.png /mnt/ref/crowd_run.png; do
 for caps in "video/x-raw,format=I420" "video/x-raw,format=I420,colorimetry=1:4:0:0" "video/x-raw,format=RGB"; do
  for q in 95 100; do
   gst-launch-1.0 -v filesrc location=$f ! pngdec ! videoconvert ! $caps ! jpegenc quality=$q idct-method=float ! filesink location=t.jpg 2>&1 | grep -oE "jpegenc0.GstPad:sink: caps = .*" | grep -oE "format=\(string\)[A-Z0-9]+|colorimetry=\(string\)[^,]+" | tr "\n" " "
   echo "| $f $caps q=$q ssimulacra2=$(/mnt/ssim-build/ssimulacra2-2.1/build/ssimulacra2 $f t.jpg) bytes=$(stat -c %s t.jpg)"
  done
 done
done'
