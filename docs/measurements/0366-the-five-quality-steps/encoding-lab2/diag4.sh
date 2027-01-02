#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The control's difference, step 4: PSNR and XPSNR of both decodes against the reference's raw pictures, from raw files.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh bash -c '
cd /mnt/diag; RAW="-f rawvideo -pix_fmt yuv420p -s 1920x800 -r 24"
for x in g f; do
  echo "== $x raw"
  ffmpeg -nostdin -hide_banner $RAW -i $x.dec.yuv $RAW -i f.yuv -lavfi "[0:v][1:v]psnr" -f null - 2>&1 | grep -o "PSNR y:[0-9.]*.*" | cut -c1-80
  ffmpeg -nostdin -hide_banner $RAW -i $x.dec.yuv $RAW -i f.yuv -lavfi "[0:v][1:v]xpsnr" -f null - 2>&1 | grep -o "XPSNR.*y: *[0-9.]*" | head -1
  ffmpeg -nostdin -hide_banner $RAW -i $x.dec.yuv $RAW -i f.yuv -lavfi "[0:v][1:v]xpsnr" -f null - 2>&1 | grep -o "XPSNR.*y: *[0-9.]*" | head -1
  echo "== $x mkv as measured, twice"
  for i in 1 2; do ffmpeg -nostdin -v error -i $x.mkv -i /mnt/ref/tos_040.y4m -lavfi "[0:v]settb=1/24,setpts=N[a];[1:v]settb=1/24,setpts=N[b];[a][b]xpsnr=stats_file=$x.$i.xp" -f null -; grep average $x.$i.xp; done
done
nproc
'
