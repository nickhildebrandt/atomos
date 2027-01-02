#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The control's difference, step 3: x264's options from the SEI, the elementary streams and the decoded pictures of both.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh bash -c '
cd /mnt/diag
for x in g f; do
  python3 -I -c "
import re, sys
b = open(sys.argv[1], \"rb\").read()
m = re.search(rb\"options: ([ -~]+)\", b)
print(sys.argv[1], (m.group(1).decode() if m else \"no options\"))" $x.mkv | tr " " "\n" | sort > $x.opts
  ffmpeg -nostdin -v error -y -i $x.mkv -c copy -f h264 $x.h264
  ffmpeg -nostdin -v error -y -i $x.mkv -f rawvideo -pix_fmt yuv420p $x.dec.yuv
  ffmpeg -nostdin -v error -y -i $x.h264 -f rawvideo -pix_fmt yuv420p $x.es.yuv
done
diff g.opts f.opts; echo "opts lines: $(wc -l < g.opts) $(wc -l < f.opts)"
ls -l g.h264 f.h264 g.dec.yuv f.dec.yuv g.es.yuv f.es.yuv; md5sum g.h264 f.h264 g.dec.yuv f.dec.yuv g.es.yuv f.es.yuv
ffmpeg -nostdin -v error -i g.mkv -show_entries frame=pkt_size -of csv -f null - 2>/dev/null | head -0
ffprobe -v error -select_streams v -show_entries packet=pts,dts,size -of csv g.mkv | head -8
ffprobe -v error -select_streams v -show_entries packet=pts,dts,size -of csv f.mkv | head -8
'
