#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Last look: the JPEG frame header (components and sampling) of each path at Q95 on kodim01; then remove the lab.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; R="bash $L/bin/run.sh"
$R bash -c 'cd /mnt/probe
for caps in "video/x-raw,format=I420" "video/x-raw,format=I420,colorimetry=1:4:0:0" "video/x-raw,format=RGB"; do
  gst-launch-1.0 -q filesrc location=/mnt/src/kodak/kodim01.png ! pngdec ! videoconvert ! $caps ! jpegenc quality=95 idct-method=float ! filesink location=h.jpg
  python3 -I -c "
import sys
b = open(\"h.jpg\", \"rb\").read(); i = 2; out = []
while i < len(b):
    m, n = b[i + 1], int.from_bytes(b[i + 2:i + 4], \"big\")
    if m == 0xE0: out.append(\"JFIF\")
    if m == 0xEE: out.append(\"Adobe transform=%d\" % b[i + 15])
    if m in (0xC0, 0xC1, 0xC2):
        nc = b[i + 9]; out.append(\"SOF%d comps=%d \" % (m - 0xC0, nc) + \" \".join(\"id%d:%dx%d\" % (b[i + 10 + 3 * k], b[i + 11 + 3 * k] >> 4, b[i + 11 + 3 * k] & 15) for k in range(nc)))
        break
    i += 2 + n
print(sys.argv[1], \" | \".join(out))
" "$caps"
done'
du -sh $L 2>/dev/null | tail -1
# the root file system belongs to the slot's subordinate ids (mmdebstrap --mode=unshare): removed from a user namespace mapping them
unshare --map-root-user --map-auto rm -rf $L/rootfs; echo "rootfs removed rc=$?"
rm -rf $L; echo "lab removed rc=$?"
ls -la "${TMPDIR:-/tmp}/"
