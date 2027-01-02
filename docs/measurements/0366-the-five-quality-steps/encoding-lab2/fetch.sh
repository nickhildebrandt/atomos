#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Fetch the video corpus of measurement 0366 into the lab's own directory: Xiph derf 1080p50 sequences, Tears of Steel.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; mkdir -p $L/src; cd $L/src
get() { [ -s "$2" ] && { ls -l "$2"; return 0; }; curl -fsSL --retry 3 -o "$2.part" "$1" && mv "$2.part" "$2" && ls -l "$2" || echo "FAILED $1"; }
for s in crowd_run park_joy ducks_take_off in_to_tree old_town_cross; do
  get https://media.xiph.org/video/derf/y4m/${s}_1080p50.y4m ${s}_1080p50.y4m &
done
( get https://download.blender.org/demo/movies/ToS/tears_of_steel_1080p.mov.zip tos.zip
  [ -s tos.mov ] || { mkdir -p tosx && bash $L/bin/run.sh bash -c 'cd /mnt/src && unzip -o -q tos.zip -d tosx' && f=$(find tosx -type f -size +10M | head -1) && mv "$f" tos.mov && rmdir tosx && rm -f tos.zip; }; ls -l tos.mov ) &
wait
sha256sum *.y4m tos.mov | tee sha256.txt
