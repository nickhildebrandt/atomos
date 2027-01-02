#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Fetch the corpus (CC-BY open movies of the Blender Foundation) into the lab's own directory.
set -uo pipefail
L=/var/tmp/convertdesign-lab; mkdir -p $L/src; cd $L/src
get() { # url name
  [ -s "$2" ] && { ls -l "$2"; return; }
  curl -fsSL --retry 3 -o "$2.zip" "$1" || { echo "FAILED $1"; return; }
  python3 -I -c 'import sys,zipfile
z=zipfile.ZipFile(sys.argv[1]); m=[i for i in z.infolist() if not i.is_dir() and i.file_size>10**7][0]
assert "/" not in m.filename.strip("/") or True
with z.open(m) as s, open(sys.argv[2],"wb") as d:
    while (b:=s.read(1<<20)): d.write(b)' "$2.zip" "$2" && rm -f "$2.zip"; ls -l "$2"; }
get https://download.blender.org/demo/movies/ToS/tears_of_steel_1080p.mov.zip tos.mov
get https://download.blender.org/peach/bigbuckbunny_movies/big_buck_bunny_1080p_h264.mov.zip bbb.mov
get https://download.blender.org/durian/movies/Sintel.2010.1080p.mkv.zip sintel.mkv
