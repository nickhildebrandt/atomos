#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Throwaway Debian 13 rootfs for the convertdesign measurement (never touches the VM's packages).
set -euo pipefail
L=/var/tmp/convertdesign-lab
mkdir -p $L
df -h /var/tmp | tail -1
if [ ! -x $L/rootfs/usr/bin/ffmpeg ]; then
  rm -rf $L/rootfs
  mmdebstrap --mode=unshare --variant=apt \
    --include=ffmpeg,ca-certificates,curl,python3,gstreamer1.0-tools,gstreamer1.0-plugins-base,gstreamer1.0-plugins-good,gstreamer1.0-plugins-bad,gstreamer1.0-plugins-ugly,gstreamer1.0-libav,svt-av1,libjpeg-turbo-progs,webp,libjxl-tools,libavif-bin,imagemagick \
    trixie $L/rootfs http://deb.debian.org/debian
fi
du -sh $L/rootfs
