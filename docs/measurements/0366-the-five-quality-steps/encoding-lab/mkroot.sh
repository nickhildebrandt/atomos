#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Throwaway Debian 13 rootfs for the encoding lab (never touches the VM's packages).
# The lab lives under the temporary directory of the user running it.
set -euo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
mkdir -p $L
df -h $L | tail -1
if [ ! -x $L/rootfs/usr/bin/ffmpeg ]; then
  mmdebstrap --mode=unshare --variant=apt \
    --include=ffmpeg,ca-certificates,curl,python3,xz-utils,unzip,gstreamer1.0-tools,gstreamer1.0-plugins-base,gstreamer1.0-plugins-good,libjxl-tools,cmake,g++,make,pkg-config,libhwy-dev,liblcms2-dev,libjpeg-dev,libpng-dev,libgif-dev,libbrotli-dev,zlib1g-dev,dpkg-dev \
    trixie $L/rootfs "deb http://deb.debian.org/debian trixie main" "deb http://deb.debian.org/debian trixie-updates main" "deb http://security.debian.org/debian-security trixie-security main" "deb-src http://deb.debian.org/debian trixie main"
fi
du -sh $L/rootfs 2>/dev/null || true   # subuid-owned 0700 dirs are unreadable to the user running it; du then ends 1
ls $L/rootfs/usr/bin | grep -iE 'ssimu|vmaf|jxl|butter|gst-launch' || true
