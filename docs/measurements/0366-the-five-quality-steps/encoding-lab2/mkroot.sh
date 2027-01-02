#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Throwaway Debian 13 rootfs for the upstream-quality lab (never touches the VM's packages).
set -euo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
mkdir -p $L
df -h $L | tail -1
if [ ! -x $L/rootfs/usr/bin/gst-launch-1.0 ]; then
  mmdebstrap --mode=unshare --variant=apt \
    --include=ffmpeg,ca-certificates,curl,python3,unzip,gstreamer1.0-tools,gstreamer1.0-plugins-base,gstreamer1.0-plugins-good,gstreamer1.0-plugins-bad,gstreamer1.0-plugins-ugly \
    trixie $L/rootfs "deb http://deb.debian.org/debian trixie main" "deb http://deb.debian.org/debian trixie-updates main" "deb http://security.debian.org/debian-security trixie-security main"
fi
