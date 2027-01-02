#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Versions and capabilities inside the rootfs.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; R="bash $L/bin/run.sh"
$R ffmpeg -hide_banner -version | head -2
$R bash -c 'ffmpeg -hide_banner -filters 2>/dev/null | grep -E "xpsnr|vmaf|ssim|psnr"'
$R bash -c 'ffmpeg -hide_banner -encoders 2>/dev/null | grep -E "libx264|libx265|libsvtav1|libvpx"'
$R dpkg-query -W -f '${Package} ${Version}\n' ffmpeg libavcodec61 libavfilter10 libx264-164 libx265-215 libsvtav1enc2 libvpx9 gstreamer1.0-tools gstreamer1.0-plugins-good libgstreamer1.0-0 libjpeg62-turbo libpng16-16t64 libjxl-tools libhwy1t64 2>&1
$R bash -c 'gst-inspect-1.0 jpegenc | grep -E "Version|idct|quality" ; gst-inspect-1.0 pngenc | grep -E "compression|Version" -A2 | head -8'
ls $L/rootfs/usr/bin | grep -iE 'ssimu|jxl|butter' || true
