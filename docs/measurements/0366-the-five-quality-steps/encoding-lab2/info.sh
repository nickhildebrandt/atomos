#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Versions and the encoders upstream GNOME Camera (6a81ba8) records with, inside the rootfs.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab; R="bash $L/bin/run.sh"
$R dpkg-query -W -f '${Package} ${Version}\n' ffmpeg gstreamer1.0-tools gstreamer1.0-plugins-good gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly libx264-164 libvpx9 2>&1
$R bash -c 'apt-cache policy libopenh264-7 libopenh264-8 2>/dev/null | head -8; for e in openh264enc x264enc vp8enc y4mdec lamemp3enc avenc_aac vorbisenc; do printf "%s: " $e; gst-inspect-1.0 --exists $e && echo present || echo absent; done'
$R bash -c 'gst-inspect-1.0 x264enc | grep -E "^ +(bitrate|pass|vbv-buf-capacity|key-int-max|speed-preset|tune) " -A3 | head -40'
$R bash -c 'gst-inspect-1.0 vp8enc | grep -E "^ +(target-bitrate|deadline|end-usage) " -A3; ls /usr/share/gstreamer-1.0/presets/ 2>&1; cat /usr/share/gstreamer-1.0/presets/GstVP8Enc.prs 2>&1 | head -40'
$R bash -c 'gst-inspect-1.0 lamemp3enc | grep -E "^ +(target|quality|bitrate|cbr|encoding-engine-quality) " -A3; gst-inspect-1.0 vorbisenc | grep -E "^ +quality " -A3'
