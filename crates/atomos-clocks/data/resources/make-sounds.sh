#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Makes the sounds of the Clocks' GResource (decision 0109) from GNOME
# Clocks' tree at the point the manifest follows, whose path is the one
# argument: each alarm sound of
# data/sounds/alarms/*.flac encoded to Ogg Vorbis as upstream's build does
# (data/sounds/alarms/meson.build: oggenc with the stream's serial number 0,
# as the default serial is random), and the timer's data/sounds/complete.oga
# copied as it is, all into sounds/ beside this script. A developer's step,
# run when upstream's sounds change and never by a build; then
# `cargo xtask build golden --ignored --package atomos-clocks --test window
# the_compiled_resource_is_glib_s` compiles the resource again.
#
#     data/resources/make-sounds.sh /path/to/gnome-clocks
set -eu
[ "$#" -eq 1 ] || { echo "usage: $0 <path to GNOME Clocks 51.0's source tree>" >&2; exit 2; }
upstream="$1"
cd "$(dirname "$0")"
mkdir -p sounds
for name in beep-beep bird bonfire boudoir bouncing cautious-steps chirping \
    class-act crossing-bell daydreaming digitone enchanting glass-bell guitar \
    jolly mystery ping-ping school-bell sonar sparkling tingling toys; do
    /usr/bin/oggenc -Q --serial 0 -o "sounds/$name.oga" "$upstream/data/sounds/alarms/$name.flac"
done
cp "$upstream/data/sounds/complete.oga" sounds/complete.oga
