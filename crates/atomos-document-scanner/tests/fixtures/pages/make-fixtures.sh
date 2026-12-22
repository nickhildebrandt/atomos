#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The JPEG page the window tests' scanner hands over where its source
# compresses with loss: photo.jpg, 120 by 170 pixels of colour -- a sky's
# gradient above a green field, a dark sun in it, so that a page shown, turned
# or cropped is seen as such. The pixels are written here as a portable map
# (netpbm's P6) and encoded by libjpeg-turbo's cjpeg (Debian's
# libjpeg-turbo-progs), baseline, quality 85. PNG pages are encoded by the
# tests themselves, with the png crate.
#
# Run from anywhere: sh make-fixtures.sh

set -eu

here=$(dirname "$0")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

LC_ALL=C awk 'BEGIN {
    width = 120; height = 170
    printf "P6\n%d %d\n255\n", width, height
    for (y = 0; y < height; y++) {
        for (x = 0; x < width; x++) {
            if ((x - 80) * (x - 80) + (y - 40) * (y - 40) < 225) {
                r = 40; g = 30; b = 20
            } else if (y < 110) {
                r = 90 + int(y / 2); g = 140 + int(y / 2); b = 230
            } else {
                r = 40 + int(x / 3); g = 150 - int((y - 110) / 2); b = 50
            }
            printf "%c%c%c", r, g, b
        }
    }
}' >"$scratch/photo.ppm"

cjpeg -quality 85 -baseline -outfile "$here/photo.jpg" "$scratch/photo.ppm"
