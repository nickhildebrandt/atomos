#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The JPEG pages the tests decode, crop, turn and save, as a scanner sends
# them: grey.jpg, 16 by 8 pixels of one sample, and rgb.jpg, 16 by 8 pixels
# of three -- each a gradient, so that a turn or a crop shows. The pixels are
# written here as portable maps (netpbm's P5 and P6) and encoded by
# libjpeg-turbo's cjpeg (Debian's libjpeg-turbo-progs), baseline, quality 90.
# PNG pages are encoded by the tests themselves, with the png crate.
#
# Run from anywhere: sh make-fixtures.sh

set -eu

here=$(dirname "$0")
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# A byte of the value $1, written as itself.
byte() {
    # shellcheck disable=SC2059
    printf "\\$(printf '%03o' "$1")"
}

{
    printf 'P5\n16 8\n255\n'
    y=0
    while [ "$y" -lt 8 ]; do
        x=0
        while [ "$x" -lt 16 ]; do
            byte $((x * 16 + y * 2))
            x=$((x + 1))
        done
        y=$((y + 1))
    done
} >"$scratch/grey.pgm"

{
    printf 'P6\n16 8\n255\n'
    y=0
    while [ "$y" -lt 8 ]; do
        x=0
        while [ "$x" -lt 16 ]; do
            byte $((x * 16))
            byte $((y * 32))
            byte 128
            x=$((x + 1))
        done
        y=$((y + 1))
    done
} >"$scratch/rgb.ppm"

cjpeg -quality 90 -baseline -outfile "$here/grey.jpg" "$scratch/grey.pgm"
cjpeg -quality 90 -baseline -outfile "$here/rgb.jpg" "$scratch/rgb.ppm"
