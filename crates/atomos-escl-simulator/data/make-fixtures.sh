#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The page the eSCL scanner simulator (`atomos-escl-simulator`) answers a
# NextDocument with: a JPEG of 16 by 16 pixels, a gradient of red across and
# of green down, as small as a valid baseline JPEG with a picture in it is.
# The pixels are written here as a binary PPM (netpbm's P6) and compressed
# by libjpeg-turbo's cjpeg, Debian 13's libjpeg-turbo-progs (2.1.5), which
# gives the same bytes for the same pixels and options every time.
#
# Run by hand, once; page.jpg is committed. Nothing builds or runs this.
#
# The other fixture here, lide400-capabilities.xml, is no output of this
# script: it is the ScannerCapabilities a Canon LiDE 400 answered through
# ipp-usb, recorded on the owner's machine, its serial number redacted.
#
# The JPEG is written beside page.jpg and takes its place only once cjpeg
# has ended well, so that a run that fails leaves the committed page as it
# was.
set -eu
cd "$(dirname "$0")"
trap 'rm -f -- page.jpg.new' EXIT
{
    printf 'P6\n16 16\n255\n'
    y=0
    while [ "$y" -lt 16 ]; do
        x=0
        while [ "$x" -lt 16 ]; do
            printf "\\$(printf '%03o' $((x * 16)))\\$(printf '%03o' $((y * 16)))\\200"
            x=$((x + 1))
        done
        y=$((y + 1))
    done
} | /usr/bin/cjpeg -quality 90 -baseline -optimize >page.jpg.new
mv -- page.jpg.new page.jpg
