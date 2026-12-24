#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Writes the symbols the integration tests read, each a QR code's modules
# as libqrencode 4.1.1's `qrencode -t ASCII -m 0` draws them -- `##` a dark
# module, two spaces a light one, a row a line, no quiet zone -- beside this
# script (§5d rule 32). The tests render them into greyscale images of
# their own, turned, skewed and damaged, and read them back; an encoder
# other than the reader's own is the oracle that the reader reads what the
# standard writes. qrencode chooses the segments' modes itself unless told
# (-8 bytes alone, -k kanji from Shift JIS), and -v is the least version.
set -eu
cd "$(dirname "$0")"
symbol() {
    name=$1
    shift
    qrencode -t ASCII -m 0 -o "$name.txt" "$@"
}
symbol version-01-low-byte -l L -v 1 -8 'atomos'
symbol version-01-medium-numeric -l M -v 1 '01234567'
symbol version-02-quartile-alphanumeric -l Q -v 2 'HELLO WORLD $%*+-./:'
symbol version-03-medium-mixed -l M -v 3 '0123456789012345 ATOMOS QR atomos'
symbol version-05-quartile-byte -l Q -v 5 -8 'Four blocks of Reed-Solomon, two short and two long.'
symbol version-07-high-byte -l H -v 7 'https://atomos.example/camera?code=7'
symbol version-21-quartile-alphanumeric -l Q -v 21 "$(printf 'VERSION 21 ALIGNMENT CENTRES 6 28 50 72 94 %.0s' 1 2 3 4 5 6 7 8 9 10)"
symbol version-25-medium-byte -l M -v 25 "$(printf 'The Camera reads QR codes from its viewfinder. %.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20)"
symbol version-40-low-numeric -l L -v 40 "$(printf '%07d' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40)"
# Two kanji of the standard's example, 0x935F and 0xE4AA in Shift JIS,
# written as escapes so that this file stays ASCII.
printf '\223\137\344\252' | qrencode -t ASCII -m 0 -o version-01-quartile-kanji.txt -l Q -v 1 -k
