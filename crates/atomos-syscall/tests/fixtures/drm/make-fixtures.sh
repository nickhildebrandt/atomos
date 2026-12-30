#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# The IN_FORMATS blobs src/drm/formats.rs's tests read, and the fuzz target
# read_format_modifiers's seeds of the same bytes, taken from a `kms`
# capture of the test laptop (an HP EliteBook 650 G10, Raptor Lake's
# i915, Linux 6.12): the archive `cargo xtask hardware capture kms` keeps
# in the private archive (decision 0263), which the privacy check passed
# on the laptop. Each of the card's four pipes has the same three kinds of
# plane, so one plane of each kind is taken, renamed for the kind; nothing
# else of the capture is committed:
#
#   in-formats-planes-1-to-3   the primary plane and the two overlays
#                              after it (planar YUV among their formats)
#   in-formats-planes-4-and-5  the two overlays without planar YUV
#   in-formats-cursor          the cursor plane
#
#   sh make-fixtures.sh <capture-kms.tar>
#
# The capture of 2026-12-23 19:26 CET, on the image whose digest begins
# f7665de32633.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
seeds="$here/../../../../../fuzz/corpus/read_format_modifiers"
take() {
    tar -xOf "$1" "capture/kms/card0/plane-$2-IN_FORMATS.blob" >"$here/$3.blob"
    cp "$here/$3.blob" "$seeds/hp-elitebook-650-g10-$3.blob"
}
take "$1" 32 in-formats-planes-1-to-3
take "$1" 59 in-formats-planes-4-and-5
take "$1" 77 in-formats-cursor
