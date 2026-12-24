#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The RAR archives tests/rar.rs reads: libarchive's own RAR test archives,
# its libarchive/test/test_read_format_rar*.rar.uu and test_rar_*.rar.uu,
# decoded from uuencoding under their names -- from tag v3.8.11, the
# version rar-reader ported, and the seven 3.8.12 added beside them. They
# are libarchive's, under its 2-clause BSD licence (the crate's
# ATTRIBUTION.md). No RAR program may make them here: RARLAB's licence
# allows no RAR-compatible archiver, and atomos writes no RAR.
#
# Run from this directory with a clone of
# https://github.com/libarchive/libarchive as the argument; `uudecode` is
# sharutils'.
set -eu
libarchive=$1
here=$(pwd)
for name in *.rar; do
    for tag in v3.8.11 v3.8.12; do
        if git -C "$libarchive" cat-file -e "$tag:libarchive/test/$name.uu" 2>/dev/null; then
            git -C "$libarchive" show "$tag:libarchive/test/$name.uu" |
                uudecode -o "$here/$name"
            break
        fi
    done
done
