#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The OpenRaster files tests/interoperability.rs reads, as other programs
# write them -- MyPaint 2.0.1 and Krita 5.2, Debian 13's -- from content
# atomos chose, so that they are atomos's to keep under its licence:
#
#   mypaint.ora              a layered painting MyPaint wrote (make-fixtures.py)
#   krita.ora                mypaint.ora opened by Krita and exported again
#   mypaint-from-atomos.ora  the golden project atomos writes, opened and
#                            saved by MyPaint
#   krita-from-atomos.ora    the same, exported by Krita
#
# Both programs run in a throwaway Debian 13 that mmdebstrap builds in a
# user namespace -- nothing is installed on the machine, and nothing needs
# root -- Krita under a virtual X server, MyPaint through its own document
# model without its window. Their ZIP entries carry the time they were
# written, so a run makes files that read the same but are other bytes.
#
# Run from this directory, on any Debian 13 with mmdebstrap and
# unprivileged user namespaces.
set -eu
here=$(pwd)
golden="$here/../../golden/project/project.ora"
# The throwaway system takes some 1.3 GB: on a disk, not a RAM disk's /tmp,
# and open to the namespace's root, which is no user of this machine.
work=$(mktemp -d "${TMPDIR:-/var/tmp}/openraster-fixtures.XXXXXX")
chmod 755 "$work"
trap 'rm -rf "$work"' EXIT
cp make-fixtures.py "$golden" "$work/"

TMPDIR="$work" mmdebstrap --mode=unshare --variant=apt \
    --include=krita,mypaint,python3-gi,gir1.2-gtk-3.0,xvfb,xauth \
    --customize-hook="copy-in $work/make-fixtures.py $work/project.ora /tmp" \
    --customize-hook='chroot "$1" env -i HOME=/root PATH=/usr/bin:/bin LC_ALL=C.UTF-8 sh -euc "
        mkdir -p -m 700 /run/user0
        cd /tmp
        python3 make-fixtures.py paint mypaint.ora
        python3 make-fixtures.py resave project.ora mypaint-from-atomos.ora
        export XDG_RUNTIME_DIR=/run/user0
        xvfb-run -a krita mypaint.ora --export --export-filename krita.ora
        xvfb-run -a krita project.ora --export --export-filename krita-from-atomos.ora
    "' \
    --customize-hook='copy-out /tmp/mypaint.ora /tmp/krita.ora /tmp/mypaint-from-atomos.ora /tmp/krita-from-atomos.ora '"$here" \
    trixie /dev/null http://deb.debian.org/debian
