#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# The tar archives tests/tar.rs reads, as GNU tar 1.35 and libarchive's
# bsdtar 3.7.4 -- Debian 13's -- write them, from one tree: every format GNU
# tar writes (gnu, oldgnu, ustar, v7, pax), a sparse file in GNU's old form
# and pax's versions 0.0, 0.1 and 1.0, one in GNU's of more runs than its
# header holds, an owner and a time past what octal
# holds, and bsdtar's pax, ustar and GNU forms and its sparse file.
#
# Run from this directory: TAR and BSDTAR name the programs, the PATH's
# where unset. Debian's packages are `tar` and `libarchive-tools`; nothing
# needs installing to run them -- `apt-get download` and `dpkg-deb -x`
# them, and point BSDTAR (and LD_LIBRARY_PATH) at the unpacked tree.
set -eu
TAR=${TAR:-tar}
BSDTAR=${BSDTAR:-bsdtar}
export LC_ALL=C.UTF-8 TZ=UTC
umask 022
here=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The tree: a directory, a file, a program, a symbolic link and a hard
# link, a name in UTF-8, a name longer than ustar's hundred bytes that its
# prefix divides, one longer than ustar holds at all, a link longer than a
# hundred bytes, and a sparse file of a mebibyte with two runs of data.
cd "$work"
mkdir -p tree/dir
printf 'hello\n' > tree/dir/file.txt
printf '#!/bin/sh\nexit 0\n' > tree/dir/run.sh
chmod 755 tree/dir/run.sh
ln -s file.txt tree/dir/link
ln tree/dir/file.txt tree/dir/hard
printf 'caf\n' > "tree/caf$(printf '\303\251').txt"
divided="tree/$(printf 'd%.0s' $(seq 1 90))/$(printf 'n%.0s' $(seq 1 90)).txt"
mkdir -p "$(dirname "$divided")"
printf 'divided\n' > "$divided"
long="tree/$(printf 'l%.0s' $(seq 1 150))/$(printf 'm%.0s' $(seq 1 150)).txt"
mkdir -p "$(dirname "$long")"
printf 'long\n' > "$long"
ln -s "../$(printf 't%.0s' $(seq 1 120))" tree/dir/far
truncate -s 1048576 tree/sparse.img
printf 'begin' | dd of=tree/sparse.img conv=notrunc status=none
printf 'middle' | dd of=tree/sparse.img bs=1 seek=524288 conv=notrunc status=none
# And one of thirty runs, more than GNU's header holds: its map goes on in
# blocks after it.
truncate -s 2097152 many.img
for run in $(seq 0 29); do
    printf 'run %02d' "$run" | dd of=many.img bs=1 seek=$((run * 65536)) \
        conv=notrunc status=none
done
find tree many.img -exec touch -h -d @1797724800 {} +

common="--sort=name --owner=0 --group=0 --numeric-owner"
pax="--pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime"
# shellcheck disable=SC2086
{
    $TAR $common --format=gnu -cf gnu.tar --exclude=sparse.img tree
    $TAR $common --format=oldgnu -cf oldgnu.tar --exclude=sparse.img tree
    $TAR $common --format=pax "$pax" -cf pax.tar --exclude=sparse.img tree
    $TAR $common --format=ustar -cf ustar.tar --exclude=sparse.img \
        --exclude="$(basename "$(dirname "$long")")" --exclude=far tree
    $TAR $common --format=v7 -cf v7.tar tree/dir/file.txt tree/dir/run.sh \
        tree/dir/link tree/dir/hard
    $TAR $common --format=gnu --sparse -cf sparse-gnu.tar tree/sparse.img
    $TAR $common --format=gnu --sparse -cf sparse-gnu-many.tar many.img
    for version in 0.0 0.1 1.0; do
        $TAR $common --format=pax "$pax" --sparse --sparse-version=$version \
            -cf "sparse-pax-$version.tar" tree/sparse.img
    done
}

# An owner and a group past seven octal digits, and a time before the
# epoch: GNU's base-256 in its own format, pax's records in pax.
printf 'old\n' > before.txt
touch -d @-1000 before.txt
$TAR --owner=3000000 --group=3000001 --numeric-owner --format=gnu \
    -cf numbers-gnu.tar before.txt
$TAR --owner=3000000 --group=3000001 --numeric-owner --format=pax "$pax" \
    -cf numbers-pax.tar before.txt

# bsdtar's own: its pax, ustar and GNU forms, and its sparse file.
for format in pax ustar gnutar; do
    excluded=""
    if [ "$format" = ustar ]; then
        excluded="--exclude $(basename "$(dirname "$long")") --exclude far"
    fi
    # shellcheck disable=SC2086
    $BSDTAR --format=$format --uid 0 --gid 0 --numeric-owner $excluded \
        --exclude sparse.img -cf "bsdtar-$format.tar" tree
done
$BSDTAR --format=pax --uid 0 --gid 0 --numeric-owner --read-sparse \
    -cf bsdtar-sparse.tar tree/sparse.img

cp ./*.tar "$here/"
