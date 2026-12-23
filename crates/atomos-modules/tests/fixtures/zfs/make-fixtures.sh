#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# install-2.4.5.txt: every path `make install-strip` of OpenZFS 2.4.5 writes,
# as the zfs module's recipe configures it, sorted -- what the package's list
# of what it leaves out is held to (crates/atomos-modules/src/zfs.rs).
#
# The userland half is made here, on a Debian 13 machine with the recipe's
# build dependencies; the test suite's 2,385 files are cut to the first
# twelve, which is all a rule under its directory needs. The kernel half --
# what `--with-config=all` adds: module/Makefile.in's modules_install (the
# unsigned modules under lib/modules/<release>/extra) and data_install, and
# include/Makefile.am's headers under /usr/src -- needs the image's kernel
# headers, and is written below as those two files install it.
set -eu
release=6.12.121+deb13-amd64
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -sSfLO https://github.com/openzfs/zfs/releases/download/zfs-2.4.5/zfs-2.4.5.tar.gz
echo "d67b9492c4457e0825fe9265e5a5fd4d7563b0d0a75ca91e5bcf9674f1d3dfec  zfs-2.4.5.tar.gz" | sha256sum -c
tar xzf zfs-2.4.5.tar.gz
cd zfs-2.4.5
./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
    --runstatedir=/run/zfs-zed --bindir=/usr/bin \
    --sbindir=/usr/sbin --libdir=/usr/lib/x86_64-linux-gnu --with-config=user \
    --with-udevdir=/usr/lib/udev --with-mounthelperdir=/usr/sbin \
    --with-systemdunitdir=/usr/lib/systemd/system \
    --with-systemdpresetdir=/usr/lib/systemd/system-preset \
    --with-systemdgeneratordir=/usr/lib/systemd/system-generators \
    --with-systemdmodulesloaddir=/usr/lib/modules-load.d \
    --enable-systemd --disable-sysvinit --disable-pyzfs
make -s -j"$(nproc)"
make -s install-strip DESTDIR="$work/out"
cd "$work/out"
{
    find . \( -type f -o -type l \) | sed 's,^\./,,' | LC_ALL=C sort \
        | awk '!/^usr\/share\/zfs\/zfs-tests\// || ++tests <= 12'
    printf '%s\n' \
        "lib/modules/$release/extra/spl.ko" \
        "lib/modules/$release/extra/zfs.ko" \
        "usr/src/zfs-2.4.5/$release/Module.symvers" \
        "usr/src/zfs-2.4.5/$release/zfs.release" \
        "usr/src/zfs-2.4.5/$release/zfs_config.h" \
        "usr/src/zfs-2.4.5/include/sys/zfs_context.h" \
        "usr/src/zfs-2.4.5/zfs.release.in" \
        "usr/src/zfs-2.4.5/zfs_config.h.in"
} | LC_ALL=C sort -u > "$OLDPWD/install-2.4.5.txt"
