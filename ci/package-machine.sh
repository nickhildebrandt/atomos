#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# What the release's Debian package is put through on a new Debian 13
# (decision 0069): run inside the machine ci/package-check.sh has mmdebstrap
# lay, one phase a hook, as root of that machine's user namespace.
#
#   sh /tmp/package/package-machine.sh install|use|remove
#
# The package and examples/ci lie beside this file in /tmp/package. Every
# line it says is "<what>: <how>", which ci/package-check.sh reads; every
# check is a command of its own, so that `set -e` stops at the first that
# fails -- an `a && b` list does not stop at `a` -- and each check that says a
# thing is absent is first shown to find it where it is planted (a breaker).
#
# install  the file list of the machine kept; the package installed with apt
#          as a user installs it, apt resolving its dependencies.
# use      atomos says its version; /usr/bin/atomos leads to the program in
#          /usr/lib/atomos; its manual page and completions are where the
#          shells look; it checks examples/ci, and refuses that example
#          broken.
# remove   purged with the dependencies it brought, the machine's file list
#          is the one before it was installed, but for what apt and dpkg keep
#          of their own and the home of the one who ran it.
set -eu
HERE=/tmp/package

# Every path of the machine a package may leave behind, in one order: not
# the kernel's file systems, nor /tmp, nor the home of the one who ran it,
# nor apt's and dpkg's own records, caches and logs.
files() {
    find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path /tmp \
        -o -path /root -o -path /var/lib/dpkg -o -path /var/lib/apt -o -path /var/cache \
        -o -path /var/log \) -prune -o -print | LC_ALL=C sort
}

# What is in the machine now and was not before it was installed, one a
# line; nothing where it is as it was.
left_behind() {
    files | LC_ALL=C comm -13 "$HERE/before" -
}

case "${1:-}" in
    install)
        files >"$HERE/before"
        cd "$HERE"
        apt-get install -y ./atomos_*_amd64.deb
        ;;
    use)
        echo "version: $(atomos --version)"
        echo "link: $(readlink -f /usr/bin/atomos)"
        test -s /usr/share/man/man1/atomos.1.gz
        test -s /usr/share/bash-completion/completions/atomos
        echo "manual: atomos(1) and the completion scripts"
        cd "$HERE/ci"
        atomos validate >/dev/null
        echo "validated: examples/ci"
        # The breaker: the same example with a target no machine has.
        cp -R "$HERE/ci" "$HERE/broken"
        sed -i 's/^target: vm$/target: no-such-target/' "$HERE/broken/runner.atomos.yaml"
        grep -qx 'target: no-such-target' "$HERE/broken/runner.atomos.yaml"
        cd "$HERE/broken"
        if atomos validate >/dev/null 2>&1; then
            echo "breaker: atomos validate passed examples/ci with a target no machine has" >&2
            exit 1
        fi
        echo "refused: examples/ci with a target no machine has"
        ;;
    remove)
        apt-get purge -y --autoremove atomos
        left="$(left_behind)"
        if [ -n "$left" ]; then
            printf '%s\n' "$left" | sed 's/^/left behind: /' >&2
            exit 1
        fi
        echo "removed: nothing left behind"
        # The breaker: a file planted where the package was is found.
        mkdir /usr/lib/atomos
        : >/usr/lib/atomos/planted
        left="$(left_behind)"
        rm -r /usr/lib/atomos
        if [ "$left" != "$(printf '/usr/lib/atomos\n/usr/lib/atomos/planted')" ]; then
            echo "breaker: a file planted in /usr/lib/atomos was not found, but: $left" >&2
            exit 1
        fi
        echo "found: a file planted in /usr/lib/atomos"
        ;;
    *)
        echo "usage: package-machine.sh install|use|remove" >&2
        exit 2
        ;;
esac
