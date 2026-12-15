#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A sealed journal of a test's own (Q-439), for `atomos journal verify`'s
# tools root to be asked about (tests/offline.rs): journald sealing what it
# is told with a key pair `journalctl --setup-keys` made, an epoch every
# second, run as root of a user namespace with `/run`, `/etc/systemd` and
# `/var/log` its own, as atomos-keyring's oracle runs it.
#
# Run by hand, once, with Debian 13's systemd (257) and unshare; the files it
# writes are committed. Nothing builds or runs this.
#
# The files:
#   verification-key     the key `journalctl --setup-keys` printed: a test's
#                        own, which seals nothing but these files
#   archived.journal     a file journald put away (`journalctl --rotate`),
#                        sealed to its last entry and continuously: its
#                        header says ARCHIVED
#   active.journal       the file journald wrote after it, until it was
#                        stopped: its header says OFFLINE -- what a copy of
#                        the file a machine still writes is
#   changed.journal      archived.journal, the lowest bit of its second
#                        entry's wall-clock time flipped, as
#                        atomos_testkit::sealed::realtime_flipped does it: a
#                        change the seal alone notices

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/journal"

unshare --map-root-user --mount --pid --fork --kill-child --mount-proc sh -c '
    set -e
    mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd
    mount -t tmpfs atomos /var/log; mkdir /var/log/journal
    mount --bind "$1/journal" /var/log/journal
    directory=/var/log/journal/$(cat /etc/machine-id); mkdir -p "$directory"
    journalctl --setup-keys --force --interval=1s > "$1/key"
    mkdir /etc/systemd/journald.conf.d
    printf "[Journal]\nStorage=persistent\nSeal=yes\nSystemMaxFileSize=512K\n" \
        > /etc/systemd/journald.conf.d/atomos.conf
    mkdir -p /run/systemd/journal; : > /run/systemd/journal/flushed
    /usr/lib/systemd/systemd-journald & journald=$!; sleep 1
    for line in 1 2 3 4 5; do echo "atomos-sealed-line $line" | systemd-cat -t atomos; sleep 1; done
    journalctl --sync; journalctl --rotate
    echo "atomos-line-after" | systemd-cat -t atomos; sleep 2
    journalctl --sync; kill $journald; wait $journald || true
    cp "$directory"/system@*.journal "$1/archived.journal"
    cp "$directory"/system.journal "$1/active.journal"
' sh "$work"

tr -d '\n' < "$work/key" > "$here/verification-key"
cp "$work/archived.journal" "$here/archived.journal"
cp "$work/active.journal" "$here/active.journal"
cp "$work/archived.journal" "$here/changed.journal"
file="$here/changed.journal"
field() { od -An -tu"$2" -j "$1" -N "$2" "$file" | tr -d ' '; }
array=$(field 176 8); flags=$(field 12 4)
if [ $((flags & 16)) -ne 0 ]; then entry=$(field $((array + 28)) 4)
else entry=$(field $((array + 32)) 8); fi
at=$((entry + 24)); was=$(field "$at" 1)
printf "\\$(printf %o $((was ^ 1)))" | dd of="$file" bs=1 seek="$at" conv=notrunc 2>/dev/null
chmod 644 "$here"/*.journal
