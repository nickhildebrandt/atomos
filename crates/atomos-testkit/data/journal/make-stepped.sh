#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Journals of two boots as the time service records their clocks (decision
# 0295), for the retention of `atomos_time::retention` to be held to with
# files journald's own format writes -- `atomos_testkit::stepped` compiles
# them in. Written by systemd-journal-remote from the export format
# (systemd's "Journal Export Format"), which keeps each entry's stamps,
# boot and trusted fields as given: a journald stamps by the clock it runs
# on and gives each line the unit it came from, so a boot a year behind,
# and the steerer's own lines, are written so or not at all.
#
# Run by hand, once, with Debian 13's systemd-journal-remote (257.13); it
# needs no root and is not installed for it -- unpacked from its package
# into a directory of its own:
#   apt-get download systemd-journal-remote
#   dpkg-deb -x systemd-journal-remote_*.deb unpacked
#   REMOTE=unpacked/usr/lib/systemd/systemd-journal-remote ./make-stepped.sh
# The files it writes are committed. Nothing builds or runs this.
#
# The files:
#   set.journal       a boot whose clock the time service found right and
#                     told synchronised (2026-12-01)
#   stepped.journal   a boot whose clock started where systemd raised it,
#                     to the date of its own build (2026-04-13), and which
#                     the time service stepped forward by 253 days at 18.2 s
#                     -- the clocked QEMU test's boot of 2026-12-22, its
#                     stamps as journald wrote them -- with a line of
#                     another unit saying a step back that never was, two
#                     more under the steerer's unit that are none of its
#                     own: root's, whose stream's header named the unit
#                     and whose process had ended, and one by a datagram
#                     -- and a line of the steerer's that is no record (a
#                     refusal)
#   mixed.journal     a boot nothing set the clock of (2025-12-22), and a
#                     boot set after it (2026-12-15) written on into the
#                     same file
#   early.journal     that boot's first two entries alone, as a file
#                     journald archived before the step holds them, the
#                     step's record in another file -- in memory, say,
#                     where the other is on the pool
#
# Each is put away as journald puts away a file it archives: its header's
# state ARCHIVED, where journal-remote leaves the file it closes OFFLINE.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
remote="${REMOTE:?the path of systemd-journal-remote}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

machine=0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5
# The steerer's lines: its unit, its stream, and its account's number,
# the one its name leads to (decision 0295) -- `_TRANSPORT` is each
# entry's own.
unit="_SYSTEMD_UNIT=atomos-time-steer.service"
steerer="$unit
_UID=469"

# One entry of the export format: realtime and monotonic in microseconds,
# the boot, then the fields.
entry() {
    local realtime=$1 monotonic=$2 boot=$3; shift 3
    printf '__REALTIME_TIMESTAMP=%s\n__MONOTONIC_TIMESTAMP=%s\n_BOOT_ID=%s\n' \
        "$realtime" "$monotonic" "$boot"
    printf '_MACHINE_ID=%s\n_HOSTNAME=atomos-fixtures\n' "$machine"
    printf '%s\n' "$@"
    printf '\n'
}

# A file written from the export on stdin, put away as archived: written
# as root of a user namespace with /etc/systemd its own, where
# journal-remote is told the size of file the other fixtures are
# (journal-remote.conf), not the 8 MiB it otherwise lays out.
written() {
    unshare --map-root-user --mount sh -c '
        set -e
        mount -t tmpfs atomos /etc/systemd
        printf "[Remote]\nMaxFileSize=512K\n" > /etc/systemd/journal-remote.conf
        "$1" --output="$2" --split-mode=none -
    ' sh "$remote" "$work/$1.journal"
    # The header's state, at byte 16 (journal-def.h): 2, STATE_ARCHIVED.
    printf '\x02' | dd of="$work/$1.journal" bs=1 seek=16 conv=notrunc status=none
}

set_boot=e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0
set_at=1796083200000000   # 2026-12-01T00:00:00Z
{
    entry $((set_at + 500000)) 500000 $set_boot \
        "_TRANSPORT=kernel" "PRIORITY=5" "SYSLOG_IDENTIFIER=kernel" \
        "MESSAGE=Linux version 6.12 (an earlier boot)"
    entry $((set_at + 20000000)) 20000000 $set_boot \
        "_TRANSPORT=stdout" "PRIORITY=6" "SYSLOG_IDENTIFIER=atomos-time" "$steerer" \
        "MESSAGE=atomos-time: the clock is now synchronised, no leap second ahead"
    entry $((set_at + 60000000)) 60000000 $set_boot \
        "_TRANSPORT=stdout" "PRIORITY=6" "SYSLOG_IDENTIFIER=atomos" \
        "_SYSTEMD_UNIT=atomos-node.service" "MESSAGE=atomos-set-line"
} | written set

stepped_boot=b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0
raised=1776109086374837   # the clocked test's first stamp, 2026-04-13
step=21869450160035716    # its step, in nanoseconds
offset=$((raised - 400000))
moved=$((offset + step / 1000))
# The boot's first entries, stamped before its step.
early() {
    entry $raised 400000 $stepped_boot \
        "_TRANSPORT=kernel" "PRIORITY=5" "SYSLOG_IDENTIFIER=kernel" \
        "MESSAGE=Linux version 6.12 (the boot a year behind)"
    entry $((offset + 5000000)) 5000000 $stepped_boot \
        "_TRANSPORT=stdout" "PRIORITY=6" "SYSLOG_IDENTIFIER=atomos" \
        "_SYSTEMD_UNIT=atomos-node.service" "MESSAGE=atomos-early-line"
}
early | written early
{
    early
    entry $((offset + 9000000)) 9000000 $stepped_boot \
        "_TRANSPORT=stdout" "PRIORITY=5" "SYSLOG_IDENTIFIER=atomos" \
        "_SYSTEMD_UNIT=atomos-node.service" \
        "MESSAGE=atomos-time: the clock stepped by -86400000000000 nanoseconds"
    entry $((offset + 9100000)) 9100000 $stepped_boot \
        "_TRANSPORT=stdout" "PRIORITY=5" "SYSLOG_IDENTIFIER=atomos-time" "$unit" "_UID=0" \
        "MESSAGE=atomos-time: the clock stepped by -172800000000000 nanoseconds"
    entry $((offset + 9200000)) 9200000 $stepped_boot \
        "_TRANSPORT=journal" "PRIORITY=5" "SYSLOG_IDENTIFIER=atomos-time" "$steerer" \
        "MESSAGE=atomos-time: the clock stepped by -259200000000000 nanoseconds"
    entry $((moved + 18200000)) 18200000 $stepped_boot \
        "_TRANSPORT=stdout" "PRIORITY=5" "SYSLOG_IDENTIFIER=atomos-time" "$steerer" \
        "MESSAGE=atomos-time: the clock stepped by $step nanoseconds"
    entry $((moved + 18210000)) 18210000 $stepped_boot \
        "_TRANSPORT=stdout" "PRIORITY=6" "SYSLOG_IDENTIFIER=atomos-time" "$steerer" \
        "MESSAGE=atomos-time: the clock is now synchronised, no leap second ahead"
    entry $((moved + 25000000)) 25000000 $stepped_boot \
        "_TRANSPORT=stdout" "PRIORITY=4" "SYSLOG_IDENTIFIER=atomos-time" "$steerer" \
        "MESSAGE=atomos-time: refused a step of 5000000000 ns: a step of a clock set since the machine booted, which is slewed and never stepped"
    entry $((moved + 30000000)) 30000000 $stepped_boot \
        "_TRANSPORT=stdout" "PRIORITY=6" "SYSLOG_IDENTIFIER=atomos" \
        "_SYSTEMD_UNIT=atomos-node.service" "MESSAGE=atomos-late-line"
} | written stepped

# A boot nothing set the clock of, a year behind and offline, and the boot
# after it, set, written on into the file the first left, as journald does.
unset_boot=a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0
next_boot=c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0
behind=1766361600000000   # 2025-12-22T00:00:00Z
after=1797292800000000    # 2026-12-15T00:00:00Z
{
    entry $((behind + 500000)) 500000 $unset_boot \
        "_TRANSPORT=kernel" "PRIORITY=5" "SYSLOG_IDENTIFIER=kernel" \
        "MESSAGE=Linux version 6.12 (a boot nothing set the clock of)"
    entry $((behind + 60000000)) 60000000 $unset_boot \
        "_TRANSPORT=stdout" "PRIORITY=6" "SYSLOG_IDENTIFIER=atomos-time" "$steerer" \
        "MESSAGE=atomos-time: the clock is now unsynchronised"
    entry $((after + 500000)) 500000 $next_boot \
        "_TRANSPORT=kernel" "PRIORITY=5" "SYSLOG_IDENTIFIER=kernel" \
        "MESSAGE=Linux version 6.12 (the boot after it)"
    entry $((after + 20000000)) 20000000 $next_boot \
        "_TRANSPORT=stdout" "PRIORITY=6" "SYSLOG_IDENTIFIER=atomos-time" "$steerer" \
        "MESSAGE=atomos-time: the clock is now synchronised, no leap second ahead"
} | written mixed

for file in set early stepped mixed; do
    cp "$work/$file.journal" "$here/$file.journal"
    chmod 644 "$here/$file.journal"
done
