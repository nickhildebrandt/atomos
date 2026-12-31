#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# journald's own files for the tests of atomos's reader of the format
# (`atomos_journal::file`, read as the shipper of a machine's journal reads
# them) -- `atomos_testkit_oracles::journal_files` compiles them in: journald
# writing what it is told, four of the files sealed (Forward Secure
# Sealing, a key pair `journalctl --setup-keys` made, an epoch every
# second) as systemd's format allows, run as root of a user namespace with
# `/run`, `/etc/systemd` and `/var/log` its own, as the oracle tests run it
# -- and a host name and machine ID of its own too, so that the files say
# nothing of the computer that made them. The key pair is thrown away with
# the run: atomos's machines do not seal with journald (roadmap M4.123).
#
# Run by hand, once, with Debian 13's systemd (257.13); the files it writes
# are committed. Nothing builds or runs this.
#
# The files:
#   archived.journal   a file journald put away (`journalctl --rotate`),
#                      several epochs sealed to its last entry, one field
#                      long enough that journald compressed it (zstd)
#   active.journal     the file journald wrote after it until it was
#                      stopped: its header says OFFLINE
#   restarted.journal  a file put away by a journald started again in the
#                      same /run, which nobody changed and which fails its
#                      first tag all the same: systemd 257 seals the
#                      header's seqnum_id in the first tag of a new file,
#                      and the first entry then overwrites it with the
#                      sequence number ID journald kept in
#                      /run/systemd/journal/seqnum (journal-file.c,
#                      journal_file_append_entry_internal)
#   wide.journal       a file put away as archived.journal is, by a
#                      journald told to write offsets of 64 bits
#                      (SYSTEMD_JOURNAL_COMPACT=0): entries and entry
#                      arrays as systemd wrote them before version 252,
#                      started with a /run of its own so that no kept
#                      sequence number ID changes its header
#   unsealed.journal   a file put away by a journald that did not seal
#                      (Seal=no)
#   monitor.journal    a file put away as unsealed.journal is, its line
#                      the compositor's introduction of a monitor it shows
#                      (`kms::plan::introduction`), of a monitor made up:
#                      no make, model or serial number of a real one

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/journal"
echo 0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c5 > "$work/machine-id"

unshare --map-root-user --mount --uts --pid --fork --kill-child --mount-proc sh -c '
    set -e
    hostname atomos-fixtures; mount --bind "$1/machine-id" /etc/machine-id
    mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd
    mount -t tmpfs atomos /var/log; mkdir /var/log/journal
    mount --bind "$1/journal" /var/log/journal
    directory=/var/log/journal/$(cat /etc/machine-id); mkdir -p "$directory"
    journalctl --setup-keys --force --interval=1s > "$1/key"
    mkdir /etc/systemd/journald.conf.d
    conf=/etc/systemd/journald.conf.d/atomos.conf
    journald() {
        printf "[Journal]\nStorage=persistent\nSystemMaxFileSize=512K\n%s\n" "$1" > "$conf"
        mkdir -p /run/systemd/journal; : > /run/systemd/journal/flushed
        /usr/lib/systemd/systemd-journald & pid=$!; sleep 1
    }
    stopped() { journalctl --sync; kill $pid; wait $pid || true; }

    journald "Seal=yes"
    for line in 1 2 3 4 5; do
        echo "atomos-sealed-line $line" | systemd-cat -t atomos; sleep 0.7
    done
    head -c 4096 /dev/zero | tr "\0" "a" | systemd-cat -t atomos-long
    sleep 1; journalctl --sync; journalctl --rotate
    cp "$directory"/system@*.journal "$1/archived.journal"
    rm "$directory"/system@*.journal
    echo "atomos-line-after" | systemd-cat -t atomos; sleep 2
    stopped
    cp "$directory/system.journal" "$1/active.journal"
    rm "$directory"/*.journal

    journald "Seal=yes"
    journalctl --rotate; sleep 1
    cp "$directory"/system@*.journal "$1/restarted.journal"
    stopped
    rm "$directory"/*.journal

    rm /run/systemd/journal/seqnum
    export SYSTEMD_JOURNAL_COMPACT=0
    journald "Seal=yes"
    for line in 1 2 3; do
        echo "atomos-wide-line $line" | systemd-cat -t atomos; sleep 0.7
    done
    sleep 1; journalctl --sync; journalctl --rotate
    cp "$directory"/system@*.journal "$1/wide.journal"
    stopped
    rm "$directory"/*.journal
    unset SYSTEMD_JOURNAL_COMPACT

    journald "Seal=no"
    echo "atomos-unsealed-line" | systemd-cat -t atomos; sleep 1
    journalctl --sync; journalctl --rotate
    cp "$directory"/system@*.journal "$1/unsealed.journal"
    stopped
    rm "$directory"/*.journal

    journald "Seal=no"
    echo "Virtual-1: Atomos Example, 1280x800 at 60.000 Hz, scale 1" |
        systemd-cat -t atomos-compositor; sleep 1
    journalctl --sync; journalctl --rotate
    cp "$directory"/system@*.journal "$1/monitor.journal"
    stopped
' sh "$work"

for file in archived active restarted wide unsealed monitor; do
    cp "$work/$file.journal" "$here/$file.journal"
done
chmod 644 "$here"/*.journal
