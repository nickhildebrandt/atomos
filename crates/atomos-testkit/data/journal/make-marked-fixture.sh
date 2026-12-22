#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A sealed journal of a test's own holding the markers the unit that
# presents the sealing key says (decision 0255): the line it says once
# journald begins the file it seals, and the line it says before it
# withdraws the key -- each recorded by journald under the unit's name
# (`_SYSTEMD_UNIT=atomos-journal-sealed.service`), as on a machine -- and
# the first line again, said by a process outside the unit, which marks
# nothing. `atomos_vault::sealing::Marker` is held to it: the lines below
# are `PRESENTED_LINE` and `WITHDRAWN_LINE`, word for word.
#
# journald runs as make-fixtures.sh runs it -- root of a user namespace with
# `/run`, `/etc/systemd` and `/var/log` its own, an epoch every second --
# and in a control group namespace of its own as well: rooted at a scope
# the user's systemd delegates, in which the sender of the unit's lines is
# moved into a group named as the unit is. journald names a sender's unit
# from its control group as journald itself sees it, so it reads
# `/atomos-journal-sealed.service`, as on a machine it reads
# `/system.slice/atomos-journal-sealed.service`. Nothing else of the
# machine is the files'.
#
# Run by hand, once, with Debian 13's systemd (257.13), as a user whose
# systemd runs (`systemd-run --user`); the files it writes are committed,
# with a key pair of their own, so that the other fixtures stay as they
# are. Nothing builds or runs this. The key seals nothing but this file.
#
# The files:
#   marked-key       the key `journalctl --setup-keys` printed
#   marked.journal   a file journald put away (`journalctl --rotate`):
#                    a line, the start said by the unit, the same words
#                    said outside it, a line, the end said by the unit

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

if [ -z "${ATOMOS_DELEGATED:-}" ]; then
    exec systemd-run --user --scope --quiet -p Delegate=yes \
        env ATOMOS_DELEGATED=1 "$0" "$@"
fi

work="$(mktemp -d)"
unit="/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)/atomos-journal-sealed.service"
trap 'rm -rf "$work"; rmdir "$unit" 2>/dev/null || true' EXIT
mkdir "$work/journal" "$unit"
echo 0a70f1c5f1c5f1c5f1c5f1c5f1c5f1c6 > "$work/machine-id"
# What says a line in a control group: the sender kept alive until journald
# has read the group of it, which journald does as it reads the line -- one
# that has exited by then is recorded under no group at all.
cat > "$work/say" <<'SAY'
#!/bin/sh
[ -z "$1" ] || echo $$ > "$1/cgroup.procs"
{ printf '%s\n' "$2"; sleep 2; } | systemd-cat
SAY
chmod +x "$work/say"
presented="The journal's sealing key is presented: journald seals what follows (decision 0255)"
withdrawn="The journal's sealing key is withdrawn next: journald seals nothing after this (decision 0255)"

unshare --map-root-user --mount --uts --pid --fork --kill-child --mount-proc --cgroup sh -c '
    set -e
    hostname atomos-fixtures; mount --bind "$1/machine-id" /etc/machine-id
    mount -t tmpfs atomos /run; mount -t tmpfs atomos /etc/systemd
    mount -t tmpfs atomos /var/log; mkdir /var/log/journal
    mount --bind "$1/journal" /var/log/journal
    directory=/var/log/journal/$(cat /etc/machine-id); mkdir -p "$directory"
    journalctl --setup-keys --force --interval=1s > "$1/key"
    mkdir /etc/systemd/journald.conf.d
    printf "[Journal]\nStorage=persistent\nSystemMaxFileSize=512K\nSeal=yes\n" \
        > /etc/systemd/journald.conf.d/atomos.conf
    mkdir -p /run/systemd/journal; : > /run/systemd/journal/flushed
    /usr/lib/systemd/systemd-journald & pid=$!; sleep 1
    echo "atomos-marked-line 1" | systemd-cat -t atomos; sleep 0.7
    "$1/say" "$2" "$3"
    "$1/say" "" "$3"
    echo "atomos-marked-line 2" | systemd-cat -t atomos; sleep 0.7
    "$1/say" "$2" "$4"; sleep 1
    journalctl --sync; journalctl --rotate
    cp "$directory"/system@*.journal "$1/marked.journal"
    journalctl --file="$1/marked.journal" -o verbose --no-pager > "$1/said"
    journalctl --sync; kill $pid; wait $pid || true
' sh "$work" "$unit" "$presented" "$withdrawn"

# The two lines the unit said, each under its name, and the third not.
test "$(grep -c '_SYSTEMD_UNIT=atomos-journal-sealed.service' "$work/said")" -eq 2
tr -d '\n' < "$work/key" > "$here/marked-key"
cp "$work/marked.journal" "$here/marked.journal"
chmod 644 "$here/marked.journal"
