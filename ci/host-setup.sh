#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# What needs root of what a machine needs to develop and test atomos, from
# the one list, ci/tools.tsv (decision 0200): its Debian packages, Vale, the
# person's subordinate IDs, vhost-net, udmabuf and perf. `cargo xtask setup`
# runs it where the machine lacks any of them, naming the rows it lacks --
# of the stages `--for` names, or of every stage -- and installs the list's
# cargo programs itself, as the person; run by hand, once, as root, it sets up
# every row:
#
#     sudo bash ci/host-setup.sh [<name> ...]
#
# It touches nothing of the machine's network: every measurement and test
# runs in a network namespace of its own or in a virtual machine, never in
# the host's, so no rule for sudo is needed for them either.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "host-setup: run it as root: sudo bash $0" >&2
    exit 1
fi
# Whom the device access below is for: the user who ran sudo.
who=${SUDO_USER:?run it through sudo, so it knows whose machine it is}
here=$(cd "$(dirname "$0")" && pwd)
# The checkout this script is part of, where the advisory snapshot is kept.
checkout=$(dirname "$here")

# The rows to set up: those named, each a name of the list; none named,
# every row.
declare -A wanted=()
if [ "$#" -eq 0 ]; then
    while IFS= read -r name; do wanted[$name]=1; done \
        < <(awk -F '\t' '!/^#/ && NF == 5 { print $2 }' "$here/tools.tsv")
else
    for name in "$@"; do
        if ! awk -F '\t' -v name="$name" '!/^#/ && $2 == name { found = 1 } END { exit !found }' \
            "$here/tools.tsv"; then
            echo "host-setup: $name is no row of $here/tools.tsv" >&2
            exit 1
        fi
        wanted[$name]=1
    done
fi
named() { [ -n "${wanted[$1]:-}" ]; }

# Whether PipeWire's session daemon was there before: where this setup
# brings it to the machine, its user units are masked below, as on the gate
# machines, so that no test leans on a session daemon -- the Camera's window
# test starts its own (decision 0223), and the Settings' Sound tests theirs,
# with its PulseAudio module (decision 0241); a machine that had it before, a
# desktop's sound, keeps its session. WirePlumber, which the setup never
# brings, is bound to pipewire.service and so starts with it alone.
session_daemon=/usr/lib/systemd/user/pipewire.socket
daemon_before=no
if [ -e "$session_daemon" ]; then daemon_before=yes; fi

# The packages among them, each with why it is there. The answers Debian's
# packages would ask for take their defaults: tshark's dumpcap stays
# root's, iperf3 runs no daemon.
packages=()
while IFS= read -r package; do
    if named "$package"; then packages+=("$package"); fi
done < <(awk -F '\t' '$1 == "package" { print $2 }' "$here/tools.tsv")
if [ "${#packages[@]}" -gt 0 ]; then
    env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
fi
if [ "$daemon_before" = no ] && [ -e "$session_daemon" ]; then
    systemctl --global mask pipewire.socket pipewire.service
fi

# The local advisory snapshot the deps stage judges against, refreshed now
# and by its timer from here on, at least daily (CONTRIBUTING §10, "The
# advisory snapshot, a portable job"): stages 1 and 2 never fetch it.
runuser -l "$who" -c \
    "cd $(printf '%q' "$checkout") \
     && ci/advisory-snapshot.py refresh \
     && ci/advisory-snapshot.py install"

# Vale, which Debian does not package, at the version and hash the manual's
# style check is pinned to (decision 0073).
if named vale; then
    bash "$(dirname "$0")/install-vale.sh" /usr/local
fi

# The build sandbox maps a range of subordinate ids through newuidmap and
# newgidmap (decision 0055): 65536 of each for the user, past every range
# given already, where the user has none -- Debian's adduser gives every
# account it makes one, an older account may lack it.
if named subordinate-ids; then
    for kind in uid gid; do
        if ! grep -q "^${who}:" "/etc/sub${kind}"; then
            first=$(awk -F: 'BEGIN { end = 100000 } $2 + $3 > end { end = $2 + $3 } END { print end }' \
                "/etc/sub${kind}")
            usermod "--add-sub${kind}s" "${first}-$((first + 65535))" "$who"
        fi
    done
fi

# The virtual 10 GbE links between test machines are fast only with the
# kernel's vhost-net, which Debian gives the kvm group alone. Given to the
# user at the seat, as /dev/kvm already is, it needs no group and no new
# login.
# The node exists before its module is loaded -- a static node, made at boot
# so that opening it loads the module -- and udev has no device to apply a
# rule to until then: static_node gives the static node the tag as well.
if named /dev/vhost-net; then
    cat > /etc/udev/rules.d/70-atomos-vhost-net.rules <<'RULE'
# atomos: the user at the seat may use vhost-net, as they may use /dev/kvm.
KERNEL=="vhost-net", TAG+="uaccess", OPTIONS+="static_node=vhost-net"
RULE
    udevadm control --reload
    # At once, for this session; the rule keeps it after a reboot.
    setfacl -m "u:${who}:rw" /dev/vhost-net
fi

# The DMA-BUFs the graphics tests make of memory, as a client without a GPU
# does, come from /dev/udmabuf, which Debian gives the kvm group, and
# systemd's own 70-uaccess.rules the user at the seat from the next login.
# Given to the person at once, as vhost-net is.
if named /dev/udmabuf; then
    setfacl -m "u:${who}:rw" /dev/udmabuf
fi

# perf may profile one's own processes, the kernel's own default; Debian's
# 3 forbids even that.
if named perf-events; then
    echo 'kernel.perf_event_paranoid = 2' > /etc/sysctl.d/60-atomos-perf.conf
    sysctl -p /etc/sysctl.d/60-atomos-perf.conf
fi

echo "host-setup: done"
