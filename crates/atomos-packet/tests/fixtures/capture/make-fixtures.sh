#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The capture `linux.pcap` and its reading `linux.tsv`, which
# `tests/capture.rs` holds atomos-packet's readers to (decision 0440): frames
# Linux's own stack sends between two network namespaces joined by a pair
# of virtual Ethernet links -- ARP, ICMP echoes, one with IPv4's record
# route option and one fragmented, a UDP datagram and the ICMP error it
# draws, a TCP connection opened, used and closed, IPv6's neighbour
# discovery, a UDP datagram over it and the ICMPv6 error it draws, an
# ICMPv6 echo fragmented, and an ICMP echo and ARP in VLAN 10 -- captured
# by tcpdump 4.99.5 and read field by field by TShark 4.4.19 (Debian 13's),
# the reference implementations: what the kernel wrote, the pcap file
# tcpdump wrote and the fields Wireshark's dissectors read, none of them
# atomos's. Another version of either may write or read otherwise, so the
# script stops unless each says the version it names.
#
# Run by hand on a build VM, which carries tcpdump, tshark, ethtool and
# Python, as the lane's own user (a user and network namespace of its own,
# no privilege of the machine's); the files it writes are committed.
# Checksum offload is switched off on every link, so that each checksum
# is the kernel's computed one as the wire would carry it, and the script
# stops where it cannot be: with it on, the kernel leaves every TCP and UDP
# checksum unfinished on the wire. Nothing builds or runs this.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# ip, ethtool and nsenter are the administrator's tools.
export PATH="$PATH:/usr/sbin:/sbin"

# `tool` saying `wanted` on the first line of its version, as a word --
# TShark ends the line with a full stop.
pinned() {
    local tool="$1" wanted="$2" said
    said="$("$tool" --version 2>&1)"
    said="${said%%$'\n'*}"
    said="${said%.}"
    if [[ " $said " != *" $wanted "* ]]; then
        echo "make-fixtures.sh: $tool says '$said', where $wanted made the committed files" >&2
        exit 1
    fi
}

# Judged once, as the lane's user: as the namespace's root, TShark warns
# before it says its version. The script runs itself again by its path from
# its directory, as `bash make-fixtures.sh` names it by no path unshare can
# find.
if [[ "${1:-}" != inside ]]; then
    pinned tcpdump 4.99.5
    pinned tshark 4.4.19
    exec unshare --user --map-root-user --net --mount --fork "$here/${0##*/}" inside
fi

work="$(mktemp -d)"
peer=""
capturing=""
# Each process this script started, by its own number, and its directory.
ended() {
    for started in "$peer" "$capturing"; do
        if [[ -n "$started" ]]; then kill "$started" 2>/dev/null || true; fi
    done
    rm -rf "$work"
}
trap ended EXIT
export HOME="$work"

# The peer's namespace: a process that holds it open.
unshare --net sleep 600 &
peer=$!
sleep 0.2
in_peer() { nsenter --target "$peer" --net "$@"; }

ip link set lo up
ip link add near address 02:00:00:00:00:01 type veth peer name far address 02:00:00:00:00:02
ip link set far netns "$peer"
in_peer ip link set lo up
ip link add link near name near.10 type vlan id 10
in_peer ip link add link far name far.10 type vlan id 10
for device in near near.10; do
    ethtool -K "$device" tx off rx off >/dev/null
    ip link set "$device" up
done
for device in far far.10; do
    in_peer ethtool -K "$device" tx off rx off >/dev/null
    in_peer ip link set "$device" up
done
ip address add 192.0.2.1/24 dev near
ip address add 2001:db8::1/64 dev near nodad
ip address add 198.51.100.1/24 dev near.10
in_peer ip address add 192.0.2.2/24 dev far
in_peer ip address add 2001:db8::2/64 dev far nodad
in_peer ip address add 198.51.100.2/24 dev far.10
# The one group the namespace maps, root's, may ping without a raw socket.
echo "0 0" > /proc/sys/net/ipv4/ping_group_range

# As the namespace's root, which maps no other user to drop privileges to.
tcpdump -Z root -i near -w "$work/linux.pcap" -U -n 2>"$work/tcpdump.log" &
capturing=$!
sleep 1
if ! kill -0 "$capturing" 2>/dev/null; then
    cat "$work/tcpdump.log" >&2
    exit 1
fi

ping -c 1 -W 2 192.0.2.2 >/dev/null
# IPv4's options: the record route option, nine addresses' room.
ping -c 1 -W 2 -R 192.0.2.2 >/dev/null
# Fragments: an echo larger than the link's 1500 bytes, each way.
ping -c 1 -W 2 -s 2000 192.0.2.2 >/dev/null
ping -6 -c 1 -W 2 -s 2000 2001:db8::2 >/dev/null
# A UDP datagram to a port nobody listens on: the peer's ICMP error.
python3 -I -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("192.0.2.1", 40000)); s.sendto(b"atomos", ("192.0.2.2", 9))'
sleep 0.3
# A TCP connection: the peer listens, the near side connects, says hello
# and closes.
in_peer python3 -I -c '
import socket
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("192.0.2.2", 7000))
listener.listen(1)
listener.settimeout(5)
connection, _ = listener.accept()
connection.recv(64)
connection.close()
' &
listening=$!
sleep 0.5
python3 -I -c 'import socket; c = socket.create_connection(("192.0.2.2", 7000), timeout=5); c.sendall(b"hello"); c.close()'
wait "$listening"
python3 -I -c 'import socket; s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(("2001:db8::1", 40001)); s.sendto(b"atomos", ("2001:db8::2", 9))'
sleep 0.3
ping -c 1 -W 2 198.51.100.2 >/dev/null
sleep 1
kill -INT "$capturing"
wait "$capturing" || true
capturing=""

cp "$work/linux.pcap" "$here/linux.pcap"
# Every field the test holds a frame to, the first occurrence of each: an
# ICMP error's quoted header is the inner one, read as the error's body.
# Fragments are read one by one, as the walker reads them, never joined.
fields=(
    frame.number frame.len frame.cap_len
    eth.dst eth.src eth.type vlan.id vlan.etype
    arp.opcode arp.src.hw_mac arp.src.proto_ipv4 arp.dst.proto_ipv4
    ip.hdr_len ip.len ip.id ip.flags ip.ttl ip.proto ip.checksum.status ip.src ip.dst
    ipv6.plen ipv6.nxt ipv6.hlim ipv6.src ipv6.dst
    icmp.type icmp.code icmp.ident icmp.checksum.status
    icmpv6.type icmpv6.code icmpv6.checksum.status
    udp.srcport udp.dstport udp.length udp.checksum.status
    tcp.srcport tcp.dstport tcp.seq_raw tcp.ack_raw tcp.hdr_len tcp.flags tcp.window_size_value tcp.options.wscale.shift tcp.len tcp.checksum.status
)
arguments=()
for field in "${fields[@]}"; do arguments+=(-e "$field"); done
tshark -n -r "$here/linux.pcap" \
    -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE \
    -o ip.defragment:FALSE -o ipv6.defragment:FALSE \
    -T fields -E header=y -E separator=/t -E occurrence=f "${arguments[@]}" \
    2>/dev/null > "$here/linux.tsv"
