# SPDX-License-Identifier: Apache-2.0
#
# What a link's prefixes meet on a kernel while the link's tunnel is down
# (the ruling attack-r7-1, item 5): the ruleset in "$1" -- Berlin's router of
# a project of two linked sites, as the firewall module writes it -- loaded
# where the router is, beside two network namespaces of a user namespace of
# the test's own: `world` on the router's way out `uplink-ber` (the
# provider's router 198.18.0.1, this one 198.18.0.10), and `client` on
# `lan-ber` (192.168.10.7, the router 192.168.10.1). The tunnel `ber-ham`
# is not up: no link of its name, no table or rule of its own, and a
# lease's route aimed at what it carries -- 192.168.20.0/25, of the other
# site's 192.168.20.0/24 -- through the provider's router in `main`. Nothing
# of the host is touched. Each line it prints is `<what>: <answer>`:
#
#   sent <address>:<port>: refused|delivered
#                       a datagram the router sends from a socket bound to
#                       `uplink-ber`: to the other site's 192.168.20.5:7,
#                       then to the internet's 9.9.9.9:7
#   heard: <address>:<port>
#                       each IPv4 datagram the world's end of `uplink-ber`'s
#                       wire received, in order, up to the client's last:
#                       the client sends to 192.168.20.5:9, then to
#                       9.9.9.9:9, each forwarded by the router or not
#   counter <chain>: <packets>
#                       what the rule of the chain `forward` or `output`
#                       that keeps the link's prefixes to it dropped
#
# Nothing waits on a clock for what it needs next: each namespace is used
# once it is the holder's own (`namespaced`, which the oracle defines
# before this script), the world's hearer once it says it listens, and the
# hearer ends at the client's last datagram. Each sender keeps to one
# processor, so its datagrams are taken in by each wire in the order they
# were sent: one the router let out before the last would be heard before
# it.
set -e
P=/usr/sbin
trap 'kill ${world:-} ${client:-} ${hearing:-} 2>/dev/null || :' EXIT
# The kernel's own value of the per-interface settings that decide what a
# card takes, in every namespace: a namespace copies the host's.
PRISTINE='for scope in all default lo; do
    for setting in rp_filter src_valid_mark accept_local arp_filter arp_ignore; do
        echo 0 > "/proc/sys/net/ipv4/conf/$scope/$setting"
    done
done'
$P/ip link set lo up
sh -c "$PRISTINE"
echo 1 > /proc/sys/net/ipv4/ip_forward
namespaced world unshare --net sleep 60
namespaced client unshare --net sleep 60
W="nsenter --net=/proc/$world/ns/net"
C="nsenter --net=/proc/$client/ns/net"
for side in "$world" "$client"; do
    nsenter --net="/proc/$side/ns/net" sh -c "$PRISTINE"
done
$P/ip link add uplink-ber type veth peer name wire0
$P/ip link add lan-ber type veth peer name wire1
$P/ip link set wire0 netns "$world"
$P/ip link set wire1 netns "$client"
$P/ip addr add 198.18.0.10/24 dev uplink-ber
$P/ip addr add 192.168.10.1/24 dev lan-ber
$P/ip link set uplink-ber up
$P/ip link set lan-ber up
$P/ip route add default via 198.18.0.1
$P/ip route add 192.168.20.0/25 via 198.18.0.1
$W sh -c "$P/ip link set lo up; $P/ip addr add 198.18.0.1/24 dev wire0; $P/ip link set wire0 up"
$C sh -c "$P/ip link set lo up; $P/ip addr add 192.168.10.7/24 dev wire1; $P/ip link set wire1 up; $P/ip route add default via 192.168.10.1"
$P/nft -f "$1"
# Each datagram the world's end of the wire takes in, said once it listens
# in the file it is handed, until the client's last.
listening=$(mktemp)
heard=$(mktemp)
$W python3 -c '
import socket, struct, sys
hearing = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
hearing.bind(("wire0", 0x0800))
with open(sys.argv[1], "w") as told:
    told.write("listening")
while True:
    data = hearing.recv(4096)
    if len(data) < 20 or data[0] >> 4 != 4 or data[9] != 17:
        continue
    header = (data[0] & 15) * 4
    to = socket.inet_ntoa(data[16:20])
    port = struct.unpack("!H", data[header + 2:header + 4])[0]
    print("heard: %s:%d" % (to, port), flush=True)
    if (to, port) == ("9.9.9.9", 9):
        break
' "$listening" > "$heard" &
hearing=$!
waited=0
until [ -s "$listening" ]; do
    waited=$((waited + 1))
    if ! kill -0 "$hearing" 2>/dev/null; then
        echo "heard: the hearer ended before it listened"
        exit 1
    fi
    if [ "$waited" -gt 600 ]; then
        echo "heard: not listening after 30 s"
        exit 1
    fi
    sleep 0.05
done
# Datagrams to "$2:$4", then "$3:$4", from one processor, by the card "$1"
# alone where it is not `-`: each said as the sender's kernel answered it.
SEND='
import os, socket, sys
os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
for to in sys.argv[2:4]:
    sending = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if sys.argv[1] != "-":
        sending.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, sys.argv[1].encode())
    try:
        sending.sendto(b"carried?", (to, int(sys.argv[4])))
        print("sent %s:%s: delivered" % (to, sys.argv[4]))
    except PermissionError:
        print("sent %s:%s: refused" % (to, sys.argv[4]))
'
python3 -c "$SEND" uplink-ber 192.168.20.5 9.9.9.9 7
$C python3 -c "$SEND" - 192.168.20.5 9.9.9.9 9 > /dev/null
wait "$hearing"
cat "$heard"
rm -f "$listening" "$heard"
$P/nft list ruleset | while IFS= read -r line; do
    packets=$(echo "$line" | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p')
    case "$line" in
    *'192.168.20.0/24'*'oifname != "ber-ham" counter packets'*) echo "counter forward: $packets" ;;
    *'192.168.20.0/24'*'oifname != { "lo", "ber-ham" } counter packets'*) echo "counter output: $packets" ;;
    esac
done
