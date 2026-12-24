# SPDX-License-Identifier: Apache-2.0
#
# What the answers to the scan service's browse meet, over IPv4 and then over
# IPv6: a question from a port of the machine's own to the multicast DNS
# group, a responder on the local network that answers it by unicast from
# port 5353 (RFC 6762 section 6.7), and the same responder sending from port
# 5353 to a port nothing asked from -- through the ruleset in "$1".
# Run inside `unshare --map-root-user --net --mount`: a veth pair, the
# responder's end in a namespace of its own, nothing of the host touched.
# "$2" is the account database nftables reads the scan service's account
# from as the ruleset loads, bound over /etc/passwd in this namespace alone;
# the browse asks as the namespace's root, uid 0. "$3" is a directory of the
# test's own, which the test removes, for the pipes the steps say they are
# ready through.
#
# IPv6 over link-local addresses alone, as a browse asks and is answered on
# a link: each end's address set by hand and used at once (no duplicate
# address detection, no address of its own making), and each end's
# neighbour too -- IPv6 is off on every atomos machine (hardening's
# disable_ipv6), so the ruleset lets in no neighbour discovery, and what is
# held is the browse's own opening alone.
set -e
P=/usr/sbin
# IPv6 on in this namespace and in the responder's, whatever the host's
# default for a new one.
ipv6_on='echo 0 >/proc/sys/net/ipv6/conf/default/disable_ipv6 && echo 0 >/proc/sys/net/ipv6/conf/all/disable_ipv6'
mount --bind "$2" /etc/passwd
sh -c "$ipv6_on"
$P/ip link set lo up
$P/ip link add lan type veth peer name responder
$P/ip link set lan address 02:00:00:00:00:01
$P/ip link set responder address 02:00:00:00:00:07
said="$3"
mkfifo "$said/apart" "$said/bound"
unshare --net sh -c "$ipv6_on && echo apart; exec sleep 30" >"$said/apart" &
pid=$!
# The responder's namespace ends with the script, however it ends.
trap 'kill "$pid" 2>/dev/null' EXIT
trap 'exit 1' TERM INT HUP
read -r apart <"$said/apart" || apart=""
[ "$apart" = apart ] || { echo "the responder's namespace could not be made"; exit 1; }
$P/ip link set responder netns "$pid"
$P/ip link set lan addrgenmode none
$P/ip addr add 192.168.10.1/24 dev lan
$P/ip -6 addr add fe80::1/64 dev lan nodad
$P/ip link set lan up
$P/ip route add 224.0.0.0/4 dev lan
nsenter --net=/proc/"$pid"/ns/net sh -c "$P/ip link set lo up; $P/ip link set responder addrgenmode none; $P/ip addr add 192.168.10.7/24 dev responder; $P/ip -6 addr add fe80::7/64 dev responder nodad; $P/ip link set responder up; $P/ip route add 224.0.0.0/4 dev responder; $P/ip -6 neigh add fe80::1 lladdr 02:00:00:00:00:01 dev responder nud permanent"
$P/ip -6 neigh add fe80::7 lladdr 02:00:00:00:00:07 dev lan nud permanent
$P/nft -f "$1"

# The responder: in both groups, it answers the first question of each
# family by unicast to where it came from, and sends from 5353 to a port
# nothing asked from.
nsenter --net=/proc/"$pid"/ns/net python3 -c "
import socket, struct
four = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
four.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
four.bind(('0.0.0.0', 5353))
four.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                struct.pack('4s4s', socket.inet_aton('224.0.0.251'), socket.inet_aton('192.168.10.7')))
six = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
six.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
six.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
six.bind(('::', 5353))
six.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP,
               struct.pack('16sI', socket.inet_pton(socket.AF_INET6, 'ff02::fb'),
                           socket.if_nametoindex('responder')))
print('bound', flush=True)
for r in (four, six):
    r.settimeout(10)
    try:
        _, asker = r.recvfrom(100)
    except OSError:
        raise SystemExit(0)
    r.sendto(b'answer', asker)
    r.sendto(b'stranger', (asker[0], 40000) + tuple(asker[2:]))
" >"$said/bound" &
responder=$!
read -r bound <"$said/bound" || bound=""
[ "$bound" = bound ] || { echo "the responder could not bind"; exit 1; }

python3 -c "
import socket
lan = socket.if_nametoindex('lan')
def heard(what, socket, within):
    socket.settimeout(within)
    try:
        print(what + ':', socket.recv(100).decode(), flush=True)
    except OSError:
        print(what + ': nothing', flush=True)
b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
b.bind(('192.168.10.1', 0))
b.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('192.168.10.1'))
o = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
o.bind(('192.168.10.1', 40000))
b.sendto(b'question', ('224.0.0.251', 5353))
heard('answer over IPv4', b, 2)
heard('stranger over IPv4', o, 1)
b = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
b.bind(('fe80::1', 0, 0, lan))
b.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, lan)
o = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
o.bind(('fe80::1', 40000, 0, lan))
b.sendto(b'question', ('ff02::fb', 5353, 0, lan))
heard('answer over IPv6', b, 2)
heard('stranger over IPv6', o, 1)
"
wait "$responder" || true
