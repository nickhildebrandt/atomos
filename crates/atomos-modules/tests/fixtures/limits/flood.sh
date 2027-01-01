# SPDX-License-Identifier: Apache-2.0
#
# What one source's flood meets in the ruleset in "$1": the ruleset loaded
# where the machine is, on the network NETWORK names (192.168.10.1), a
# bridge whose two ports lead to network namespaces of a user namespace of
# the test's own -- `a` (192.168.10.7) and `b` (192.168.10.8), each with a
# hardware address of its own. Nothing of the host is touched.
#
# FLOODS holds one opening a line, `<kind> <port> <from a> <from b>`, with
# <kind> one of udp, tcp, dhcp, echo and wireguard: a server listens at the
# port where one is needed (listen.py, the filtering oracle's), `a` floods
# it with <from a>, then `b` asks <from b> times. Each line printed is
# `<kind>/<port> <a|b> sent: <n> in <seconds> answered: <n>` -- of
# datagrams, what the ruleset let in to the server's port, counted by the
# kernel past the ruleset's input chain, whatever the server could take of
# it meanwhile; else what the client was answered.
#
# A wireguard line's datagrams are handshake initiations. After them the
# port is WireGuard's own, `vpn` (10.99.0.1) with `b`'s `tunnel`
# (10.99.0.2) its one peer, keys made for the occasion: `b` begins its
# handshake while `a` floods the port with initiations for three seconds,
# and once it stands sends 600 datagrams through the tunnel. Printed:
# `wireguard/<port> b handshake: completed|none` -- within four seconds,
# before WireGuard would begin it again -- and `wireguard/<port> b
# tunnelled: <n> in <seconds> received: <n>`, what `vpn` received of them.
#
# Nothing here waits on a clock for what it needs next (measurement 0212
# section 4): each namespace is used once it is its holder's own
# (`namespaced`, which the oracle defines before this script), each server
# and the storm of initiations once they say they are under way, a flood's
# count once the machine has judged the whole flood (`settled`), and the
# tunnel's once `vpn` received what was sent or 30 s have passed.
set -e
P=/usr/sbin
H=$(dirname "$0")
LISTEN="$H/../filtering/listen.py"
W=/usr/bin/wg
NETWORK=${NETWORK:-private}
# The UDP length of a flood's mark (flood.py, FLOOD_MARKED): eight bytes
# of header and `marked`, the length of no flood's datagram -- 13 of udp,
# 16 of dhcp, 156 of wireguard --, sent to the flood's own port from its
# own socket, so that whatever spreads packets over processors by their
# addresses and ports sends it the flood's way.
MARK_LENGTH=14
# Everything this starts that would wait on, ended however it ends: the
# holders here, and each opening's server and storm in the loop below,
# which runs in a shell of its own.
trap 'kill ${a:-} ${b:-} 2>/dev/null || :' EXIT
$P/ip link set lo up
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter
namespaced a unshare --net sleep 120
namespaced b unshare --net sleep 120
$P/ip link add "$NETWORK" type bridge
$P/ip link set "$NETWORK" up
for side in a b; do
    eval "pid=\$$side"
    $P/ip link add "port_$side" type veth peer name wire
    $P/ip link set wire netns "$pid"
    $P/ip link set "port_$side" master "$NETWORK"
    $P/ip link set "port_$side" up
done
$P/ip addr add 192.168.10.1/24 dev "$NETWORK"
A="nsenter --net=/proc/$a/ns/net"
B="nsenter --net=/proc/$b/ns/net"
$A sh -c "$P/ip link set lo up; $P/ip link set wire address 02:00:00:00:00:07; $P/ip addr add 192.168.10.7/24 dev wire; $P/ip link set wire up"
$B sh -c "$P/ip link set lo up; $P/ip link set wire address 02:00:00:00:00:08; $P/ip addr add 192.168.10.8/24 dev wire; $P/ip link set wire up"
# Each side has been seen before the ruleset counts, ARP settled: a ping
# answered, each waited for a second and asked again, within 30 s. A flood
# sent before waits on the neighbour's queue, which drops past its bound
# and sends on from whichever processor heard the answer.
for ns in "$A" "$B"; do
    deadline=$(($(date +%s) + 30))
    until $ns ping -c 1 -W 1 192.168.10.1 > /dev/null 2>&1; do
        if [ "$(date +%s)" -ge "$deadline" ]; then
            echo "192.168.10.1 unanswered within 30 s"
            exit 1
        fi
    done
done
$P/nft -f "$1"
# A line the program "$@" says once it is under way, read from the file it
# is handed as its last argument -- a pipe this reads from, so that the
# line is waited for as it is said, never looked for --, within 30 s; its
# process in `started`.
started() {
    told=$(mktemp -u)
    mkfifo "$told"
    "$@" "$told" > /dev/null &
    started=$!
    said=$(timeout 30 head -n 1 "$told") || said=""
    rm -f "$told"
    if [ -z "$said" ]; then
        # Ended with it, which would otherwise block on the pipe no one
        # reads, holding this script's output open.
        kill "$started" 2>/dev/null || :
        echo "started: nothing said within 30 s: $*"
        exit 1
    fi
}
# What the counter of chain "$2" of the table `observed` of family "$1"
# counted; where nft lists no count, it says so and fails.
counted() {
    listed=$($P/nft list chain "$1" observed "$2") || return 1
    found=$(printf '%s\n' "$listed" | sed -n 's/.* counter packets \([0-9]*\) .*/\1/p')
    if [ -z "$found" ]; then
        echo "counted: the chain $2 of $1 observed counts nothing" >&2
        return 1
    fi
    echo "$found"
}
# Returns once the machine has judged every flood sent to the port so far,
# "$1" of them: each sent its mark last from its one processor, whose
# queue of packets taken in is handled in order, one packet whole before
# the next, so with a flood's mark counted every packet before it was let
# in or dropped. Unsettled after 30 s ends the run, saying why.
settled() {
    deadline=$(($(date +%s) + 30))
    while :; do
        marked=$(counted netdev marks) || exit 1
        [ "$marked" -lt "$1" ] || return 0
        if [ "$(date +%s)" -ge "$deadline" ]; then
            echo "$kind/$port: unsettled after 30 s: marks $marked of $1"
            exit 1
        fi
        sleep 0.05
    done
}
printf '%s\n' "$FLOODS" | while read -r kind port from_a from_b; do
    [ -n "$kind" ] || continue
    server=""
    storm=""
    trap 'kill ${server:-} ${storm:-} 2>/dev/null || :' EXIT
    # What came in to the port past the ruleset's input chain, its floods'
    # marks apart, counted after it -- and each flood's mark, as it comes
    # in on either side's port, before the bridge or the ruleset see it --
    # by chains of their own that decide nothing.
    $P/nft -f - <<RULES
destroy table ip observed
table ip observed {
	chain passed {
		type filter hook input priority filter + 1; policy accept;
		udp dport $port udp length != $MARK_LENGTH counter
	}
}
destroy table netdev observed
table netdev observed {
	chain marks {
		type filter hook ingress devices = { "port_a", "port_b" } priority 0; policy accept;
		meta protocol ip udp dport $port udp length $MARK_LENGTH counter
	}
}
RULES
    marks=0
    case "$kind" in
    udp|wireguard) started python3 "$LISTEN" udp 192.168.10.1 "$port" 30; server=$started ;;
    dhcp) started python3 "$LISTEN" udp 0.0.0.0 "$port" 30; server=$started ;;
    tcp) started python3 "$LISTEN" tcp 192.168.10.1 "$port" 30; server=$started ;;
    esac
    for side in a b; do
        if [ "$side" = a ]; then count=$from_a; ns=$A; source=192.168.10.7; else count=$from_b; ns=$B; source=192.168.10.8; fi
        before=$(counted ip passed)
        case "$kind" in
        udp) said=$(FLOOD_MARKED=1 $ns python3 "$H/flood.py" udp "$source" 192.168.10.1 "$port" "$count") ;;
        dhcp) said=$(FLOOD_MARKED=1 $ns python3 "$H/flood.py" dhcp wire "$count") ;;
        tcp) said=$($ns python3 "$H/flood.py" tcp "$source" 192.168.10.1 "$port" "$count") ;;
        echo) said=$($ns python3 "$H/flood.py" echo "$source" 192.168.10.1 "$count") ;;
        wireguard) said=$(FLOOD_MARKED=1 $ns python3 "$H/flood.py" wireguard "$source" 192.168.10.1 "$port" "$count") ;;
        esac
        sent=$(printf '%s\n' "$said" | sed -n 's/^sent: //p')
        case "$kind" in
        udp|dhcp|wireguard)
            marks=$((marks + 1))
            settled "$marks"
            after=$(counted ip passed)
            answered=$((after - before)) ;;
        *) answered=$(printf '%s\n' "$said" | sed -n 's/^answered: //p') ;;
        esac
        echo "$kind/$port $side sent: $sent answered: $answered"
    done
    if [ -n "$server" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
        server=""
    fi
    [ "$kind" = wireguard ] || continue
    keys=$(mktemp -d)
    $W genkey > "$keys/machine"
    $W pubkey < "$keys/machine" > "$keys/machine.public"
    $W genkey > "$keys/b"
    $W pubkey < "$keys/b" > "$keys/b.public"
    $P/ip link add vpn type wireguard
    $W set vpn listen-port "$port" private-key "$keys/machine" peer "$(cat "$keys/b.public")" allowed-ips 10.99.0.2/32
    $P/ip addr add 10.99.0.1/24 dev vpn
    $P/ip link set vpn up
    $B sh -c "$P/ip link add tunnel type wireguard && $W set tunnel private-key $keys/b peer $(cat "$keys/machine.public") endpoint 192.168.10.1:$port allowed-ips 10.99.0.1/32 && $P/ip addr add 10.99.0.2/24 dev tunnel && $P/ip link set tunnel up"
    # b begins its handshake once a's storm says it is under way.
    started $A python3 "$H/flood.py" wireguard 192.168.10.7 192.168.10.1 "$port" 3000 3
    storm=$started
    $B python3 "$H/flood.py" udp 10.99.0.2 10.99.0.1 9 1 > /dev/null
    # Within four seconds of its first initiation, by the clock: WireGuard
    # sends the next after five (REKEY_TIMEOUT). Asked every 0.2 s: the
    # kernel says no event of a handshake.
    handshake=none
    deadline=$(($(date +%s%3N) + 4000))
    until [ "$(date +%s%3N)" -ge "$deadline" ]; do
        if $B $W show tunnel latest-handshakes | awk '{ exit !($2 > 0) }'; then
            handshake=completed
            break
        fi
        sleep 0.2
    done
    wait "$storm"
    storm=""
    echo "wireguard/$port b handshake: $handshake"
    received() { $P/ip -j -s link show vpn | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["packets"])'; }
    before=$(received)
    said=$($B python3 "$H/flood.py" udp 10.99.0.2 10.99.0.1 9 600)
    sent=$(printf '%s\n' "$said" | sed -n 's/^sent: //p')
    # What vpn received of them, once it received every one, or as it
    # stands after 30 s.
    deadline=$(($(date +%s) + 30))
    until [ $(( $(received) - before )) -ge "${sent%% *}" ] || [ "$(date +%s)" -ge "$deadline" ]; do
        sleep 0.05
    done
    echo "wireguard/$port b tunnelled: $sent received: $(( $(received) - before ))"
    $B $P/ip link del tunnel
    $P/ip link del vpn
    rm -r "$keys"
done
