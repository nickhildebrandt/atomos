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
# `<kind>/<port> <a|b> sent: <n> in <seconds> answered: <n>` -- what the
# server took, or what the client was answered where the server is the
# kernel's own.
#
# A wireguard line's datagrams are handshake initiations. After them the
# port is WireGuard's own, `vpn` (10.99.0.1) with `b`'s `tunnel`
# (10.99.0.2) its one peer, keys made for the occasion: `b` begins its
# handshake while `a` floods the port with initiations for three seconds,
# and once it stands sends 600 datagrams through the tunnel. Printed:
# `wireguard/<port> b handshake: completed|none` -- within four seconds,
# before WireGuard would begin it again -- and `wireguard/<port> b
# tunnelled: <n> in <seconds> received: <n>`, what `vpn` received of them.
set -e
P=/usr/sbin
H=$(dirname "$0")
LISTEN="$H/../filtering/listen.py"
W=/usr/bin/wg
NETWORK=${NETWORK:-private}
$P/ip link set lo up
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter
for side in a b; do
    unshare --net sleep 120 &
    eval "$side=$!"
done
sleep 0.5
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
# Each side has been seen before the ruleset counts: ARP settled.
$A ping -c 1 -W 2 192.168.10.1 > /dev/null 2>&1 || true
$B ping -c 1 -W 2 192.168.10.1 > /dev/null 2>&1 || true
$P/nft -f "$1"
heard=$(mktemp)
printf '%s\n' "$FLOODS" | while read -r kind port from_a from_b; do
    [ -n "$kind" ] || continue
    server=""
    : > "$heard"
    case "$kind" in
    udp|wireguard) python3 "$LISTEN" udp 192.168.10.1 "$port" 30 > "$heard" & server=$! ;;
    dhcp) python3 "$LISTEN" udp 0.0.0.0 "$port" 30 > "$heard" & server=$! ;;
    tcp) python3 "$LISTEN" tcp 192.168.10.1 "$port" 30 & server=$! ;;
    esac
    sleep 0.3
    for side in a b; do
        if [ "$side" = a ]; then count=$from_a; ns=$A; source=192.168.10.7; else count=$from_b; ns=$B; source=192.168.10.8; fi
        before=$(wc -l < "$heard")
        case "$kind" in
        udp) said=$($ns python3 "$H/flood.py" udp "$source" 192.168.10.1 "$port" "$count") ;;
        dhcp) said=$($ns python3 "$H/flood.py" dhcp wire "$count") ;;
        tcp) said=$($ns python3 "$H/flood.py" tcp "$source" 192.168.10.1 "$port" "$count") ;;
        echo) said=$($ns python3 "$H/flood.py" echo "$source" 192.168.10.1 "$count") ;;
        wireguard) said=$($ns python3 "$H/flood.py" wireguard "$source" 192.168.10.1 "$port" "$count") ;;
        esac
        sleep 0.5
        sent=$(printf '%s\n' "$said" | sed -n 's/^sent: //p')
        case "$kind" in
        udp|dhcp|wireguard) answered=$(( $(wc -l < "$heard") - before )) ;;
        *) answered=$(printf '%s\n' "$said" | sed -n 's/^answered: //p') ;;
        esac
        echo "$kind/$port $side sent: $sent answered: $answered"
    done
    if [ -n "$server" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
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
    $A python3 "$H/flood.py" wireguard 192.168.10.7 192.168.10.1 "$port" 3000 3 > /dev/null &
    storm=$!
    sleep 0.5
    $B python3 "$H/flood.py" udp 10.99.0.2 10.99.0.1 9 1 > /dev/null
    handshake=none
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if $B $W show tunnel latest-handshakes | awk '{ exit !($2 > 0) }'; then
            handshake=completed
            break
        fi
        sleep 0.2
    done
    wait "$storm"
    echo "wireguard/$port b handshake: $handshake"
    received() { $P/ip -j -s link show vpn | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["packets"])'; }
    before=$(received)
    said=$($B python3 "$H/flood.py" udp 10.99.0.2 10.99.0.1 9 600)
    sleep 0.5
    sent=$(printf '%s\n' "$said" | sed -n 's/^sent: //p')
    echo "wireguard/$port b tunnelled: $sent received: $(( $(received) - before ))"
    $B $P/ip link del tunnel
    $P/ip link del vpn
    rm -r "$keys"
done
rm -f "$heard"
kill "$a" "$b" 2>/dev/null || true
