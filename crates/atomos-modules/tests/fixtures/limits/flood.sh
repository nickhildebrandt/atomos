# SPDX-License-Identifier: Apache-2.0
#
# What one source's flood meets in the ruleset in "$1": the ruleset loaded
# where the machine is, on the network NETWORK names (192.168.10.1), a
# bridge whose two ports lead to network namespaces of a user namespace of
# the test's own -- `a` (192.168.10.7) and `b` (192.168.10.8), each with a
# hardware address of its own. Nothing of the host is touched.
#
# FLOODS holds one opening a line, `<kind> <port> <from a> <from b>`, with
# <kind> one of udp, tcp, finned, dhcp, echo and wireguard: a server
# listens at the port where one is needed (listen.py, the filtering
# oracle's), `a` floods it with <from a>, then `b` asks <from b> times.
# Each line printed is
# `<kind>/<port> <a|b> sent: <n> in <seconds> answered: <n>` -- of
# datagrams, what the ruleset let in to the server's port, counted by the
# kernel past the ruleset's input chain, whatever the server could take of
# it meanwhile; else what the client was answered. A tcp line's side then
# says `tcp/<port> <a|b> established: <n>`: the entries the machine's
# connection table holds established of the side's connections while the
# side still holds every one it was not greeted on (tracked.py). A finned
# line's connections each send their request and their FIN in the
# handshake's last segment (flood.py's `finned`), the side's kernel kept
# from resetting the ports its raw socket sends from.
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
# process in `started`, what it prints in the file `said_to` names, where
# it names one.
started() {
    told=$(mktemp -u)
    mkfifo "$told"
    "$@" "$told" > "${said_to:-/dev/null}" &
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
# WireGuard's own device `vpn` (10.99.0.1) at port "$1", with keys made for
# the occasion, and `b`'s `tunnel` (10.99.0.2) its one peer; the keys'
# directory in `keys`.
tunnel_up() {
    keys=$(mktemp -d)
    $W genkey > "$keys/machine"
    $W pubkey < "$keys/machine" > "$keys/machine.public"
    $W genkey > "$keys/b"
    $W pubkey < "$keys/b" > "$keys/b.public"
    $P/ip link add vpn type wireguard
    $W set vpn listen-port "$1" private-key "$keys/machine" peer "$(cat "$keys/b.public")" allowed-ips 10.99.0.2/32
    $P/ip addr add 10.99.0.1/24 dev vpn
    $P/ip link set vpn up
    b_tunnel "$1"
}
# `b`'s `tunnel` made anew, whose first datagram begins a handshake with a
# timestamp later than any before.
b_tunnel() {
    $B $P/ip link del tunnel 2>/dev/null || :
    $B sh -c "$P/ip link add tunnel type wireguard && $W set tunnel private-key $keys/b peer $(cat "$keys/machine.public") endpoint 192.168.10.1:$1 allowed-ips 10.99.0.1/32 && $P/ip addr add 10.99.0.2/24 dev tunnel && $P/ip link set tunnel up"
}
# Whether `b`'s handshake, begun now, completed within four seconds of its
# first initiation, by the clock: WireGuard sends the next after five
# (REKEY_TIMEOUT). Asked every 0.2 s: the kernel says no event of a
# handshake. `completed` or `none`, in `handshake`.
b_handshake() {
    $B python3 "$H/flood.py" udp 10.99.0.2 10.99.0.1 9 1 > /dev/null
    handshake=none
    deadline=$(($(date +%s%3N) + 4000))
    until [ "$(date +%s%3N)" -ge "$deadline" ]; do
        if $B $W show tunnel latest-handshakes | awk '{ exit !($2 > 0) }'; then
            handshake=completed
            break
        fi
        sleep 0.2
    done
}
tunnel_down() {
    $B $P/ip link del tunnel
    $P/ip link del vpn
    rm -r "$keys"
}
# With FORGED set, each opening is asked what a forger sends in `b`'s name
# does to `b`: `a` sends as 192.168.10.8, b's address, which a's namespace
# may then bind (flood.py's FLOOD_FORGED, and ip_nonlocal_bind) -- what
# answers it goes to b. A tcp line: `a` begins <from a> connections as b,
# then b asks <from b> times; printed as above. A wireguard line: b's
# tunnel's handshake, which WireGuard answers -- printed `wireguard/<port> b
# answered: completed|none` --, then a storm of initiations as b for six
# seconds, b's tunnel begun anew half a second into it -- `wireguard/<port>
# b handshake: completed|none` --, then a storm of cookie replies from the
# port to b for six seconds, as WireGuard under load sends them for
# initiations in b's name, b's tunnel begun anew half a second into it --
# `wireguard/<port> cookies sent: <n> in <seconds> answered: <n>`, those the
# ruleset let go, and `wireguard/<port> b beside: completed|none`. They are
# sent from the machine by a raw socket (flood.py's `cookie`), in
# WireGuard's stead: how long its queue must be before it answers with
# cookies depends on the machine's processors, and what the ruleset judges
# is the datagram. And then, from b, valid initiations of
# five peers' keys of b's, more than the port's ceiling, 800 over four
# seconds -- each key's taken at most fifty times a second, WireGuard's
# INITIATIONS_PER_SECOND -- (initiate.py): `wireguard/<port> keys sent: <n>
# in <seconds> answered: <n>`, the handshake responses b received.
#
# A guard line, `guard <port> <from a> <from b> <at once>`, asks what a
# forger who begins more handshakes in b's name than the port's guard lets
# one address begin does to b: b holds a connection it was greeted on; `a`
# sends <from a> bare SYNs as b, <at once> of them at once and the rest
# over three seconds; while they come, b asks <from b> new connections,
# then sends on the one it holds. Printed: `guard/<port> a sent: <n> in
# <seconds>`, `guard/<port> b sent: <n> in <seconds> answered: <n>`,
# `guard/<port> b standing: kept|lost` and `guard/<port> forged: <n>`, what
# the ruleset's counters of handshakes begun past a guard counted meanwhile.
if [ -n "${FORGED:-}" ]; then
    $A sh -c "echo 1 > /proc/sys/net/ipv4/ip_nonlocal_bind"
fi
# The handshakes begun past every guard of the ruleset, as its counters
# `forged.<set>` count them.
forged_counted() {
    $P/nft list counters | sed -n '/counter forged\./,/}/s/.*packets \([0-9]*\).*/\1/p' | awk '{ n += $1 } END { print n + 0 }'
}
forged() {
    case "$kind" in
    tcp)
        started python3 "$LISTEN" tcp 192.168.10.1 "$port" 30
        server=$started
        said=$(FLOOD_FORGED=1 $A python3 "$H/flood.py" tcp 192.168.10.8 192.168.10.1 "$port" "$from_a")
        echo "tcp/$port a sent: $(printf '%s\n' "$said" | sed -n 's/^sent: //p') answered: $(printf '%s\n' "$said" | sed -n 's/^answered: //p')"
        said=$($B python3 "$H/flood.py" tcp 192.168.10.8 192.168.10.1 "$port" "$from_b")
        echo "tcp/$port b sent: $(printf '%s\n' "$said" | sed -n 's/^sent: //p') answered: $(printf '%s\n' "$said" | sed -n 's/^answered: //p')"
        kill "$server" 2>/dev/null || :
        wait "$server" 2>/dev/null || :
        server=""
        ;;
    guard)
        # Each connection kept open by the server, so that b's first stands.
        started python3 "$LISTEN" held 192.168.10.1 "$port" 30
        server=$started
        stood=$(mktemp)
        said_to=$stood
        started $B python3 "$H/flood.py" stand 192.168.10.8 192.168.10.1 "$port"
        standing=$started
        stormed=$(mktemp)
        said_to=$stormed
        before=$(forged_counted)
        started env FLOOD_FORGED=1 $A python3 "$H/flood.py" syn 192.168.10.8 192.168.10.1 "$port" "$from_a" "$at_once" 3
        said_to=""
        storm=$started
        said=$($B python3 "$H/flood.py" tcp 192.168.10.8 192.168.10.1 "$port" "$from_b")
        echo "guard/$port b sent: $(printf '%s\n' "$said" | sed -n 's/^sent: //p') answered: $(printf '%s\n' "$said" | sed -n 's/^answered: //p')"
        kill -s USR1 "$standing"
        wait "$standing"
        standing=""
        echo "guard/$port b $(cat "$stood")"
        wait "$storm"
        storm=""
        echo "guard/$port a sent: $(sed -n 's/^sent: //p' "$stormed")"
        echo "guard/$port forged: $(($(forged_counted) - before))"
        rm "$stood" "$stormed"
        kill "$server" 2>/dev/null || :
        wait "$server" 2>/dev/null || :
        server=""
        ;;
    wireguard)
        tunnel_up "$port"
        b_handshake
        echo "wireguard/$port b answered: $handshake"
        b_tunnel "$port"
        started env FLOOD_FORGED=1 $A python3 "$H/flood.py" wireguard 192.168.10.8 192.168.10.1 "$port" 30000 6
        storm=$started
        # The storm half a second ahead, as one already under way when b
        # begins: a ceiling's burst spent in b's name before b asks.
        sleep 0.5
        b_handshake
        wait "$storm"
        storm=""
        echo "wireguard/$port b handshake: $handshake"
        # The cookie replies the ruleset let go to b, counted past its
        # output chain by a chain of their own that decides nothing.
        $P/nft -f - <<RULES
destroy table ip observed
table ip observed {
	chain replied {
		type filter hook output priority filter + 1; policy accept;
		udp sport $port @th,64,32 0x3000000 ip daddr 192.168.10.8 counter
	}
}
RULES
        b_tunnel "$port"
        stormed=$(mktemp)
        said_to=$stormed
        started python3 "$H/flood.py" cookie 192.168.10.1 192.168.10.8 "$port" 30000 6
        said_to=""
        storm=$started
        sleep 0.5
        b_handshake
        wait "$storm"
        storm=""
        passed=$(counted ip replied)
        echo "wireguard/$port cookies sent: $(sed -n 's/^sent: //p' "$stormed") answered: $passed"
        echo "wireguard/$port b beside: $handshake"
        rm "$stormed"
        peers=""
        for n in 1 2 3 4 5; do
            $W genkey > "$keys/key$n"
            $W set vpn peer "$($W pubkey < "$keys/key$n")" allowed-ips "10.99.1.$n/32"
            peers="$peers $keys/key$n"
        done
        said=$($B python3 "$H/initiate.py" 192.168.10.8 192.168.10.1 "$port" "$keys/machine.public" 800 4 $peers)
        echo "wireguard/$port keys sent: $(printf '%s\n' "$said" | sed -n 's/^sent: //p') answered: $(printf '%s\n' "$said" | sed -n 's/^answered: //p')"
        tunnel_down
        ;;
    esac
}
printf '%s\n' "$FLOODS" | while read -r kind port from_a from_b at_once; do
    [ -n "$kind" ] || continue
    server=""
    storm=""
    standing=""
    held=""
    trap 'kill ${server:-} ${storm:-} ${standing:-} ${held:-} 2>/dev/null || :' EXIT
    if [ -n "${FORGED:-}" ]; then
        forged
        continue
    fi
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
    tcp|finned) started python3 "$LISTEN" tcp 192.168.10.1 "$port" 30; server=$started ;;
    esac
    for side in a b; do
        if [ "$side" = a ]; then count=$from_a; ns=$A; source=192.168.10.7; else count=$from_b; ns=$B; source=192.168.10.8; fi
        before=$(counted ip passed)
        case "$kind" in
        udp) said=$(FLOOD_MARKED=1 $ns python3 "$H/flood.py" udp "$source" 192.168.10.1 "$port" "$count") ;;
        dhcp) said=$(FLOOD_MARKED=1 $ns python3 "$H/flood.py" dhcp wire "$count") ;;
        tcp)
            # Its connections held while the machine's table is asked.
            held_to=$(mktemp)
            said_to=$held_to
            started env FLOOD_HELD=1 $ns python3 "$H/flood.py" tcp "$source" 192.168.10.1 "$port" "$count"
            said_to=""
            held=$started
            established=$(python3 "$H/tracked.py" "$source" "$port")
            kill -s USR1 "$held"
            wait "$held"
            held=""
            said=$(cat "$held_to")
            rm "$held_to" ;;
        finned)
            # The side's kernel knows no socket of the raw ports, and its
            # reset to the machine's SYN-ACK would end each connection
            # before its last segment is sent: kept back.
            $ns $P/nft -f - <<QUIET
destroy table ip quiet
table ip quiet {
	chain output {
		type filter hook output priority filter; policy accept;
		tcp sport 10000-19999 tcp flags & rst == rst drop
	}
}
QUIET
            said=$($ns python3 "$H/flood.py" finned "$source" 192.168.10.1 "$port" "$count") ;;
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
        [ "$kind" != tcp ] || echo "$kind/$port $side $established"
    done
    if [ -n "$server" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
        server=""
    fi
    [ "$kind" = wireguard ] || continue
    tunnel_up "$port"
    # b begins its handshake once a's storm says it is under way.
    started $A python3 "$H/flood.py" wireguard 192.168.10.7 192.168.10.1 "$port" 3000 3
    storm=$started
    b_handshake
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
    tunnel_down
done
