# SPDX-License-Identifier: Apache-2.0
#
# What a flood, a forger and a fragment meet before the connection tracker:
# the ruleset in "$1", loaded where the router is, between three network
# namespaces of a user namespace of the test's own -- the router's,
# `world` on its way out `uplink` (5.1.0.1, the router 5.1.0.20, an address
# of the internet's own: nothing leaves the namespaces), and `client` on
# `private` (192.168.10.7, the router 192.168.10.1). Nothing of the host is
# touched. "$2" says what is asked; each line it prints is `<what>: <answer>`.
#
#   synproxy   a SYN's answer, then a flood of forged SYNs, and while it
#              lasts another SYN's answer and a client connecting ten
#              times, and how many entries the tracker kept
#   elsewhere  a client of the world connecting to the router's address on
#              `private` while a flood comes to its public port
#   timestamps a client that sends no timestamps, connecting under no flood
#              and then under one, and the options each connection agreed
#   spoofed    a question to the resolver from the client, as the world's
#              address, and whether the world hears the answer
#   bogon      a connection to the public port from a bogon and from the
#              world's own address
#   fragments  a datagram too long for one packet, to the router and
#              through it, and TCP flags no stack sends
#   unspecified a client without an address asking for one
#   timeouts   a connection of the client's to the world, translated, and
#              one of the world's to the router, each held idle, and how
#              many of each one's packets the tracker keeps it for hours
#              and for days: `translated: hours <n> days <n>`, and
#              `to the machine: ...`
#   ways       a second way out, `second` (the router 5.2.0.20, its
#              provider 5.2.0.1), each way out's table and rules as
#              NetworkManager writes them of its profile, and a connection
#              to the public port from afar (5.3.0.9) by the second while
#              the first is up
#   reputation the sets' transaction in "$SETS" loaded, where it is set;
#              a client connecting to a listed address of the world's
#              (5.1.0.66) and to an unlisted one, then the world connecting
#              to the public port from the listed address, its own, and
#              one outside the countries (5.1.0.200), each answer said;
#              every named counter; and, where "$BROKEN" is set, whether
#              that transaction, which fails at its end, loaded, and
#              whether the listed address is still in its set
set -e
P=/usr/sbin
H=$(dirname "$0")
$P/ip link set lo up
echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose
echo 1 > /proc/sys/net/ipv4/ip_forward
# The kernel's own reverse-path filter off, as `hardening` writes it on
# every image: a namespace copies the host's IPv4 settings
# (net.core.devconf_inherit_init_net), and a host whose filter is strict
# dropped by its lookup what this ruleset's own was to be seen deciding
# (stage 3 at 758cedc9). Before any interface is made, which takes the
# default; `lo` is made with the namespace.
for scope in all default lo; do
    echo 0 > "/proc/sys/net/ipv4/conf/$scope/rp_filter"
done
for side in world client; do
    unshare --net sleep 60 &
    eval "$side=$!"
done
sleep 0.5
$P/ip link add uplink type veth peer name wire0
$P/ip link add private type veth peer name wire1
$P/ip link set wire0 netns "$world"
$P/ip link set wire1 netns "$client"
$P/ip addr add "${ADDRESS:-5.1.0.20}/24" dev uplink
$P/ip addr add 192.168.10.1/24 dev private
$P/ip link set uplink up
$P/ip link set private up
$P/ip route add default via "${GATEWAY:-5.1.0.1}"
W="nsenter --net=/proc/$world/ns/net"
C="nsenter --net=/proc/$client/ns/net"
$W sh -c "$P/ip link set lo up; $P/ip addr add ${GATEWAY:-5.1.0.1}/24 dev wire0; $P/ip link set wire0 up; $P/ip route add default via ${ADDRESS:-5.1.0.20}"
$C sh -c "$P/ip link set lo up; $P/ip addr add 192.168.10.7/24 dev wire1; $P/ip link set wire1 up; $P/ip route add default via 192.168.10.1"
$P/nft -f "$1"
ROUTER=${ADDRESS:-5.1.0.20}
# A server in the background, stopped at the end however long it waits.
servers=""
serve() {
    "$@" &
    servers="$servers $!"
}
# A flood of at least "$1" forged SYNs from the world to the public port,
# past any threshold when this returns and lasting until `calm`: whatever
# is asked between the two is asked under it, however slow the machine.
flood() {
    ready=$(mktemp)
    $W python3 "$H/packets.py" flood "$ROUTER" 8080 "$1" "$ready" &
    flooding=$!
    waited=0
    until [ -s "$ready" ]; do
        waited=$((waited + 1))
        if [ "$waited" -gt 200 ]; then
            echo "flood: none under way after 10 s"
            exit 1
        fi
        sleep 0.05
    done
    rm -f "$ready"
}
calm() {
    kill -TERM "$flooding"
    wait "$flooding"
}

case "$2" in
synproxy)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 30
    sleep 0.3
    $W python3 "$H/packets.py" synack "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080
    flood 30000
    echo "flooded $($W python3 "$H/packets.py" synack "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080 40001)"
    $W python3 "$H/packets.py" connect "$ROUTER" 8080 10
    calm
    echo "tracked: $(cat /proc/sys/net/netfilter/nf_conntrack_count)"
    ;;
elsewhere)
    serve python3 "$H/listen.py" tcp 0.0.0.0 8080 30
    sleep 0.3
    flood 30000
    echo "elsewhere $($W python3 "$H/packets.py" connect 192.168.10.1 8080 1)"
    calm
    ;;
timestamps)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 30
    sleep 0.3
    $W sh -c 'echo 0 > /proc/sys/net/ipv4/tcp_timestamps'
    echo "calm $($W python3 "$H/packets.py" options "$ROUTER" 8080)"
    flood 60000
    echo "flooded $($W python3 "$H/packets.py" options "$ROUTER" 8080)"
    calm
    ;;
spoofed)
    serve python3 "$H/listen.py" udp 192.168.10.1 53 5
    sleep 0.3
    $W python3 "$H/packets.py" await udp "${GATEWAY:-5.1.0.1}" 40053 3 &
    awaited=$!
    sleep 0.3
    $C python3 "$H/packets.py" udp "${GATEWAY:-5.1.0.1}" 40053 192.168.10.1 53
    wait "$awaited"
    ;;
bogon)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 10
    sleep 0.3
    $W $P/ip addr add 10.66.0.1/32 dev wire0
    $W python3 "$H/packets.py" connect-from 10.66.0.1 "$ROUTER" 8080
    $W python3 "$H/packets.py" connect-from "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080
    ;;
fragments)
    python3 "$H/listen.py" udp 192.168.10.1 53 3 &
    mine=$!
    $W python3 "$H/listen.py" udp "${GATEWAY:-5.1.0.1}" 5353 3 &
    theirs=$!
    sleep 0.3
    $C python3 "$H/packets.py" long 192.168.10.1 53
    $C python3 "$H/packets.py" long "${GATEWAY:-5.1.0.1}" 5353
    $C python3 "$H/packets.py" flags 192.168.10.1 53 0x03
    wait "$mine" "$theirs"
    $P/nft list chain inet atomos early | grep -F 'tcp flags & (fin | syn) == fin | syn' | sed 's/.*counter/flags: counter/'
    ;;
unspecified)
    python3 "$H/listen.py" udp 0.0.0.0 67 3 &
    listening=$!
    sleep 0.3
    $C python3 "$H/packets.py" asking wire1
    wait "$listening"
    ;;
timeouts)
    # Counted after the tracker, which has just set each packet's
    # connection to the timeout of its state.
    $P/nft -f - <<'RULES'
table inet observed {
    chain through {
        type filter hook forward priority filter; policy accept;
        ct direction original tcp dport 443 ct expiration 7000s-7440s counter
        ct direction original tcp dport 443 ct expiration > 431000s counter
    }
    chain arriving {
        type filter hook input priority filter; policy accept;
        ct direction original tcp dport 8080 ct expiration 7000s-7440s counter
        ct direction original tcp dport 8080 ct expiration > 431000s counter
    }
}
RULES
    $W python3 "$H/listen.py" held "${GATEWAY:-5.1.0.1}" 443 6 &
    theirs=$!
    serve python3 "$H/listen.py" held "$ROUTER" 8080 6
    sleep 0.3
    $C python3 "$H/packets.py" hold "${GATEWAY:-5.1.0.1}" 443 2 &
    out=$!
    $W python3 "$H/packets.py" hold "$ROUTER" 8080 2 &
    in=$!
    sleep 1
    for chain in through arriving; do
        what="translated"
        [ "$chain" = through ] || what="to the machine"
        $P/nft list chain inet observed "$chain" | awk -v what="$what" '
            / counter packets / { n[++i] = $(NF - 2) }
            END { print what ": hours " n[1] " days " n[2] }'
    done
    wait "$out" "$in" "$theirs"
    ;;
ways)
    unshare --net sleep 60 &
    second=$!
    sleep 0.3
    $P/ip link add second type veth peer name wire2
    $P/ip link set wire2 netns "$second"
    $P/ip addr add 5.2.0.20/24 dev second
    $P/ip link set second up
    S="nsenter --net=/proc/$second/ns/net"
    $S sh -c "$P/ip link set lo up; $P/ip addr add 5.2.0.1/24 dev wire2; $P/ip addr add 5.3.0.9/32 dev wire2; $P/ip link set wire2 up; $P/ip route add default via 5.2.0.20"
    # No default in main: each way out's in a table of its own, asked
    # in the order of the ways out, and by the mark of each.
    $P/ip route del default
    $P/ip route add default via "${GATEWAY:-5.1.0.1}" dev uplink table 1001
    $P/ip route add default via 5.2.0.1 dev second table 1002
    for place in 1 2; do
        $P/ip rule add priority "3300$place" table "100$place" suppress_prefixlength 0
        $P/ip rule add priority "3400$place" fwmark "100$place" table "100$place"
        $P/ip rule add priority "3500$place" table "100$place"
    done
    serve python3 "$H/listen.py" tcp 0.0.0.0 8080 10
    sleep 0.3
    echo "first $($W python3 "$H/packets.py" connect-from "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080)"
    echo "second $($S python3 "$H/packets.py" connect-from 5.3.0.9 5.2.0.20 8080)"
    kill "$second" 2>/dev/null || :
    ;;
reputation)
    $W $P/ip addr add 5.1.0.66/32 dev wire0
    $W $P/ip addr add 5.1.0.200/32 dev wire0
    $W python3 "$H/listen.py" tcp 0.0.0.0 443 20 &
    theirs=$!
    serve python3 "$H/listen.py" tcp 0.0.0.0 8080 20
    sleep 0.3
    [ -z "$SETS" ] || $P/nft -f "$SETS"
    echo "listed $($C python3 "$H/packets.py" connect 5.1.0.66 443 1)"
    echo "unlisted $($C python3 "$H/packets.py" connect "${GATEWAY:-5.1.0.1}" 443 1)"
    for source in 5.1.0.66 "${GATEWAY:-5.1.0.1}" 5.1.0.200; do
        $W python3 "$H/packets.py" connect-from "$source" "$ROUTER" 8080
    done
    $P/nft list counters table inet atomos |
        awk '$1 == "counter" { name = $2 } $1 == "packets" { print "counted " name ": " $2 }'
    if [ -n "$BROKEN" ]; then
        if $P/nft -f "$BROKEN" 2>/dev/null; then echo "broken: loaded"; else echo "broken: refused"; fi
        if $P/nft get element inet atomos blocked.feodo '{ 5.1.0.66 }' >/dev/null 2>&1; then
            echo "kept: 5.1.0.66"
        else
            echo "kept: nothing"
        fi
    fi
    kill "$theirs" 2>/dev/null || :
    ;;
esac
# Everything this started that would wait on.
kill "$world" "$client" $servers 2>/dev/null || :
