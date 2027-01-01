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
#              times, and how many entries the tracker kept; the flood's
#              own SYN, judged as THRESHOLD says (`flood`); and the SYN
#              proxy's counters, and the flood's record: what met each SYN
#              from the world, and which reached the server on the loopback
#   tracked    a SYN's answer, then a flood of forged SYNs calmed once its
#              count is out and its own SYN is judged, and how many entries
#              the tracker kept
#   crowd      CROWD clients of the world's one address that wait for the
#              server to speak first, all at once under a flood, and the
#              same again at once after: how many of each were greeted,
#              refused at their SYN, reset or left silent (packets.py,
#              `crowd`); and how many SYNs the loopback's guard took in
#              and passed over its ceiling (`guard: <n> <n>`), and dropped
#              (`dropped: <n>`)
#   again      a client of the world connecting twice from one port, the
#              server greeting and closing first; and the SYN proxy's
#              counters
#   lost       a client of the world that speaks first, as KIND says
#              (packets.py, `lost`), one packet of its handshake lost once
#              as LOST says -- `ack`, its handshake's ACK on `uplink`, or
#              `server`, the SYN the proxy sends the server on the loopback
#              --: how long until the server's answer, how many packets the
#              loss took (`lost: dropped <n>`), and the SYN proxy's
#              counters
#   elsewhere  a client of the world connecting to the router's address on
#              `private` while a flood comes to its public port, the flood's
#              own connection, judged as THRESHOLD says
#   timestamps a client that sends no timestamps, connecting under no flood
#              and then under one -- the flood's own, judged as THRESHOLD says
#              -- and the options each connection agreed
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
#              provider's router 5.2.0.1), each way out's table and rules as
#              NetworkManager writes them of its profile, and a connection
#              to the public port from afar (5.3.0.9, beyond the provider's
#              router) by the second while the first is up -- and by the
#              first, from beyond the world's router (5.1.255.66)
#   settings   the per-interface settings each side's wire is under that
#              decide what it takes and answers: `router <setting>: <n>`
#              of `uplink`, and `world <setting>: <n>` of its wire
#   reputation the sets' transaction in "$SETS" loaded, where it is set;
#              a client connecting to a listed address of the world's
#              (5.1.0.66) and to an unlisted one, then the world connecting
#              to the public port from the listed address, its own, and
#              one outside the countries (5.1.0.200), each answer said;
#              every named counter; and, where "$BROKEN" is set, whether
#              that transaction, which fails at its end, loaded, and
#              whether the listed address is still in its set
#   pods       a pod of a cluster's member, in a namespace of its own on
#              `vethpod0` (its gateway 10.42.0.1, as k3s's bridge is), the
#              member's own pods' set in "$PODS_OWN" loaded where it is set;
#              the pod sending as itself (10.42.0.7), as another member's
#              pod (10.42.1.7) and as an address of no pod's (5.1.0.99),
#              and after each, once that check has judged it, how many its
#              interface's source check has dropped: `from <source>:
#              dropped <n>`
#   egress     the world holding, beside its own, an address of the
#              documentation's (198.51.100.7), a private one (10.9.9.9) and
#              three no router forwards (169.254.1.1, 192.0.0.8, 240.0.0.1,
#              whose answers the early chain drops as a martian's too): the
#              client
#              connecting to each on 443, and to the world's own on 443, on
#              25 (the denylist's) and on 853 (DNS over TLS), each answer
#              said as `<what> connected: <n> of 1`; a question to the
#              world's port 53, and who heard it (`heard: ... at <address>`);
#              the client's element of the set of redirected questions; and
#              every named counter
#
# The router's namespace runs under the per-interface IPv4 settings the
# image applies at its start, "$3" -- its /etc/sysctl.d, in the order
# systemd-sysctl reads it -- and every other under the kernel's own.
#
# Nothing here waits on a clock for what it needs next: each namespace is
# used once it is the holder's own (`namespaced`, which the oracle defines
# before this script), each server once it says it listens (`start`),
# the flood once it is past any threshold (`flood`), and a pod's packet
# once the ruleset has judged it (`judged`). A fixed pause
# covered each of those only on an idle machine: a card moved into a
# namespace not yet made landed in the router's ("RTNETLINK answers: File
# exists", every test of a run at once), and a client asking a listener not
# yet bound was refused ("connected: 0 of 1"), on the loaded gate machines
# (2026-12-21/22).
set -e
P=/usr/sbin
H=$(dirname "$0")
# The kernel's own value, 0, of each per-interface IPv4 setting that decides
# whether a packet is taken or answered, and from which address one is
# sent. A namespace copies the host's (net.core.devconf_inherit_init_net),
# and a host's own would decide what the namespaces are to show: a strict
# reverse-path filter dropped what the ruleset was to be seen deciding
# (stage 3 at 758cedc9), and an ARP filter or announcement that of the
# image's (stage 3 at c4329a0a). Set in every namespace before an interface
# is made in it or moved into it, which takes `default` then; `lo` is made
# with the namespace.
PRISTINE='for scope in all default lo; do
    for setting in forwarding rp_filter src_valid_mark accept_local route_localnet \
        arp_filter arp_ignore arp_announce arp_accept drop_gratuitous_arp \
        drop_unicast_in_l2_multicast proxy_arp ignore_routes_with_linkdown; do
        echo 0 > "/proc/sys/net/ipv4/conf/$scope/$setting"
    done
done'
# The image's per-interface IPv4 settings in "$1", each applied to the
# scope it names where that is here now -- `all`, `default`, an interface,
# or each of them for `*` -- as systemd-sysctl applies them at the start
# and again for each interface that appears.
settled() {
    sed -n 's|^[[:space:]]*net[./]ipv4[./]conf[./]\([^./[:space:]]*\)[./]\([a-z_]*\)[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*|\1 \2 \3|p' "$1" |
        while read -r scope setting value; do
            if [ "$scope" = "*" ]; then scopes=$(ls /proc/sys/net/ipv4/conf); else scopes=$scope; fi
            for each in $scopes; do
                if [ -e "/proc/sys/net/ipv4/conf/$each/$setting" ]; then
                    echo "$value" > "/proc/sys/net/ipv4/conf/$each/$setting"
                fi
            done
        done
}
$P/ip link set lo up
sh -c "$PRISTINE"
echo 1 > /proc/sys/net/ipv4/ip_forward
settled "$3"
# Everything this starts that would wait on, ended however it ends.
servers=""
trap 'kill ${world:-} ${client:-} ${provider:-} ${afar:-} ${pod:-} $servers ${flooding:-} 2>/dev/null || :' EXIT
namespaced world unshare --net sleep 60
namespaced client unshare --net sleep 60
for side in "$world" "$client"; do
    nsenter --net="/proc/$side/ns/net" sh -c "$PRISTINE"
done
$P/ip link add uplink type veth peer name wire0
$P/ip link add private type veth peer name wire1
$P/ip link set wire0 netns "$world"
$P/ip link set wire1 netns "$client"
$P/ip addr add "${ADDRESS:-5.1.0.20}/24" dev uplink
$P/ip addr add 192.168.10.1/24 dev private
$P/ip link set uplink up
$P/ip link set private up
settled "$3"
$P/ip route add default via "${GATEWAY:-5.1.0.1}"
W="nsenter --net=/proc/$world/ns/net"
C="nsenter --net=/proc/$client/ns/net"
$W sh -c "$P/ip link set lo up; $P/ip addr add ${GATEWAY:-5.1.0.1}/24 dev wire0; $P/ip link set wire0 up; $P/ip route add default via ${ADDRESS:-5.1.0.20}"
$C sh -c "$P/ip link set lo up; $P/ip addr add 192.168.10.7/24 dev wire1; $P/ip link set wire1 up; $P/ip route add default via 192.168.10.1"
$P/nft -f "$1"
# The connection tracker's own settings exist only once its module is
# loaded, which the ruleset's `ct` expressions have the kernel do, as the
# image's modules-load.d does before its sysctl.d is applied: before it, a
# host just booted -- a gate machine after an eviction, the release VM --
# has no /proc/sys/net/netfilter. Set before the first packet is sent.
echo 0 > /proc/sys/net/netfilter/nf_conntrack_tcp_loose
ROUTER=${ADDRESS:-5.1.0.20}
# A program "$@" started in the background and handed, as its last
# argument, a file to say it is ready in -- a listener once it is bound,
# and listening for TCP; a connection once it is made --: returns once it
# said so, its process in `started`. Before that a connection to a
# listener is refused and a datagram to it dropped.
start() {
    told=$(mktemp)
    "$@" "$told" &
    started=$!
    waited=0
    until [ -s "$told" ]; do
        waited=$((waited + 1))
        if ! kill -0 "$started" 2>/dev/null; then
            echo "started: ended before it was ready: $*"
            exit 1
        fi
        if [ "$waited" -gt 600 ]; then
            echo "started: not ready after 30 s: $*"
            exit 1
        fi
        sleep 0.05
    done
    rm -f "$told"
}
# A server, listening, stopped at the end however long it waits.
serve() {
    start "$@"
    servers="$servers $started"
}
# A flood of at least "$1" forged SYNs from the world to the public port,
# past any threshold when this returns and lasting until `calm`: whatever
# is asked between the two is asked under it, however slow the machine --
# but for what a pause lets through below the threshold, the flood's or the
# router's own in taking it in. So a probe whose answer is read is the
# flood's own, "$2" on (packets.py, `flood`), judged by what the router's
# tracker did with its SYN: with THRESHOLD `exceeded`, probes are sent
# until one's SYN came over the port's threshold and was kept from the
# tracker; with `absent`, where no threshold stands in its way, the first is
# the one. That probe's answer is said in the file it names (`heard`); the
# flood says each probe, and how long it lasted, when it is calmed.
#
# What the tracker did with each SYN of the world's own address to the
# public port is recorded after it, by a table of its own that decides
# nothing: in `untracked` the source port of a SYN the port's threshold kept
# from it, in `tracked` that of one it took -- as it came in on `uplink`:
# the SYN the proxy sends the server in the client's name, once the client
# answered its cookie, comes in again on the loopback, tracked: recorded
# apart, in `handed`, the proxy's handing on. Made anew for each flood,
# whose probes' ports begin again.
flood() {
    $P/nft -f - <<RULES
destroy table ip observed
table ip observed {
	set tracked { type inet_service; flags dynamic; }
	set untracked { type inet_service; flags dynamic; }
	set handed { type inet_service; flags dynamic; }
	chain probes {
		type filter hook prerouting priority mangle; policy accept;
		iifname "uplink" ip saddr ${GATEWAY:-5.1.0.1} tcp dport 8080 tcp flags & (syn | ack) == syn ct state untracked add @untracked { tcp sport }
		iifname "uplink" ip saddr ${GATEWAY:-5.1.0.1} tcp dport 8080 tcp flags & (syn | ack) == syn ct state new add @tracked { tcp sport }
		iifname "lo" ip saddr ${GATEWAY:-5.1.0.1} tcp dport 8080 tcp flags & (syn | ack) == syn add @handed { tcp sport }
	}
}
RULES
    ready=$(mktemp)
    count=$1
    shift
    $W python3 "$H/packets.py" flood "$ROUTER" 8080 "$count" "$ready" "${THRESHOLD:?}" "/proc/$$/ns/net" "$P/nft" "$@" &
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
# What the flood's probe said in the file "$1", in `probed`, once it is
# said: "$2" unsaid after 60 s ends the run.
heard() {
    waited=0
    until [ -s "$1" ]; do
        waited=$((waited + 1))
        if ! kill -0 "$flooding" 2>/dev/null; then
            echo "$2: the flood ended before it said it"
            exit 1
        fi
        if [ "$waited" -gt 1200 ]; then
            echo "$2: unsaid after 60 s"
            exit 1
        fi
        sleep 0.05
    done
    probed=$(cat "$1")
    rm -f "$1"
}

case "$2" in
synproxy)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 30
    $W python3 "$H/packets.py" synack "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080
    answered=$(mktemp)
    flood 30000 synack "${GATEWAY:-5.1.0.1}" "$answered"
    heard "$answered" "flooded synack"
    echo "flooded $probed"
    $W python3 "$H/packets.py" connect "$ROUTER" 8080 10
    calm
    echo "tracked: $(cat /proc/sys/net/netfilter/nf_conntrack_count)"
    python3 "$H/packets.py" counters
    python3 "$H/packets.py" observed "$P/nft"
    ;;
tracked)
    # Without the SYN proxy every forged SYN is an entry of the table, in
    # the kernel's one hash of every namespace's connections: calmed once
    # its count is out, the flood leaves the entries its count makes, not
    # whatever a slow machine sends meanwhile. Floods beside each other that
    # fill their tables to the ceiling lengthen the hash's chains past the
    # length at which the kernel refuses to confirm a connection, and the
    # SYN the proxy sends the server, refused so, is never sent again
    # (measurement 0354, section 5).
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 30
    $W python3 "$H/packets.py" synack "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080
    answered=$(mktemp)
    flood 30000 synack "${GATEWAY:-5.1.0.1}" "$answered"
    heard "$answered" "flooded synack"
    echo "flooded $probed"
    calm
    echo "tracked: $(cat /proc/sys/net/netfilter/nf_conntrack_count)"
    ;;
crowd)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 30
    answered=$(mktemp)
    flood 30000 synack "${GATEWAY:-5.1.0.1}" "$answered"
    heard "$answered" "flooded synack"
    $W python3 "$H/packets.py" crowd "$ROUTER" 8080 "${CROWD:?}" 3
    $W python3 "$H/packets.py" crowd "$ROUTER" 8080 "${CROWD:?}" 3
    calm
    $P/nft list chain inet atomos input | sed -n 's/^.*iif "lo" tcp dport 8080 .* counter packets \([0-9]*\) .* counter packets \([0-9]*\) .*$/guard: \1 \2/p;s/^.*iif "lo" tcp dport 8080 .* counter packets \([0-9]*\) bytes [0-9]* drop.*$/dropped: \1/p'
    ;;
again)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 30
    $W python3 "$H/packets.py" again "$ROUTER" 8080 40404
    python3 "$H/packets.py" counters
    ;;
lost)
    # The first packet of its kind that arrives, dropped, and no other: a
    # limit of one packet an hour lets the first through to the drop.
    case "${LOST:?}" in
    ack)
        device=uplink
        packet="ip saddr ${GATEWAY:-5.1.0.1} tcp dport 8080 tcp flags == ack ip length 52"
        ;;
    server)
        device=lo
        packet="ip saddr ${GATEWAY:-5.1.0.1} tcp dport 8080 tcp flags & (syn | ack) == syn"
        ;;
    *)
        echo "LOST is ack or server, not $LOST" >&2
        exit 2
        ;;
    esac
    $P/nft -f - <<RULES
table netdev lost {
	chain once {
		type filter hook ingress device "$device" priority 0; policy accept;
		$packet limit rate 1/hour burst 1 packets counter drop
	}
}
RULES
    serve python3 "$H/listen.py" answers "$ROUTER" 8080 30
    $W python3 "$H/packets.py" lost "$ROUTER" 8080 "${KIND:?}" "${DEADLINE:?}"
    $P/nft list chain netdev lost once | sed -n 's/.* counter packets \([0-9]*\) .*/lost: dropped \1/p'
    python3 "$H/packets.py" counters
    ;;
elsewhere)
    serve python3 "$H/listen.py" tcp 0.0.0.0 8080 30
    answered=$(mktemp)
    flood 30000 connect 192.168.10.1 "$answered"
    heard "$answered" "elsewhere"
    echo "elsewhere $probed"
    calm
    ;;
timestamps)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 30
    $W sh -c 'echo 0 > /proc/sys/net/ipv4/tcp_timestamps'
    echo "calm $($W python3 "$H/packets.py" options "$ROUTER" 8080)"
    answered=$(mktemp)
    flood 60000 options "$answered"
    heard "$answered" "flooded options"
    echo "flooded $probed"
    calm
    ;;
spoofed)
    serve python3 "$H/listen.py" udp 192.168.10.1 53 5
    start $W python3 "$H/packets.py" await udp "${GATEWAY:-5.1.0.1}" 40053 3
    awaited=$started
    $C python3 "$H/packets.py" udp "${GATEWAY:-5.1.0.1}" 40053 192.168.10.1 53
    wait "$awaited"
    ;;
bogon)
    serve python3 "$H/listen.py" tcp "$ROUTER" 8080 10
    $W $P/ip addr add 10.66.0.1/32 dev wire0
    $W python3 "$H/packets.py" connect-from 10.66.0.1 "$ROUTER" 8080
    $W python3 "$H/packets.py" connect-from "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080
    ;;
fragments)
    start python3 "$H/listen.py" udp 192.168.10.1 53 3
    mine=$started
    start $W python3 "$H/listen.py" udp "${GATEWAY:-5.1.0.1}" 5353 3
    theirs=$started
    $C python3 "$H/packets.py" long 192.168.10.1 53
    $C python3 "$H/packets.py" long "${GATEWAY:-5.1.0.1}" 5353
    $C python3 "$H/packets.py" flags 192.168.10.1 53 0x03
    wait "$mine" "$theirs"
    $P/nft list chain inet atomos early | grep -F 'tcp flags & (fin | syn) == fin | syn' | sed 's/.*counter/flags: counter/'
    ;;
unspecified)
    start python3 "$H/listen.py" udp 0.0.0.0 67 3
    listening=$started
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
    start $W python3 "$H/listen.py" held "${GATEWAY:-5.1.0.1}" 443 6
    theirs=$started
    serve python3 "$H/listen.py" held "$ROUTER" 8080 6
    # Each connection made and greeted; and the two packets of each the
    # tracker holds established -- the client's acknowledgements of the
    # handshake and of the greeting -- counted, which the router may do
    # after the client's `recv` returned: five seconds at the most, the
    # counts said as they are then.
    start $C python3 "$H/packets.py" hold "${GATEWAY:-5.1.0.1}" 443 2
    out=$started
    start $W python3 "$H/packets.py" hold "$ROUTER" 8080 2
    in=$started
    counted() {
        $P/nft list chain inet observed "$1" |
            awk '/ counter packets / { n[++i] = $(NF - 2) } END { print n[1] + 0, n[2] + 0 }'
    }
    for chain in through arriving; do
        what="translated"
        [ "$chain" = through ] || what="to the machine"
        waited=0
        until [ "$(counted "$chain" | awk '{ print $1 + $2 }')" -ge 2 ] || [ "$waited" -ge 100 ]; do
            waited=$((waited + 1))
            sleep 0.05
        done
        counted "$chain" | awk -v what="$what" '{ print what ": hours " $1 " days " $2 }'
    done
    wait "$out" "$in" "$theirs"
    ;;
ways)
    namespaced provider unshare --net sleep 60
    namespaced afar unshare --net sleep 60
    for side in "$provider" "$afar"; do
        nsenter --net="/proc/$side/ns/net" sh -c "$PRISTINE"
    done
    $P/ip link add second type veth peer name wire2
    $P/ip link set wire2 netns "$provider"
    settled "$3"
    # Each way out's routes in a table of its own, its subnet's too, as
    # NetworkManager puts those of a profile with a `route-table` of its
    # own: `main` holds none of a way out's, and the rules ask each table in
    # the order of the ways out, and by the mark of each. Asked of the
    # world's own addresses.
    $P/ip addr add 5.2.0.20/24 dev second noprefixroute
    $P/ip link set second up
    $P/ip route flush dev uplink
    $P/ip route add 5.1.0.0/24 dev uplink src "$ROUTER" table 1001
    $P/ip route add default via "${GATEWAY:-5.1.0.1}" dev uplink metric 100 table 1001
    $P/ip route add 5.2.0.0/24 dev second src 5.2.0.20 table 1002
    $P/ip route add default via 5.2.0.1 dev second metric 200 table 1002
    for place in 1 2; do
        $P/ip rule add priority "3300$place" table "100$place" suppress_prefixlength 0
        $P/ip rule add priority "3400$place" fwmark "100$place" table "100$place"
        $P/ip rule add priority "3500$place" table "100$place"
    done
    # What comes from afar comes by the provider's router, which forwards
    # it and asks for the router's address by its own on the wire between
    # them -- as every router does that is not this machine's.
    V="nsenter --net=/proc/$provider/ns/net"
    A="nsenter --net=/proc/$afar/ns/net"
    $V sh -c "$P/ip link set lo up; $P/ip link add beyond type veth peer name wire3; $P/ip link set wire3 netns $afar; echo 1 > /proc/sys/net/ipv4/ip_forward; $P/ip addr add 5.2.0.1/24 dev wire2; $P/ip addr add 5.3.0.1/24 dev beyond; $P/ip link set wire2 up; $P/ip link set beyond up; $P/ip route add default via 5.2.0.20"
    $A sh -c "$P/ip link set lo up; $P/ip addr add 5.3.0.9/24 dev wire3; $P/ip link set wire3 up; $P/ip route add default via 5.3.0.1"
    serve python3 "$H/listen.py" tcp 0.0.0.0 8080 10
    echo "first $($W python3 "$H/packets.py" connect-from "${GATEWAY:-5.1.0.1}" "$ROUTER" 8080)"
    echo "second $($A python3 "$H/packets.py" connect-from 5.3.0.9 5.2.0.20 8080)"
    # From afar by the first too: past the first's subnet, which the rules
    # find in its table whatever the mark, the check asks the table the
    # mark names -- as it asks for a sender on the internet.
    $W $P/ip addr add 5.1.255.66/32 dev wire0
    echo "first afar $($W python3 "$H/packets.py" connect-from 5.1.255.66 "$ROUTER" 8080)"
    ;;
settings)
    for setting in rp_filter arp_filter arp_ignore arp_announce src_valid_mark accept_local; do
        echo "router $setting: $(cat "/proc/sys/net/ipv4/conf/uplink/$setting")"
        echo "world $setting: $($W cat "/proc/sys/net/ipv4/conf/wire0/$setting")"
    done
    ;;
reputation)
    $W $P/ip addr add 5.1.0.66/32 dev wire0
    $W $P/ip addr add 5.1.0.200/32 dev wire0
    start $W python3 "$H/listen.py" tcp 0.0.0.0 443 20
    theirs=$started
    serve python3 "$H/listen.py" tcp 0.0.0.0 8080 20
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
pods)
    namespaced pod unshare --net sleep 60
    nsenter --net="/proc/$pod/ns/net" sh -c "$PRISTINE"
    $P/ip link add vethpod0 type veth peer name eth0
    $P/ip link set eth0 netns "$pod"
    $P/ip addr add 10.42.0.1/24 dev vethpod0
    $P/ip link set vethpod0 up
    D="nsenter --net=/proc/$pod/ns/net"
    $D sh -c "$P/ip link set lo up; $P/ip addr add 10.42.0.7/24 dev eth0; $P/ip link set eth0 up; $P/ip route add default via 10.42.0.1"
    [ -z "$PODS_OWN" ] || $P/nft -f "$PODS_OWN"
    # A pod's packet is judged when the kernel takes it in, which may be
    # after the pod's `sendto` returned: once the router has answered the
    # pod's question for its gateway's address, and once the CPU's queue of
    # packets taken in -- every namespace's -- reaches it. What passed the
    # early chain is counted after it, by a table of its own that decides
    # nothing; what its pods' check dropped, by that rule's counter. Each
    # probe is judged once the two together count every probe sent.
    $P/nft -f - <<'RULES'
table ip observed {
	chain passed {
		type filter hook prerouting priority raw + 1; policy accept;
		iifname "vethpod0" udp dport 53 counter
	}
}
RULES
    # Each count, 0 where its rule counts nothing or is not there.
    dropped() {
        counted=$($P/nft list chain inet atomos early |
            sed -n 's/.*iifname "veth\*" ip saddr .* counter packets \([0-9]*\) .*/\1/p')
        echo "${counted:-0}"
    }
    passed() {
        counted=$($P/nft list chain ip observed passed |
            sed -n 's/.* counter packets \([0-9]*\) .*/\1/p')
        echo "${counted:-0}"
    }
    # Returns once "$1" probes were judged, either way: "$2" unjudged within
    # 30 s by the clock -- a packet lost, or dropped by another rule -- ends
    # the run.
    judged() {
        deadline=$(($(date +%s) + 30))
        until [ $(($(passed) + $(dropped))) -ge "$1" ]; do
            if [ "$(date +%s)" -ge "$deadline" ]; then
                echo "from $2: unjudged within 30 s: passed $(passed), dropped $(dropped) of $1"
                exit 1
            fi
            sleep 0.05
        done
    }
    sent=0
    for source in 10.42.0.7 10.42.1.7 5.1.0.99; do
        $D python3 "$H/packets.py" udp "$source" 40053 192.168.10.7 53
        sent=$((sent + 1))
        judged "$sent" "$source"
        echo "from $source: dropped $(dropped)"
    done
    ;;
egress)
    # 240.0.0.53 the world's too, so that a question to it that crosses is
    # heard there: the redirect takes it first, and no router forwards it.
    for address in 198.51.100.7 10.9.9.9 169.254.1.1 192.0.0.8 240.0.0.1 240.0.0.53; do
        $W $P/ip addr add "$address/32" dev wire0
    done
    # The internet's own port, one of each family of the denylist -- mail
    # between servers, the legacy LAN's SMB -- and DNS over TLS.
    for port in 443 25 445 853; do
        serve $W python3 "$H/listen.py" tcp 0.0.0.0 "$port" 60
    done
    for address in 198.51.100.7 10.9.9.9 169.254.1.1 192.0.0.8 240.0.0.1; do
        echo "to $address $($C python3 "$H/packets.py" connect "$address" 443 1)"
    done
    for port in 443 25 445 853; do
        echo "port $port $($C python3 "$H/packets.py" connect "${GATEWAY:-5.1.0.1}" "$port" 1)"
    done
    start python3 "$H/listen.py" udp 192.168.10.1 53 3
    mine=$started
    start $W python3 "$H/listen.py" udp 0.0.0.0 53 3
    theirs=$started
    # NetBIOS's name service, the legacy LAN's over UDP.
    start $W python3 "$H/listen.py" udp 0.0.0.0 137 3
    legacy=$started
    $C python3 "$H/packets.py" udp 192.168.10.7 40053 "${GATEWAY:-5.1.0.1}" 53
    # Where nothing answers and no router forwards: answered only as
    # redirected, which `atomos dns why` asks to tell a redirect.
    $C python3 "$H/packets.py" udp 192.168.10.7 40054 240.0.0.53 53
    $C python3 "$H/packets.py" udp 192.168.10.7 40137 "${GATEWAY:-5.1.0.1}" 137
    wait "$mine" "$theirs" "$legacy"
    $P/nft list set inet atomos dns.redirected.private |
        sed -n 's/.*192\.168\.10\.7[^,}]*counter packets \([0-9]*\).*/redirected 192.168.10.7: \1/p'
    $P/nft list counters table inet atomos |
        awk '$1 == "counter" { name = $2 } $1 == "packets" { print "counted " name ": " $2 }'
    # What each rule that says a signal said: where the oracle counts its
    # lines, a counter beside its log statement.
    $P/nft list chain inet atomos forward |
        sed -n 's/.*counter packets \([0-9]*\) bytes [0-9]* log prefix "\([^"]*\): ".*/logged \2: \1/p'
    ;;
esac
