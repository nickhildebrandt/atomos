# SPDX-License-Identifier: Apache-2.0
#
# What a client kept apart meets where its traffic to a peer reaches the
# router (Q-492): two clients and a file server on the network "private",
# each on a port of a switch that keeps its ports apart (the bridge's
# `isolated` flag, a protected port), the router's interface on its one port
# that is not, the ruleset in "$1" loaded on the router -- and the router
# answering for every address of the network (`proxy_arp_pvlan`, RFC 3069),
# which takes a client's traffic to a peer to it. That answering is this
# scaffold's, standing for what brings peer traffic to the router: atomos
# turns it on nowhere until the wiring is known (M5.74), and a peer beside
# a wire reaches the wire through the router anyway. Run inside `unshare
# --map-root-user --net --mount`, which is the router, with the pinned
# programs and accounts laid over the machine's (decision 0077);
# the switch is a bridge beside it, each client a namespace of its own;
# nothing of the host is touched. "$2" is a directory of the test's own,
# which the test removes, for the pipes the steps say they are ready
# through.
#
# "$3", where it is given, is an nft command run once the ruleset is loaded:
# a claim's breaker, as the claim's check runs it.
#
# Said, one line each:
#   to the server's opening: connected | no answer
#   to the server's other port: connected | no answer
#   to the other client: connected | no answer
#   counted: <the senders in the set of peer attempts>
set -e
P=/usr/sbin
said="$2"
$P/ip link set lo up

# The switch, and the router's interface on its uplink port.
$P/ip link add sw type bridge
$P/ip link set sw up
$P/ip link add private type veth peer name up0
$P/ip link set up0 master sw
$P/ip link set up0 up
$P/ip addr add 192.168.10.1/24 dev private
$P/ip link set private up
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 0 >/proc/sys/net/ipv4/conf/all/send_redirects
echo 0 >/proc/sys/net/ipv4/conf/private/send_redirects
echo 1 >/proc/sys/net/ipv4/conf/private/proxy_arp_pvlan

# Each device a namespace of its own, on a port of the switch kept apart
# from the others' -- made first, and waited for: a link moved too early
# would stay in this one. Named whole words, which `ip` reads as no keyword
# of its own ("a" is its "address").
pids=""
trap 'kill $pids 2>/dev/null' EXIT
trap 'exit 1' TERM INT HUP
device() {
    mkfifo "$said/$1"
    unshare --net sh -c 'echo apart; exec sleep 60' >"$said/$1" &
    pid=$!
    pids="$pids $pid"
    read -r apart <"$said/$1" || apart=""
    [ "$apart" = apart ] || { echo "the namespace of $1 could not be made"; exit 1; }
    $P/ip link add "p$1" type veth peer name "$1"
    $P/ip link set "p$1" master sw
    $P/ip link set dev "p$1" type bridge_slave isolated on
    $P/ip link set "p$1" up
    $P/ip link set "$1" netns "$pid"
    nsenter --net=/proc/"$pid"/ns/net sh -c "$P/ip link set lo up; \
        $P/ip addr add $2/24 dev $1; $P/ip link set $1 up; \
        $P/ip route add default via 192.168.10.1"
    eval "pid_$1=$pid"
}
device client1 192.168.10.7
device client2 192.168.10.8
device server 192.168.10.20
$P/nft -f "$1"
if [ -n "$3" ]; then
    $P/nft "$3"
fi

# A listener on `port` in the namespace of `who`, said ready once bound,
# answering one connection with its port.
listen() {
    eval "pid=\$pid_$1"
    mkfifo "$said/bound$2"
    nsenter --net=/proc/"$pid"/ns/net python3 -c "
import socket
r=socket.socket(); r.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
r.bind(('0.0.0.0',$2)); r.listen(4); r.settimeout(20)
print('bound', flush=True)
try:
    while True:
        c,_=r.accept(); c.sendall(b'$2'); c.close()
except OSError:
    pass
" >"$said/bound$2" &
    pids="$pids $!"
    read -r bound <"$said/bound$2" || bound=""
    [ "$bound" = bound ] || { echo "nothing listens on $2 of $1"; exit 1; }
}
listen server 445
listen server 446
listen client2 80

# A connection from client1 to `address`:`port`, and what came of it.
# What is said and where to are its arguments, never part of the program.
reach() {
    nsenter --net=/proc/"$pid_client1"/ns/net python3 -c '
import socket, sys
said, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(); s.settimeout(3)
try:
    s.connect((address, port)); print(said + ": connected", s.recv(8))
except OSError as e:
    print(said + ": no answer", e)
' "$1" "$2" "$3"
}
reach "to the server's opening" 192.168.10.20 445
reach "to the server's other port" 192.168.10.20 446
reach "to the other client" 192.168.10.8 80
echo "counted: $($P/nft list set inet atomos network.private.peer_attempts | tr '\n\t' '  ')"
