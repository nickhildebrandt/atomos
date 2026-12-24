# SPDX-License-Identifier: Apache-2.0
#
# What a client of a network whose clients are kept apart meets when it asks
# for a service there (decision 0284, review finding 3): the router, with the
# reflectors of multicast DNS and of SSDP, on the one port of a switch that is
# not kept apart; a server and two clients each on a port of its own, kept
# apart from the others (the bridge's `isolated` flag, a protected port). One
# client, the asker, asks by multicast DNS and by SSDP; the server answers
# what the router asks it; the other client listens to everything that
# reaches it. Run inside `unshare --map-root-user --net`, which is the router;
# the switch is a bridge beside it, each device a namespace of its own;
# nothing of the host is touched.
#
# "$1" is the reflectors' table, "$2" a directory of the test's own, which the
# test removes, for the pipes and what each device says; "$3" the reflector;
# "$4" and "$5" the asker's question and the server's answer by multicast DNS,
# "$6" and "$7" by SSDP, each in hexadecimal. What is said and where to are
# arguments, never part of a program.
#
# Said, one line each:
#   server: <mdns|ssdp> <source address> <source port> <datagram in hex>
#   asker: <mdns|ssdp> <source address> <datagram in hex> | asker: <...> none
#   other: <mdns|ssdp> <source address> <source port> <datagram in hex>
set -e
P=/usr/sbin
said="$2"
$P/ip link set lo up

# The switch, flooding multicast to every port (no snooping), and the
# router's interface on its uplink port.
$P/ip link add sw type bridge mcast_snooping 0
$P/ip link set sw up
$P/ip link add private type veth peer name up0
$P/ip link set up0 master sw
$P/ip link set up0 up
$P/ip addr add 192.168.10.1/24 dev private
$P/ip link set private up

# Each device a namespace of its own, on a port of the switch kept apart
# from the others' -- made first, and waited for: a link moved too early
# would stay in this one.
pids=""
# Under set -e a kill that fails -- a listener ended already -- would end
# the script with 1: what is stopped at the end is stopped as it can be.
trap 'kill $pids 2>/dev/null || true' EXIT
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
device asker 192.168.10.7
device other 192.168.10.8
device server 192.168.10.20
# The switch's ports were each brought up before their device's end: each
# has its queue, and the switch forwards through it, only once the
# kernel's link watch wrote its state -- the test waits until they
# transmit, so that the one control sent below reaches every device.
echo 'transmitting: up0 pasker pother pserver'; read -r _

# The reflectors, each waited for until it says what it reflects, which it
# does once its sockets are open.
for protocol in mdns ssdp; do
    "$3" "$protocol" "$1" 2>"$said/$protocol.log" &
    pids="$pids $!"
done
for protocol in mdns ssdp; do
    tries=0
    until grep -q 'is reflected into' "$said/$protocol.log"; do
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || {
            echo "the $protocol reflector did not start: $(cat "$said/$protocol.log")"
            exit 1
        }
        sleep 0.1
    done
done

# A device listening on multicast DNS's and SSDP's ports and groups, saying
# every datagram it hears, until the test's asking is done -- and, for the
# server, answering what the router asks it with "$4" and "$5".
LISTEN='
import os, select, socket, sys, time
who, done = sys.argv[1], sys.argv[2]
answers = {"mdns": bytes.fromhex(sys.argv[3]), "ssdp": bytes.fromhex(sys.argv[4])} if len(sys.argv) > 3 else None
def joined(port, group):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton("0.0.0.0"))
    return s
sockets = {joined(5353, "224.0.0.251"): "mdns", joined(1900, "239.255.255.250"): "ssdp"}
print("ready", flush=True)
end = time.monotonic() + 40
while time.monotonic() < end and not os.path.exists(done):
    for s in select.select(list(sockets), [], [], 0.2)[0]:
        data, source = s.recvfrom(9000)
        kind = sockets[s]
        print(who + ":", kind, source[0], source[1], data.hex(), flush=True)
        asked = data[:8] == b"M-SEARCH" if kind == "ssdp" else len(data) > 2 and (data[2] & 0x80) == 0
        if answers and source[0] == "192.168.10.1" and asked and data != b"control":
            s.sendto(answers[kind], source)
'
for who in server other; do
    eval "pid=\$pid_$who"
    if [ "$who" = server ]; then
        nsenter --net=/proc/"$pid"/ns/net python3 -c "$LISTEN" server "$said/done" "$5" "$7" \
            >"$said/$who.said" &
    else
        nsenter --net=/proc/"$pid"/ns/net python3 -c "$LISTEN" other "$said/done" \
            >"$said/$who.said" &
    fi
    pids="$pids $!"
    tries=0
    until grep -q '^ready$' "$said/$who.said" 2>/dev/null; do
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || { echo "$who did not listen"; exit 1; }
        sleep 0.1
    done
done

# The asker: its question by multicast DNS from port 5353 to the group, and
# its search by SSDP to the group, each asked again every half second until
# the router answers it, for at most four seconds.
nsenter --net=/proc/"$pid_asker"/ns/net python3 -c '
import socket, sys, time
def ask(s, data, to, kind):
    s.settimeout(0.5)
    end = time.monotonic() + 4
    while time.monotonic() < end:
        s.sendto(data, to)
        try:
            while True:
                got, source = s.recvfrom(9000)
                if source[0] == "192.168.10.1":
                    print("asker:", kind, source[0], got.hex(), flush=True)
                    return
        except socket.timeout:
            pass
    print("asker:", kind, "none", flush=True)
m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
m.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
m.bind(("0.0.0.0", 5353))
ask(m, bytes.fromhex(sys.argv[1]), ("224.0.0.251", 5353), "mdns")
d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
d.bind(("0.0.0.0", 0))
ask(d, bytes.fromhex(sys.argv[2]), ("239.255.255.250", 1900), "ssdp")
' "$4" "$6"

# The control: "control" from the router to both groups, which every device
# hears -- so that the other client hearing nothing else is no deafness.
python3 -c '
import socket
for group, port in (("224.0.0.251", 5353), ("239.255.255.250", 1900)):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton("192.168.10.1"))
    s.sendto(b"control", (group, port))
'

# A second for anything late to arrive, then the listeners stop, and all
# they heard is said.
sleep 1
touch "$said/done"
# The listeners look for it every fifth of a second.
sleep 0.5
grep -v '^ready$' "$said/server.said" || true
grep -v '^ready$' "$said/other.said" || true
