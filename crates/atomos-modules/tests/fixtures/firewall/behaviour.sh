# SPDX-License-Identifier: Apache-2.0
#
# What a packet meets: UDP questions to the resolver and an echo, from a
# client on the network the machine serves, through the ruleset in "$1".
# Run inside `unshare --map-root-user --net`: a veth pair, its client end in
# a namespace of its own, nothing of the host touched. "$3" is a directory
# of the test's own, which the test removes, for the pipes the steps say
# they are ready through.
#
# With "$2" = expiring, the ruleset's set of senders accepted is full of
# somebody else for four seconds: the first question is refused, and one
# asked after the set's entry expired is answered.
set -e
P=/usr/sbin
$P/ip link set lo up
$P/ip link add private type veth peer name client
# Each step waits for what the one before it says it has done, never for a
# guess at how long that takes: the client's namespace first, which a link
# moved too early would miss, staying in this one.
said="$3"
mkfifo "$said/apart" "$said/bound"
unshare --net sh -c 'echo apart; exec sleep 30' >"$said/apart" &
pid=$!
# The client's namespace ends with the script, however it ends: its sleep
# holds the script's standard error, which the test reads to its end.
trap 'kill "$pid" 2>/dev/null' EXIT
trap 'exit 1' TERM INT HUP
read -r apart <"$said/apart" || apart=""
[ "$apart" = apart ] || { echo "the client's namespace could not be made"; exit 1; }
$P/ip link set client netns "$pid"
$P/ip addr add 192.168.10.1/24 dev private
$P/ip link set private up
nsenter --net=/proc/"$pid"/ns/net sh -c "$P/ip link set lo up; $P/ip addr add 192.168.10.7/24 dev client; $P/ip link set client up"
$P/nft -f "$1"

# One question to udp/53, and whether it was answered. Asked once the
# listener says it is bound: a question that arrives first meets no socket,
# and the client -- its socket unconnected, so the kernel hands it no ICMP
# error -- says "no answer timed out", the same as a refusal by the ruleset
# (stage 3, 2026-12-14 and 2026-12-17, after a fixed wait of 0.3 s).
ask() {
    python3 -c "
import socket
r=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); r.bind(('192.168.10.1',53)); r.settimeout(3)
print('bound', flush=True)
try:
    d,a=r.recvfrom(10); r.sendto(b'answer',a)
except OSError:
    pass
" >"$said/bound" &
    listener=$!
    read -r bound <"$said/bound" || bound=""
    if [ "$bound" != bound ]; then
        echo "$1 udp/53: the listener could not bind"
        wait "$listener" || true
        return
    fi
    nsenter --net=/proc/"$pid"/ns/net python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'q',('192.168.10.1',53))
try: print('$1 udp/53:', s.recv(10))
except OSError as e: print('$1 udp/53: no answer', e)
"
    wait "$listener" || true
}

if [ "$2" = expiring ]; then
    ask full
    sleep 5
    ask expired
else
    ask first
    if nsenter --net=/proc/"$pid"/ns/net ping -c1 -W2 192.168.10.1 >/dev/null; then
        echo "echo: answered"
    else
        echo "echo: no answer"
    fi
fi
