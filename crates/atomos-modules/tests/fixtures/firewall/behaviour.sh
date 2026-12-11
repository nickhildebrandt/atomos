# SPDX-License-Identifier: Apache-2.0
#
# What a packet meets: UDP questions to the resolver and an echo, from a
# client on the network the machine serves, through the ruleset in "$1".
# Run inside `unshare --map-root-user --net`: a veth pair, its client end in
# a namespace of its own, nothing of the host touched.
#
# With "$2" = expiring, the ruleset's set of senders accepted is full of
# somebody else for two seconds: the first question is refused, and one
# asked after the set's entry expired is answered.
set -e
P=/usr/sbin
$P/ip link set lo up
$P/ip link add private type veth peer name client
unshare --net sleep 30 &
pid=$!
sleep 0.5
$P/ip link set client netns "$pid"
$P/ip addr add 192.168.10.1/24 dev private
$P/ip link set private up
nsenter --net=/proc/"$pid"/ns/net sh -c "$P/ip link set lo up; $P/ip addr add 192.168.10.7/24 dev client; $P/ip link set client up"
$P/nft -f "$1"

# One question to udp/53, and whether it was answered.
ask() {
    python3 -c "
import socket
r=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); r.bind(('192.168.10.1',53)); r.settimeout(3)
try:
    d,a=r.recvfrom(10); r.sendto(b'answer',a)
except OSError:
    pass
" &
    listener=$!
    sleep 0.3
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
    sleep 3
    ask expired
else
    ask first
    if nsenter --net=/proc/"$pid"/ns/net ping -c1 -W2 192.168.10.1 >/dev/null; then
        echo "echo: answered"
    else
        echo "echo: no answer"
    fi
fi
kill "$pid"
