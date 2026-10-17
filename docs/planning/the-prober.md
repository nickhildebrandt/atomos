# The prober

How a machine atomos built is asked what only a network can answer: whether a
port answers **from** a network, and whether traffic crosses **between** two.
Decided as Q-144 — [the decision](decided.md#q-144--the-prober) — and the first
piece of "unit test your operating system": built and proven in the acceptance
tests first, then reached from `atomos build --test` and `atomos test`.

## What is asked

The daemon in a test image answers every claim it can from inside, and says of
four kinds that they are asked elsewhere (testd.md):

| Kind | Fields | Asked |
| --- | --- | --- |
| `port-open`, `port-closed` | network, port, the network whose address is approached | From inside the network: the machine's own address on the other network, at that port |
| `routes`, `no-route` | from, to | From inside `from`: a host on `to`, through the machine |
| `forwards-port` | from, to, port | From inside `from`: a host on `to` at that port, through the machine — what a route narrowed to ports allows |

The last has a kind of its own because a route narrowed to 443 is a statement
about a host behind the machine: as `port-open` on the other network's name, as
it was first written, it approached the machine's own address there and asked
its input chain, not its forwarding.

## The prober machine

An image atomos builds, like any other: Debian, with `nmap`, `ssh-audit`,
`testssl.sh`, `dnsmasq` and `iproute2` from the archive, and the test daemon in
a prober's role (`atomos-testd --probe`). It has one card for each network the
machine under test declares, on a wire of its own, and at boot moves each card
into a network namespace named after the network — so that every probe leaves
from exactly one network.

On each wire it stands for what the network is:

- **A network the machine runs** (`role: provider`): the prober is a client —
  it takes an address by DHCP from the machine, which is itself asked
  (`services:dhcp/<network>`), and probes from there.
- **A network the machine joins by DHCP**: the prober runs `dnsmasq` in that
  namespace and hands the machine its address; a static one, it takes the next
  address beside it.
- **The public network**: the prober is everything outside.

What it needs it is handed through QEMU's firmware configuration device, three
files under `opt/org.atomos/`: the target's claims and its networks, as the
build writes them into a test image ([the networks beside the
claims](../boot/testd.md#the-networks-beside-it)), and the wires — which of the
prober's cards is on which network, by its hardware address, tagged or not. It
answers each of the five kinds and reports them under the target's claim ids,
in the daemon's own format, so that the acceptance test reads the target's and
the prober's reports as one.

## How each is answered

- `port-open`/`port-closed` over TCP: `nmap -sT -Pn -p <port>` from the
  namespace; `open` is open, `closed` and `filtered` are not reachable.
- Over UDP: the protocol's own question where there is one — DHCP, DNS and NTP
  are what atomos serves over UDP — because a UDP port that says nothing is
  neither open nor closed to a scanner.
- `routes`/`no-route`: a TCP listener in the `to` namespace, and a connection
  to it from the `from` namespace, through the machine as its gateway.
- `forwards-port`: the same, at that port.

## Where it runs

First in the acceptance tests, beside the router test: the router, its client,
and the prober on every wire. Then `atomos build --test` boots the prober
against the image it built, and `atomos test <image>` against any image —
QEMU and the firmware taking an exception of their own under §15, for these
two commands alone.
