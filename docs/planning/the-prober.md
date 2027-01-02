# The prober

How a machine atomos built is asked what only a network can answer: whether a
port answers **from** a network, and whether traffic crosses **between** two.
Decided as Q-144 — [the decision](decided.md#q-144--the-prober) — and the first
piece of "unit test your operating system": built and proven in the acceptance
tests first, then reached from `atomos build --test` and `atomos test`.

## What is asked

The daemon in a test image answers every claim it can from inside, and says of
these kinds that they are asked elsewhere (testd.md):

| Kind | Fields | Asked |
| --- | --- | --- |
| `port-open`, `port-closed` | network, port, the network whose address is approached | From inside the network: the machine's own address on the other network, at that port |
| `routes`, `no-route` | from, to; for `routes`, a client of a group to send as; for `no-route`, a port | From inside `from` — or as the client, where one is named — a host on `to`, through the machine |
| `forwards-port` | from, to, port, and a client of a group to send as | From inside `from`, or as the client: a host on `to` at that port, through the machine — what a route narrowed to ports allows |
| `ssh-audited` | network, the network whose address is audited | From inside the network: the daemon's SSH auditor against the machine's SSH server there |
| `answers-for`, `answers-not-for` | network, an address that is not the machine's | From inside the network: the neighbour asked for, as a host on the wire asks |
| `reached-apart` | network, `tcp/<port>` | From inside the network, as a client by way of each hardware address that answers for the machine's own address there: that address, at that port, what is sent acknowledged |

The last has a kind of its own because a route narrowed to 443 is a statement
about a host behind the machine: as `port-open` on the other network's name, as
it was first written, it approached the machine's own address there and asked
its input chain, not its forwarding.

## The prober machine

An image atomos builds, like any other: Debian, with `nmap`,
busybox's DHCP client and `iproute2` from the archive, Pebble —
Let's Encrypt's own test server — and `curl` to ask it which root it issues
under — and the test daemon in a prober's role. What it simulates of the world
is atomos's own, as §7 has every simulator be: the daemon is also the DHCP
server of a network the machine joins and the listener a probe reaches. It has one card for each network the
machine under test declares, on a wire of its own, and at boot moves each card
into a network namespace named after the network — so that every probe leaves
from exactly one network.

On each wire it stands for what the network is:

- **A network the machine runs** (`role: provider`): the prober is a client —
  it takes an address by DHCP from the machine, which is itself asked
  (`services:dhcp/<network>`), and probes from there.
- **A network the machine joins by DHCP**: the prober is its DHCP server in
  that namespace and hands the machine its address, and itself as the way out
  and as whom to ask names, answering them as the world does -- on the public
  network an address nobody counts private, `198.18.0.10` (RFC 2544's range
  for testing networks), as an internet provider hands one, on any other a
  network of its own in `10.0.0.0/8`; where the machine has a static
  address, the prober takes one beside it.
- **The public network**: the prober is everything outside — Let's Encrypt
  included, where a site asks for a certificate every browser trusts
  (the world's ACME server, withdrawn with the sites in F12), and
  the provider the machine keeps its domain with
  ([the world's provider of the domain](../boot/testd.md#the-worlds-provider-of-the-domain)).

What it needs it is handed through QEMU's firmware configuration device, four
files under `opt/de.ts13.atomos/`: the target's claims, its networks and the world
it expects, as the build writes them into a test image ([the networks beside
the claims](../boot/testd.md#the-networks-beside-it)), and the wires — which of the
prober's cards is on which network, by its hardware address, tagged or not.
Each is handed packed by Zstandard and unpacked by the prober, by one function
each (`atomos_test_handed`), and one that does not unpack whole is the
prober's failure, by its name; the world's zone, which the resolvers it starts
serve from a file, it writes unpacked under `/run/atomos-probe`. Linux reads a file of that device a page at a
time, skipping what it read before a port read a byte, so a file of `k` pages
costs `4096 k (k - 1) / 2` reads -- unpacked, the flagship's 195 kB of claims
kept its prober silent for 42 s under a build VM's nested KVM (breakwaits,
2026-12-26). It answers each of the six kinds and reports them under the target's claim ids,
in the daemon's own format, so that the acceptance test reads the target's and
the prober's reports as one.

## How each is answered

- `port-open`/`port-closed` over TCP: `nmap -sT -Pn -p <port>` from the
  namespace; `open` is open, `closed` and `filtered` are not reachable.
- Over UDP, a question in the port's own protocol, because a UDP port that
  says nothing is neither open nor closed to a scanner: DHCP by asking for an
  address — on a network the prober is a client on, the address it took —
  and the rest by `nmap -sU`, which sends a well-known port a question of its
  own protocol, DNS and NTP among them, and counts only an answer as open.
- `routes`/`no-route`: a TCP listener in the `to` namespace, and a connection
  to it from the `from` namespace, through the machine as its gateway — on the
  echo port, or on a port a narrowed route lets through.
- `forwards-port`: the same, at that port — over UDP too, where the listener
  sends every datagram back, because `nmap -sU` counts only an answer as open.
- **As a client of a group**: the prober stands for the client in a namespace
  of its own on the network's wire — a `macvlan` card beside its own, with the
  client's hardware address where the group bound it to one, the client's
  address, and every other network routed through the machine — and crosses
  from there. A `no-route` with a port is the other half: sent from the
  prober's own address, which is in no group, on the port a narrowed entry
  names.
- `ssh-identified`: the daemon itself as `identify-ssh` against the
  machine's SSH server from a network, reading the identification line it
  sends every client and finding Debian's name or a package's revision in
  it (roadmap M18.55).
- `ssh-audited`: the daemon itself as `audit-ssh` against the machine's
  address on that network, from the namespace: it reads the server's
  identification and its offer of algorithms, before any key is agreed, and
  says each that is outside the cut atomos's own server offers; a claim that
  does not hold names
  every finding ([an SSH server, audited](../boot/testd.md#an-ssh-server-audited)).
  It replaced `ssh-audit` (roadmap M4.182), which kept Python, and through
  it the package tooling, in the prober.
- `answers-for`/`answers-not-for`: busybox's `arping` for the address on the
  wire, and for the machine's own address beside it: held when the first reply
  names the hardware address the machine answers for its own with — or, for
  `answers-not-for`, when nothing does. What a WireGuard access beside a wire
  claims: the wire answers for its peers, and for nothing else.
- `reached-apart`: the daemon itself as `reach-apart` in the namespace. It
  asks for the machine's address by busybox's `arping` until its own
  deadline of two seconds -- a question at once and one a second later,
  past a proxy's answer, which waits a random time below its
  `proxy_delay`, 0.8 s by default; a provider whose delay is set past the
  two seconds is heard only by chance, its path asked on some askings and
  not on others, so that the verdict may differ between them -- and takes
  every hardware address that answers: a client takes one answer, Linux
  the first, Windows and macOS the latest, and a provider that answers for
  the machine does so after a random delay, before the machine now and
  then, so each answer is asked in turn, the neighbour pinned to it for
  the while (`nud permanent`) and forgotten after. By way of each, a
  client of its own connects, its acknowledgement of the handshake held
  back (`TCP_QUICKACK` 0) so that the line it sends at once rides the
  handshake's last segment: the machine's kernel has the line, and
  acknowledges it, before any program there can accept the connection,
  whatever that program does with it. A path holds only on proof that the
  line reached the machine: the kernel's count of what the machine
  acknowledged (`tcpi_bytes_acked`), read at the moment the kernel reports
  the line acknowledged (`SOF_TIMESTAMPING_TX_ACK`), at the connection's
  end or after three seconds; or, seen on a packet socket on the
  namespace's card, a segment the machine sent on the connection whose
  acknowledgement number covers the line -- a reset's too, which a stack
  never takes but which says what the machine received. A reset alone is
  no proof -- a provider or a firewall rejects with one -- and nothing by
  the deadline fails. A handshake turned away, by a reset or an ICMP
  error, is refused, and one nobody answered within three seconds -- or an
  address nobody answers for -- silent: the outcomes a breaker that
  rejects or drops the port plants (M3.226). Every path is asked, and the
  claim holds where every path holds; otherwise it is refused or silent
  where every path that did not hold was, and fails where they differ,
  saying what each came to. A provider that answered for the machine would
  carry the client's packets one way and the answers past it, and drop the
  client's bytes after the handshake as invalid -- which a scan, seeing
  the handshake answered, does not tell. A connection whose line went
  after its handshake -- the prober held up past the 200 ms its kernel
  holds an acknowledgement back -- and that earned no proof is asked
  again, three in all. The whole verdict takes 20 s at most, ten below
  what the prober lets it run, and the prober forgets every pin again
  after it, however it ended.

## What is built, and what is not yet

**Built, in the acceptance tests**: a gateway with three networks — one it
joins by DHCP and calls public, one it runs and hands addresses out on, one it
runs without — each on a wire of its own, and the prober on the other end of
all three, booted first; `a_prober_asks_a_gateway_what_only_its_networks_can_answer`.
Every one of the gateway's claims of the six kinds is asked and holds: SSH,
a service's port, DHCP, DNS and the clock answer on the networks they are for
and from no other, the SSH server holds up to the SSH auditor wherever it
answers, the routes cross and nothing else does, the two ports a narrowed
route lets through are forwarded, one over TCP and one over UDP — and the two
routes narrowed to groups let their clients through, an administrator bound
to its hardware to SSH in the DMZ and a camera out to the world, and nobody
else on either network; a fourth network arrives tagged on the private
network's wire, a trunk, and the prober asks it from the VLAN device it
makes there — before it moves the card the wire's untagged network arrives
on into that network's namespace. On the public network the prober is
the world as well: it answers on the addresses of the resolvers the gateway
forwards to — handed as the gateway's world, beside its networks — knowing
what the world says of the names the claims ask — `a.root-servers.net`, and
`rebinding.example`, which it answers with a private address as a rebinding
attack would — so the gateway's own `dns:reaches/`,
`dns:answers_for_the_world` and `dns:refuses_rebinding` are asked against it.
The gateway opens its vault from its hypervisor, and a WireGuard access joins
its private network beside the wire: the prober asks that wire for the peer's
address and is answered by the gateway, and for an address nobody holds and is
answered by nobody — which, asked first, found the gateway's own services
silent on the wire, the kernel having made the network's address local to the
tunnel (fixed in the firewall's check). Four claims that are not true of the
gateway are handed in beside them — SSH from its public network, an SSH audit
on a network SSH does not answer on, a route from the DMZ to the private
network, an answer for an address nobody holds — and the prober has to fail
all four: a checker that answered everything with yes would otherwise pass.

**As a device** (Q-159): for each device whose file the build wrote into the
keys directory, the prober makes its tunnel's interface on the side the
internet is, as the file says -- at the machine's address there rather than
the name it gives, which only the world's DNS could say -- moves it into a
namespace of the device's own, and asks through it whether its handshake with
the machine is made (`wireguard:joined`) and, for a whole tunnel, whether the
world answers (`wireguard:out`). A network of its own that no wire is on is
stood on through such a device's tunnel -- one whose tunnel is whole where
there is one -- so that what is asked from the network is asked as a device
there asks it -- a device's own file handed with `--peer` first; and where
there is neither, through the test's own device's (Q-251), which a test
image alone lets in, at the address the build set aside.

**As the operator** (Q-159): with each key the build made an account, handed
from the keys directory, it logs in over SSH from the first network SSH
answers on, and asks the server who it let in (`ssh:logs_in`). **As a
person**, it logs in as the first of those accounts on a terminal, running no
command, and reads what the login shows before its prompt for the machine's
greeting (`identity:greeting`, roadmap M18.55).

**The daemon's own TLS checker** (Q-249) audits every TLS server the machine
runs -- each site, the keys of its clock, its resolver over TLS -- from the
network a client meets
it on (`tls-audited`, [the checks](../boot/testd.md#a-tls-server-audited)):
a handful of handshakes, well under a second a server, where `testssl.sh`
took about forty seconds a site.

**A network the machine dials by PPPoE** has a provider in front of it,
[`atomos-provider-simulator`](../../crates/atomos-provider-simulator/src/lib.rs), which `atomos test`
runs on the host (Q-157): the image's card is on the provider's wire, and the
prober's on the provider's other side, as the world beyond it — at the
addresses [the specification](../boot/testd.md#a-network-dialed-by-pppoe)
gives.

## Where it runs

First in the acceptance tests, beside the router test: the router, its client,
and the prober on every wire. [`atomos test <image>`](../../manual/src/concepts/how-a-machine-is-tested.md)
boots it against any image, built here or elsewhere, and `atomos build --test`
against the image it built (Q-185) — QEMU and the firmware taking an exception
of their own under §15 (the ninth), for these two commands alone. Both start
it as they start the image: from the image made from it for a test.
