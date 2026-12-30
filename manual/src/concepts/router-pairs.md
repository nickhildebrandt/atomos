---
type: explanation
area: networking
---

# Router pairs

A router pair is two routers that act as one on the networks they serve.
One of them answers the clients; the other keeps a copy of everything the
clients need and takes over when the first one fails. A client sees the
same router address, the same resolver and the same clock before and after,
and keeps its IP address. This page explains the protocols a pair rests
on, how the two routers decide which of them serves, how they keep each
other's leases and prove who they are to each other, and what a pair cannot
do. atomos checks a pair today and builds it once its own VRRP engine
is there (below).

## One entry, two machines

You declare a pair in the project file as one machine with
`instances: pair`. atomos reads it as two machines, named after the pair
with `-a` and `-b` after the name: a pair called `gw` is the machines `gw-a`
and `gw-b`. Both are built from the pair's one machine file, `gw.atomos.yaml`,
and each gets its own image, its own vault and its own addresses. Every rule
of a single machine holds for each of them. Everything else names the pair
by its name: an administrator's right for `gw` holds on both members, and no
right names `gw-a` or `gw-b`. The project's `plane` is the exception: the
Management Plane runs on one member alone, so `plane: gw-a` names it by
its own name, and the other member is a consumer of the plane that starts
none of it ([the atomos Management
Plane](the-management-plane.md#on-a-router-pair)). Neither member's name
may be the name of another machine or of a network.

On every network the pair provides, the router address the project gives
the network -- the one you write, or the first address of its range -- is
the pair's *virtual address*. Clients are told it is their router, their
resolver and their clock. Each member also has an address of its own on the
network, derived from its name the way any machine's is; the two members
reach each other at those addresses. So a pair provides only networks that
have a range of addresses. The virtual address is the pair's: it lies
outside the range the network hands out, and no other machine may use it.

## VRRP decides who holds the address

The state machine of the Virtual Router Redundancy Protocol, VRRP, version 3
(RFC 9568), decides which member holds the virtual address. The two members
tell each other every second whether they hold it, and with which priority.
When the member that does not hold it has heard nothing from its partner for
three intervals and a short delay that depends on its priority, it takes
the address: it adds it to its own interface and announces it on the
network with a gratuitous ARP, so that switches and clients send to it from
then on. With the usual one-second interval, that takes between three and
four seconds. A member that stops says so, and its partner takes over in
under a second.

{{#diagram a-router-pair}}

In atomos, VRRP is part of its own network subsystem: the state machine is
built, and what carries the members' word to each other is not yet. Until
it is, and until the DHCP failover below follows
which member holds the address, atomos does not build a pair: `atomos
validate` and `atomos build` refuse each member at `machines.instances` and
name the two roadmap rows, M21.11 for the engine and M5.5 for the DHCP
failover that follows it. The second is needed because two members that
start without reaching each other both hand out addresses (below). atomos reads and
checks the pair all the same, and `atomos validate gw` checks both members
of the pair `gw`. A router you build now is `instances: one`.

What a pair asks of the engine:

- **The partner alone.** VRRP normally sends its advertisements to a
  multicast group that every host on the network hears, and VRRP 3 has no
  authentication, so any host could forge one: keep a dead member alive,
  or take the address. A pair sends no advertisement on the network at
  all. Its members tell each other only through encrypted tunnels between
  the two, one over the network and one over a cable of their own, and a
  member believes nothing else.
- **Both ways.** A member takes over only once its partner is silent on
  both tunnels. A member that loses one of the two still hears its partner
  on the other.
- **Back, but not at once.** A member that comes back, or whose network
  cable comes back, waits ten seconds before it takes the address back, so
  that a cable that keeps dropping out moves the address once and not at
  every drop.
- **All networks together.** A member holds all of the pair's virtual
  addresses or none. A client is never sent to one member on one network
  and answered by the other on another.

## Kea's failover decides who answers DHCP

Moving the address is not enough. A client that renews its lease from the
member that took over has to be given the same IP address, and a new client
must not get an address the other member gave out a minute earlier. So the
two members' DHCP servers share their leases.

The DHCP server is ISC's Kea, and Kea has a failover of its own: its High
Availability hook. atomos runs it in *hot standby*. Member `a` is the
primary and answers every client. Member `b` is the standby: the primary
sends it every lease it hands out, as it hands it out, and the standby
answers no client while the primary is alive. Nothing else runs between the
two members: no database, no cluster and no other machine.

The standby has to tell a dead primary from a broken connection to a live
one. If it took over whenever the connection broke, both members would hand
out addresses from the same pool at once -- a *split brain*, in which two
clients can get the same address. So the standby waits for two signs:

1. The primary has not answered its heartbeat, sent every two seconds, for
   ten seconds.
2. More than one client has asked for an address for longer than thirty
   seconds without an answer. Each DHCP request carries the number of
   seconds the client has been asking, so the standby can count clients
   the primary did not serve.

When the connection breaks and the primary is alive, the primary notices
too. It holds its answers back for about eleven seconds and then serves on
its own. Its clients get their answers well before the standby has counted
thirty seconds, so the standby never takes over. When the primary is dead,
nobody answers, and the standby takes over once two clients have waited:
atomos measured between 34.5 and 38 seconds from the failure to the first
answer.

## How the members trust each other

The two DHCP servers talk over HTTPS on port 8001, on each network where
the pair hands out addresses, and each proves who it is to the other with a
certificate: *mutual TLS*. A server without a certificate is refused when
the connection is set up. The firewall lets only the partner's address
reach the port, at most 120 new connections a minute with a burst of 30:
while one member's DHCP server is down, the other tries again every two
seconds, and the limit leaves room for that and for the connections both
open once it is back.

Kea accepts any certificate that chains to the certificate authority it is
told to trust, whatever name the certificate holds. If that authority were
the project's own, any server certificate in the project -- a web server's,
say -- would be accepted as a member of the pair. So each pair has a
certificate authority of its own, which exists for that pair alone. atomos
keeps its key in the project's vault and puts it in both members' vaults
and no one else's. Today `atomos key rotate pair-authority` makes it; once
a pair can be built, a build makes it where the vault lacks it. Until then
`atomos lock` and every build refuse a pair before they make anything for
it. At every start, each member's keyring issues the member a new
certificate from it, for the member's own name, with a new key, and gives
Kea that certificate and the pair's authority as the only one to trust.

The listener answers only the failover's own commands. A request to read
Kea's configuration is refused, even with a valid certificate. But a third
machine holding a certificate of the pair's authority could still send the
failover's own commands, because Kea checks no name. The firewall rule that
admits the partner's address alone is what keeps such a machine out: atomos
measured that a third address never even reached the TLS handshake.

**If a member is compromised**, whoever controls it holds the pair
authority's key, because each member's keyring issues its certificate from
it at every start. Kea checks no revocation list, so a certificate cannot
be withdrawn. The remedy is a new authority, `atomos key rotate
pair-authority --of gw` for a pair called `gw`, and both members built
again with it. Until then, the firewall's rule for the partner's address is
the defence.

## When a member has no certificate

A router's DHCP must not wait for its vault. So each member's keyring keeps
the member's certificate, key and authority in the device vault
each time it issues them. If it cannot issue new ones at a start -- the
vault lacks the pair's authority, say -- it gives the kept ones and reports
this as critical in the journal. It tries again at every look of its
expiry watch, and once it can issue, it keeps the new certificate and
restarts the member's DHCP server to use it.

The DHCP server does not require the keyring to be running. If the keyring
gives nothing at all, the server is started with empty credentials and
decides for itself:

- The primary serves the network **alone**, as a DHCP server of no pair,
  and says so in the journal.
- The standby serves **nothing**, says so and stops, and is started again
  until it is given its certificate.

If both served alone, both would hand out addresses from one pool. With the
primary alone, every client is still served, and the pair reports that it
is not in hot standby. This keeps a router's DHCP running when its vault or
keyring fails, but it needs a vault that opens at boot: the device vault
is opened with a key that comes from the vault. A vault that does not open
still stops the machine today; that is planned to change for every machine
that serves networks.

## How a pair reports trouble

Each member checks two things on every network where the pair hands out
addresses, as claims that the machine's tests ask:

- `dhcp:failover/<network>`: the last state the DHCP server reached since
  boot is hot standby. A partner that is down, a lost connection or a
  member serving alone makes this claim fail.
- `dhcp:failover/<network>/handshakes`: no TLS handshake has been refused
  on the failover's port since boot. A refused handshake means a
  certificate that is not the pair's reached the port.

Both are the pair's alarm. How loudly it is raised follows the risk
analysis; wiring it into monitoring is planned.

## Nothing else to depend on

A router keeps forwarding, handing out addresses, answering names, serving
the time and filtering packets when every other machine of the project is
down. It needs no database, no Kubernetes and no management service for
its work. What it fetches from elsewhere -- threat feeds and new versions
-- fails open: a router that cannot fetch keeps running with what it has.

## What a pair cannot do

- **A quiet network waits.** The standby counts only clients that ask. If
  the primary dies and only one new client asks, the standby does not serve
  it until a second client asks. On a network where nobody asks, nothing is
  lost by waiting.
- **Some clients are never counted.** The standby knows how long a client
  has been asking only from the number of seconds the client puts in its
  request. A client that always puts zero there, as some small embedded
  devices do, never counts as unanswered. On a network of only such clients
  the standby never takes over. atomos has not measured such a client.
- **A member that never reaches its partner** serves on its own, because
  Kea does not count unanswered clients before it has reached its partner
  once. This happens when the connection between the members is broken
  when they start -- a switch that comes up after the routers, for
  example -- and also when a partner's certificate is not the pair's: the
  two never trust each other, and a member serves the pool on its own
  after eight to twelve seconds. Where both do, and the network is split
  between them as well, two clients can get the same address: atomos
  measured exactly that. When the members reach each other again, they
  agree on one server within seconds, and the newer lease of the address
  wins. The client that lost it learns this only when it next asks, at
  the latest when it renews, halfway through its twelve-hour lease: up
  to six hours of two clients on one address. Kea has a hook that checks
  an address is free before handing it out, but Debian's Kea does not
  include it. Letting the failover follow VRRP, planned before a pair can
  be built, removes the case of a broken connection between two routers
  on one network. It cannot remove a network split between the two
  routers, because then VRRP cannot reach the partner either.
- **Clocks.** Kea stops its failover when the members' clocks differ by
  more than a minute. Each member keeps its clock over NTS, so this happens
  only when time keeping itself has failed, and the failed claim says so.
- **No pair is built yet.** atomos refuses a pair where it would build
  one until its own VRRP engine holds the pair's addresses and the DHCP
  failover follows it.
- **What only one machine can hold** is not yet supported on a pair: a PPPoE
  uplink, a WireGuard access, a dynamic DNS name, the end of a link between
  sites and a test that names the pair. atomos refuses each of them on a
  pair until the active member can carry it.
- **Kea 2.6** is the version Debian 13 ships. ISC's own support for it
  ended in June 2026; Debian keeps maintaining the version it ships.

## Related

- [XDP before the network stack](xdp-before-the-stack.md)
- [Trust and keys](trust-and-keys.md)
- [Closed by default](closed-by-default.md)
- [Expectations and claims](expectations-and-claims.md)
