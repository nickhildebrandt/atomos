# 0284 -- mDNS and SSDP reflected one way, along what the firewall allows: `atomos-reflect`

**Date:** 2026-12-22 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed 2026-12-22 by the reflect
block (roadmap M5.68), for the coordinator's review; amended
2026-12-22 after its review (the coordinator's rulings on findings 1-3:
names claimed, records tied to their sender, questions within a network
by unicast) · **Amends:** decision
[0085](0085-atomos-as-a-switch.md)'s "SSDP and UPnP are not relayed" (for
SSDP; UPnP's Internet Gateway Device stays never relayed), as Q-492 already
did · **Paragraphs:** §4, §5, §5d rules 4, 11 and 17, §7, §12, §12b

## Context

Multicast DNS (RFC 6762, with DNS-SD, RFC 6763) and SSDP (UPnP Device
Architecture 2.0) are how printers, scanners, media servers and casting
devices are found. Both are link-local multicast: a router forwards
neither, so a device in `printers` is never found from `office`.

Q-492 (the owner, 2026-12-16) made `isolation: clients` every network's
default (roadmap M5.67): within a network, a client's multicast reaches the
router and no other client. Without a reflector, that flip ends discovery
on every network, even where the firewall lets a client reach the device.
Q-492 decided the remedy in the same answer: "mDNS and SSDP are reflected
one way along the firewall's routes, within a network too, rate-limited,
by a program in Rust, so a device sees a media server only where it may
reach it". Q-497 (one responsibility per service) and the daemon
responsibilities research (§8.2 #3) took it out of `atomos-node`, which the
earlier plan (M5.47) had named. The design is the network-isolation
research's section 5 (N6).

The established reflectors are bidirectional and blind to reachability:
Avahi's `enable-reflector` copies every packet between every interface
(Q-574: no Avahi in an image), OpenWrt's `umdns` filters by service name.
Neither can say "a client sees what it may reach, and nothing else".

## Decision

**What is reflected.** The build computes, for each pair of an announcing
network S and a listening network T the machine provides, what T's clients
may reach of S (`atomos_config::reflection::pairs`): a route from T to S,
narrowed by its `ports` as the firewall's forward chain reads them
(`atomos_config::openings::carried`, the one reading of a route's ports);
within an isolated network, the openings of the
project's machines on it that its clients reach through the router
(`atomos_config::openings::hairpins`, M5.67), never one narrowed to a
single source. Only networks the machine provides, with a wire, the
internet not behind them, take part; a pair is one way by construction.
The table, `/usr/lib/atomos/reflect/table.json` on the verified root, is
written by the build's `reflect` module with the reflector's own type, and
the module installs nothing where no pair exists.

**Multicast DNS** (`atomos-reflect@mdns.service`): what S's responders
announce is filtered record by record for each T -- an SRV kept where its
target's address and its port of the service's transport are allowed;
TXT, PTR, NSEC, enumeration and reverse pointers only where they belong to
a kept instance or target; an A record only for a kept target and an
address T reaches; no AAAA (Q-570) and no other type. **Each record is
its sender's**: a reach of one host -- a machine's opening, all a network
that keeps its clients apart lets its clients reach -- admits only what
that host says of itself, its records and their goodbyes, never another
device's speaking for it; a target's address is what the SRV's own sender
said of it, and TXT, PTR and address records follow only an instance or
target their own sender's SRV made. A sender's address on a link can be
forged: the isolation of the port it is on prevents that, not the
reflector. TTLs and the cache-flush bit are kept (RFC 6762 sections 10,
10.2) -- **but a name a responder on T has claimed is never passed into T
from another network**: probes are not passed, so section 9's conflict
resolution never runs across the reflector, and a flushed record from S
would otherwise take over T's own names. A name is claimed by a unique
record of a response heard on T, or by a probe's authority record, for
that record's TTL; at most 1,024 names of one network are remembered, and
while one more finds no room nothing is passed into T from elsewhere, so
the table of claims can neither be filled to let a name through nor go
stale. A goodbye passes where its record did and from the sender that said
it -- of a shared record, once none of its senders still says it; and as
the reflector stops for good it says goodbye
to all it passed, so a record a changed table no longer allows is gone at
once -- not as it starts again for a card, with the same table, which
passes the same records anew. An NSEC's next name, which multicast DNS
compresses (RFC 6762 section 18.14), is read out whole by atomos-dns, so
that what is re-sent holds no pointer into a message it is no longer in.
Questions heard on T go to each S as plain queries: the unicast-response
bit cleared, no known answer, never a probe. A legacy query (RFC 6762
section 6.7) -- the one the scan service of atomos asks -- is answered by
unicast with its id and questions, TTLs of at most 10 s and no cache-flush
bit, from what is kept for it. **Within a network** that keeps its clients
apart, a question is never multicast back into it, where every other
client would hear what was asked: it goes by unicast to each host the
pair reaches, from the machine's own address with the unicast-response
bit set (section 5.4), and what is kept of the hosts' answers, which come
back to that address, goes by unicast to the asker alone -- a legacy one
as section 6.7 asks, another as a unicast response (section 6) -- and is
remembered nowhere, so that no goodbye says it to the others either.

**SSDP** (`atomos-reflect@ssdp.service`): a `NOTIFY` is passed into T where
its `LOCATION`'s address and TCP port are allowed -- by a reach of one
host only where the host itself sent it -- a `byebye` where its
announcement was and from the same sender; an `M-SEARCH` heard on T is
re-sent into S from the router's search port (61900, above Linux's
ephemeral range), and the unicast answers are relayed to the asker where
their `LOCATION` is allowed and, for a reach of one host, the host
answered itself. Within a network that keeps its clients apart, a search
is not multicast back into it: it is asked of each host its pair reaches
by unicast (UDA 2.0 section 1.3.2), from the search port, and their
answers go to the asker alone. Any message naming a part of an Internet Gateway Device
(IGD 1 and 2: the gateway, WAN devices, WAN IP and PPP connections, the
WAN link configurations, layer-3 forwarding, the IPv6 firewall control) is
never passed, in either direction, nor any later message of a device that
named one (by the UUID of its `USN`, on its network); a root device's or a
UUID's message, which names no type, passes only for a device whose type
was heard and is no gateway's, so that what is not known never passes for
no gateway.

**Placement and privileges.** One crate, one binary, two instances, each
a user of the moment (`DynamicUser`) with no capability, `NoNewPrivileges`
and the unit baseline, and sockets of IPv4 and local ones alone (the unit
builder's IPv4-only network, Q-570). Each network has its own socket, bound to its card
with `SO_BINDTODEVICE` (unprivileged since Linux 5.7; the call added to
`atomos-syscall`, decision 0125) and to its group's address, so that what
arrived by that card alone is heard, nothing sent to the router's own
address is -- but, on a network with a pair within it, the hosts' answers
to the questions asked of them, on a multicast DNS socket of its own bound
to that address -- and what it sends leaves by the card -- its multicast from
the machine's own address on that network, named with `IP_MULTICAST_IF`,
never one the kernel would pick for a group (another card's, or a router
pair's virtual address). Its multicast does not
loop back; it ignores its own addresses and anything from beyond the link.
Budgets: 20 packets a second, burst 50, per sender; 500 a second per
network, a packet from a reflector's address or from no client of the link
refused before it spends either; records, names, devices, searches and
legacy queries remembered within fixed bounds -- the records and
announcements passed every pair's together, each record at most a
datagram and each SSDP name at most 512 bytes -- so that memory stays
within the unit's limit however many pairs the table has. The unit refuses
`@privileged` system calls beside the baseline's filter (research section
5.2). A card that appears, vanishes or is renumbered ends the
program with 75, and systemd starts it anew.

## Consequences

- Isolation by default (M5.67) keeps discovery where reachability exists,
  and only there: a printer reachable on 631 is found; its SSH is not
  announced.
- What the firewall allows and what is announced can no longer drift: a
  route's ports are read once (`openings::carried`), a machine's openings
  on an isolated network once (`openings::hairpins`), and the forward
  chain, the hairpins and the pairs take them from there.
- `atomos-reflect` links atomos-dns through `atomos-mdns`'s reader, the one
  codec (decision 0271); it is fuzzed at its inputs: the table, an SSDP
  message, an mDNS datagram through the filter, and SSDP datagrams through
  the filter.
- IPv6 (`ff02::fb`, `ff02::c`) is not reflected: atomos serves IPv4 alone
  (Q-570).
- On a router pair (decision 0128) both members reflect. Each table names
  the pair's virtual address and the partner's own on every network, and
  what is heard from them is a reflector's and never passed again, so the
  two never hand one announcement back and forth; a listener hears a
  device's announcement once from each member, which multicast DNS's
  duplicate suppression (RFC 6762 section 7.4) and SSDP's unique names
  absorb. One reflector, the master's, comes with the pair's takeover
  (roadmap M5.5, M21.11).
- What the router sends in the clear grows by the link's discovery, which
  has no encrypted form. The traffic claim every image with a network makes
  (`traffic:encrypted`, `atomos test`) exempts it -- by the coordinator's
  reading of 2026-12-22 of Q-492, set beside the owner's own line in
  decided.md ("Exempt by protocol: DHCP, DNS (DNSSEC), NTP (NTS)."), which
  stays as he wrote it: multicast DNS's port 5353, SSDP's 1900 and the
  reflector's search port, only toward the protocol's group or a peer on a
  link the machine provides; toward anywhere else they are judged like any
  datagram. The gateway's QEMU run found it: the reflector's searches and
  their answers were judged plaintext.
- Within a network, discovery is the hosts': a client sees what the
  machines of the project on its network announce of themselves, and
  nothing another client announces, asks or is answered.

## Alternatives

- **Avahi's reflector**, or `umdns`: bidirectional, and judging by service
  name, not by what a client may reach; Avahi is excluded (Q-574).
- **In `atomos-node`**: one process that parses multicast from every client
  network beside the fleet agent; refused by Q-497 and the daemon
  responsibilities research.
- **The table from `routes[]` as written**: the allowance set the firewall
  derives is the input instead, so that a change in how routes are written
  (the owner's open question on routes by traffic class) changes the input
  and not the reflector.
