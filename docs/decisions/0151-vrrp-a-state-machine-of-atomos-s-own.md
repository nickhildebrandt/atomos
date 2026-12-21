# 0151 -- VRRP is a state machine of atomos's own, with Q-378's two ways

**Date:** 2026-12-20 · **Status:** proposed (roadmap M21.11, within the
owner's decision of 2026-12-18 that atomos speaks VRRP itself and
keepalived is not used, Q-378's two ways and the refusal of the router pair
in [decision 0128](0128-a-router-pair-shares-its-leases-through-kea.md))
· **Paragraphs:** §3, §5, §7 · atomos-coordination
`research/atomos-network-manager.md` sections 4.4, 4.14, 4.16 item 5, 7.1
and 11.1 row 21.11, and `research/pppoe-experience.md` section 4.3 ·
**Measured:** [measurement 0139](../measurements/0139-vrrp-on-the-wire-and-against-keepalived.md)
· **Open:** [Q-553](../QUESTIONS.md#settled)

## Context

A router pair (Q-378, decision 0128) hands its clients one virtual address
per network it provides -- their router, resolver and clock --, held by one
member at a time. The owner decided on 2026-12-18 that the atomos Network
Manager speaks VRRP version 3 itself: keepalived would be a second writer of
addresses on links the reconciler owns, parse what anyone on the link sends
as root with `CAP_NET_ADMIN`, and steer the PPPoE dial and the tunnel from
outside (research section 4.16, item 5). VRRP 3 (RFC 9568) carries no
cryptography at all, so the owner's rule for protocol code makes it atomos's
own Rust.

Q-378 asks more of the pair than RFC 9568 gives: the members check each
other over two ways, the LAN and a link of their own, and one takes over
only once both show its partner gone. Plain VRRP takes over as soon as the
active router's advertisements stop on its one link -- a pair whose LAN port
of the backup's switch fails would then have two active members.

What the row stands on is partly not built: the engines that hear a link
(M21.6), the safe packet socket's address (M21.7), the PPPoE client
(M21.9, in a parallel block), the tunnels (M21.10), the firewall's writer
and the XDP program's attach (M21.19, M21.20), and the pair's own link in
the configuration (M5.5). What is built here is what all of those will run.

## Decision

1. **One crate, `atomos-vrrp`, that decides and does nothing.** The
   advertisement and the IPv4 packet around it (`advertisement`, `packet`),
   a member's virtual routers as one state machine (`router`), the virtual
   MAC address and the gratuitous ARP (`arp`). No socket, no clock, no
   address written: whoever runs it hands it what a link heard and the time
   on the boot clock, and does what it answers -- an advertisement to send,
   the state it is now in, the addresses to announce, a packet not taken
   and why. It depends on nothing of this project (§5).
2. **IPv4 alone, read strictly.** atomos's networks are IPv4 inside (the
   owner, 2026-12-15). The reader takes what RFC 9568's receiver may
   (section 7.1): an IPv4 header whose checksum holds, not a fragment,
   protocol 112, a time to live of exactly 255, VRRP's group 224.0.0.18,
   a source a member can have; version 3, an advertisement, a virtual
   router's id and an interval not nought, at least one address, the
   length exactly the header's and the addresses' it counts, and the
   checksum over the message and the IPv4 pseudo-header with protocol 112
   (section 5.2.8) -- held to Wireshark's dissector and to keepalived,
   which compute it the same. The reserved bits are ignored.
3. **RFC 9568's state machine, every group of a member moving together.**
   Initialise (the RFC's Initialize), Backup and Active as section 6.4
   writes them, the skew and the down interval of section 6.1 to the
   microsecond, a priority of nought followed after the skew alone, with
   the departures the deviations below give reasons for: the interval is
   configured and not learned, a tie is broken by the configured
   priorities, a nought is answered for its group alone and once a skew,
   and preemption waits a delay where handing over does not. Preemption is
   always on, the RFC's default: an ineligible member hands over by it at
   once -- its partner takes over after its skew --, and a returning
   primary takes its place back once it has been eligible for its
   preemption delay, ten intervals by default.
   The virtual addresses accept what is sent to them (`Accept_Mode`): the
   pair's resolver and clock answer on them (decision 0128). Every group of
   a member is in its one state -- keepalived's synchronisation group --,
   so that a pair's clients are served every network's address by one
   member.
4. **Q-378's two ways, and whom to believe.** Where the members have a
   link of their own, the active member advertises every group there as
   well, the same advertisement as on the group's link. That link -- a
   cable between the two, no other host on it -- is the one way no stranger
   is on; a shared link is anybody's, and VRRP 3 authenticates nothing. The
   router believes each as far as that goes, for liveness and for the
   active role alike (the security review of 2026-12-21):
   - *Liveness.* While the link of their own has carrier, only what is
     heard there keeps the partner alive: a backup takes over once its
     partner has been silent there for its down interval, whatever a shared
     link carries. Without carrier there -- or with no such link -- the
     shared links decide, and the partner is alive while it is heard on any
     of them with carrier, so that a link of their own cut while the
     partner lives is no split brain. What is heard on a shared link is kept
     meanwhile, so that the link of their own lost finds each way's wait as
     it stands. A backup none of whose groups' links has carrier takes over
     nothing: it could serve nothing, and the PPPoE dial's PADT would cut a
     partner that serves well. A link that comes back is given the whole
     down interval to hear the partner on.
   - *The active role.* An active member steps down at once for a higher
     priority heard on the link of their own. Heard on a shared link while
     the link of their own has carrier, it is said
     (`Discard::Unconfirmed`) and never acted on. Heard on a shared link
     alone -- the link of their own without carrier, or none configured --
     it moves the active member only once heard over three advertisement
     intervals (`CHALLENGE`; the threshold half an interval short of
     them, between two advertisements), none more than two intervals
     after the one before.
   - *What the partner says of itself* on the link of their own -- that it
     leaves, or that its priority is lower -- counts for every way; on a
     shared link, for that way alone.
5. **A partner is believed only as itself.** An advertisement is taken
   only from a peer's own address on the link it arrived on, for a group
   that link carries, with exactly the group's addresses (RFC 9568's
   "MAY verify", taken), with the peer's own priority, the ineligible one
   or nought, and with the members' configured interval. Everything else is
   discarded and said with its reason: a stranger, the member's own
   address, another group, other addresses, a priority the peer never
   advertises, another interval.
6. **Eligibility.** A member whose group's link has no carrier, or whose
   health adapter says it failed (the cluster entry's server not ready),
   advertises priority 1 in place of its own; an eligible partner then
   preempts it. A member's own priority is therefore 2 to 254 -- the plan's
   reader refuses 1 now, naming this decision -- and one for all its groups,
   as its preemption delay is, whose ids are once among them, since the link
   of their own carries them all; two members never share one. A virtual
   address is held by one group, once, and is no member's own on its link:
   the router's configuration and the plan's reader refuse each. Where both members are ineligible
   the active one keeps serving, as well as it can, rather than none, and
   where both are active the one of the higher configured priority does.
   Its groups move together, so with crossed failures -- each member
   without carrier on another group's link -- the active member serves
   the groups whose links it has, and a group the backup could serve
   waits for a link to come back: the price of one state for all groups.
7. **The virtual MAC address, RFC 9568's.** The active member sends its
   advertisements on a group's link from `00-00-5E-00-01-{id}` -- section
   7.2's MUST -- and announces each address by a gratuitous ARP request
   from it, so that a client's cache never changes and a switch learns the
   port from the advertisements; clients that ignore a gratuitous ARP keep
   working. The reconciler makes, for each group, a macvlan link of that
   address on the group's link, up with the group's addresses on it only
   on the active member (with M5.5), and the advertisements leave through
   it: the macvlan link is the group's one way out, and the card's own
   address never carries them. On the link of their own, where no client
   is, they leave from the card. The group's link answers ARP only for its
   own addresses (`arp_ignore` 1), so that the virtual addresses are
   answered from the macvlan link alone. keepalived's default, the card's
   own address and gratuitous ARPs alone, is not taken. The lab holds it:
   tshark reads the virtual MAC address as the source of both members'
   advertisements, and the bridge's forwarding table moves it to the new
   active member's port at a handover.
8. **Where it runs** (built with M21.6 and M5.5). The engines parse what
   anyone on a link sends and hold no capability (research, the row of the
   parsers): their sockets are opened for them, by the part of the Network
   Manager that holds `CAP_NET_RAW`, and handed over, never opened by an
   engine. Each group's link's engine is handed a raw socket of protocol
   112 bound to the link and joined to the group, which it hears on, and
   one bound to the group's macvlan link, which it sends on; the engine of
   the link of their own one bound to it for both. An engine hands what it
   hears to the reconciler, and sends what it is told, the time to live
   255. It counts what the router discards by link, source and reason, and
   says the counts at a bounded rate rather than a line a packet -- RFC
   9568 section 7.1's "subject to rate-limiting" --, which the monitoring
   shows (M21.6, M21.32). The reconciler holds the `Router` -- the takeover is
   its pure function of both engines' facts, as the research has it -- and
   on `Became(Active)` makes one transaction of the addresses (phase T6),
   the PPPoE dial -- a PADT for the session the partner left behind first,
   from the partner's session shared over the link of their own
   (research `pppoe-experience.md` section 4.3) -- and the tunnel.
9. **Protocol 112 on the LAN.** Today's ruleset drops it from everyone, the
   partner included: no pair is built (decision 0128). M5.5 opens it from
   the partner's own address on each provided network and on the link of
   their own, and nothing else.

## Deviations from the brief, the research and the RFC, with reasons

- **The row is not built whole.** The brief asked for M21.11 exactly as
  written; its PPPoE dial, tunnel, engines, firewall drop, conntrackd and
  cluster health adapter stand on rows that are not built. Each is named in
  the roadmap row as waiting for its row; nothing of them is stubbed.
- **The partner's MAC cannot identify it.** The research has the XDP
  program and the ruleset drop protocol 112 on the LAN "from anything but
  the partner's port and MAC". The active member sends from the virtual MAC
  address, which both members share and anyone can forge; a router cannot
  see a switch's port. The filter is the partner's address and the virtual
  MAC address; what holds against a forger is decision items 4 and 5.
- **The interval is the configuration's, not learned.** RFC 9568's backup
  takes `Master_Adver_Interval` from the active router's advertisements.
  One forged advertisement of 40.95 s, the longest the field holds, would
  stretch a backup's wait to two minutes and keep the clients without a
  router for as long. Every member of a pair is configured with one
  interval, so an advertisement with another is a forgery or a
  misconfiguration, and is said (`Discard::Interval`) and not taken.
- **Priorities are distinct, and a tie is broken by them.** RFC 9568 breaks
  a tie of priorities by the higher primary address. A pair's addresses
  differ from link to link, so with several groups one member could hold
  some and the other the rest, or each step down for the other and leave
  none active. A configuration whose members share a priority is refused;
  the only tie left, both ineligible, goes to the higher configured
  priority, which both members know.
- **A nought is answered for its group alone, once a skew.** RFC 9568's
  active router answers each nought with an advertisement and starts its
  interval again. This one answers for the group heard, on that group's
  ways -- its link and the link of their own --, at most once within its
  skew, and keeps its interval: whatever their rate, forged noughts draw
  out two advertisements a skew at most, and cannot hold back the regular
  ones.
- **Preemption waits, handing over does not** (the coordinator, 2026-12-21,
  after the block's review). RFC 9568's backup preempts a lower priority as
  soon as its down interval runs out. A primary whose carrier or health
  flaps -- a bad cable bouncing every few seconds -- would then hand over
  and take back at every flap, and each move tears down the virtual
  addresses, the PPPoE session (a PADT and a new dial) and the tunnel. As
  keepalived's `preempt_delay` and the vendors' preemption delay do, a
  member preempts only once it has been eligible for its preemption delay,
  counted from its start or from when it became eligible again: ten
  advertisement intervals by default, set per group in the plan and one for
  all of a member's groups. Handing over does not wait: a backup eligible
  for its delay that hears its partner's lower priority -- an ineligible
  partner's -- takes over after its skew, as from a leaving partner, rather
  than after its down interval. A flapping carrier moves the pair once, and
  back once the carrier holds for the delay.
- **The partner's word on the link of their own counts for every way.**
  Q-378 takes over only once the partner is silent on every way. A
  partner that says on the link of their own that it leaves or is
  ineligible -- its shared link lost, say, where it cannot say so -- is
  believed for every way; on a shared link, where anyone can say it, for
  that way alone.
- **A forged priority of nought.** RFC 9568 lets any advertisement of
  priority nought shorten a backup's wait. Under item 4 a forged leaving on
  the LAN alone moves nothing; measured in the lab, the same forgery with
  the link of their own cut moves the backup at once (measurement 0139).
- **Liveness believed on the link of their own alone, while it has
  carrier** (the coordinator, 2026-12-21, after an automated security
  review). Q-378 as first built took over only once the partner was silent
  on every way, the shared links among them. A stranger who forged a dead
  partner's advertisements on a shared link then kept one way fresh, and
  the backup never took over: the clients had no router for as long as
  the forging lasted. The trust split that already held for the active
  role -- the link of their own confirms, a shared link does not -- holds
  for liveness too. The price is named under the consequences: a link of
  their own that keeps its carrier and carries nothing now makes both
  members active where it hid the split before.
- **Shared evidence alone held over three intervals** (the same review).
  With the link of their own without carrier, or none configured, one
  forged advertisement of a higher priority on a shared link moved the
  active member to backup at once. It now moves it only once heard over
  three advertisement intervals, each within two intervals of the one
  before. Three is RFC 9568's own measure of how long the protocol trusts
  an observation: a backup declares its partner gone after three intervals
  of silence (`Master_Down_Interval`), and an active member now yields
  after three intervals of a claim -- the same weight of evidence both
  ways. Fewer lets a burst of a few packets move the role; more prolongs
  the window in which a real partner that preempts and this member are
  both active, which three intervals bound at about three seconds, within
  what a client's ARP and a PPPoE session ride out. One advertisement
  lost is tolerated (two intervals between), a pause no partner that
  holds its claim makes is not. A forger who keeps sending for three
  intervals still moves the role; that residue is the finding below, and
  [Q-553](../QUESTIONS.md#settled).
  The threshold itself lies half an interval short of the three
  (`challenge`, 2.5 s at one second). The advertisement that completes a
  run arrives at three intervals, give or take its sender's timer; a
  threshold on exactly that moment moved the step down by a whole
  interval whenever that advertisement came a moment early -- seen once
  in the lab on atomos-build, 4.96 s where three runs had taken 3.94 to
  3.97 s.
  Half an interval before, it falls between two advertisements, as
  `Master_Down_Interval`'s skew keeps a backup's off the moment of one;
  a burst still needs two and a half intervals of wall time.

## Alternatives

- **keepalived** -- refused by the owner (2026-12-18); measured as a peer
  of another implementation, both ways (measurement 0139). Its package
  pulls `libsnmp` and `libperl5.40` into an image (decision 0128).
- **Unicast advertisements to the partner** (keepalived's extension) --
  not RFC 9568, and a switch learns the virtual MAC address's port from
  the multicast advertisements.
- **A heartbeat of its own on the link of their own** -- a second protocol
  where the same advertisement on a second way says the same.
- **Preemption off** (`nopreempt`, as measurement 0114's keepalived ran)
  -- an ineligible active member could then never hand over, and a
  returning primary would leave the pair's VRRP and Kea's roles apart.
- **Preemption without a delay** (RFC 9568 as written, and this decision
  until its review) -- every flap of a primary's carrier or health moves
  the pair twice.
- **A packet socket for the advertisements** -- the frame written whole,
  from the virtual MAC address, through a packet socket's address
  (M21.7). The macvlan link is there for the addresses anyway (item 7),
  and through it the kernel writes the frame; the packet socket stays for
  the gratuitous ARP alone.
- **The decision in each link's engine** -- the two ways are two links and
  two engines; only the reconciler sees both.
- **IPsec's Authentication Header for protocol 112** (RFC 4302), which
  authenticates every advertisement and so closes the shared links to
  forgers -- not the default. VRRP's group is multicast, so no key
  exchange (IKE) negotiates it: both members would hold a manually keyed
  security association, its key distributed from the pair's vault and
  rotated by the members together, a dependency and a lifecycle of its own
  for what a cable between the two already gives. And a manual association
  has no replay protection that survives a reboot -- the sender's sequence
  starts again --, so a forger replaying the dead partner's genuine
  advertisements would still suppress a failover, the very attack this
  decision closes on the link of their own. The vault already distributes
  the pair's certificates for Kea's failover over mutual TLS (decision
  0128): that authenticated channel, as a third way, is
  [Q-553](../QUESTIONS.md#settled)'s option (b), and the better answer for
  a pair that cannot be cabled together.

## Consequences

- A true split of the network between the routers -- both ways -- makes
  both members active: VRRP cannot tell it from a dead partner (the
  property tests and the lab show it, and show one active member again
  once a way is mended). A provider refuses a second PPPoE session on one
  line; DHCP's failover is gated on the mastership by M5.5.
- A link of their own that carries nothing while its carrier is up -- a
  switch or a media converter that keeps the carrier and drops the frames
  -- makes both members active: the backup takes over from a partner
  silent there, and the active member, hearing it on a shared link alone
  while the link of their own has carrier, does not step down; said as
  `Discard::Unconfirmed` on every advertisement, an alarm for the
  monitoring (M21.32). The same holds where its carrier is up at one end
  and down at the other: the member without carrier believes the shared
  link and takes over, the one with carrier refuses to step down by it.
  The link of their own is therefore a direct cable between the two
  members, never through a switch or a media converter, whose ends can
  see different carriers (M5.5 says so in the pair's configuration;
  [Q-553](../QUESTIONS.md#settled)'s option (b) closes it too).
- Where the link of their own has carrier, nothing a host on a shared link
  forges moves the pair or keeps it from moving. Where it has none, or a
  pair has none, a host that keeps forging the active member's
  advertisements -- its address, priority and virtual MAC -- can keep a
  backup from taking over from a dead partner, and one that forges a
  higher priority for three intervals moves the active role
  ([Q-553](../QUESTIONS.md#settled)). A router pair without a link of its
  own is therefore a finding of the risk analysis,
  `pair-without-a-dedicated-link`, one for the pair, raised at its entry
  in the project's file, that stops the build until the pair's file
  acknowledges it with a reason, as every finding does (decision 0154),
  and that names the forgery plainly. A project declares no such link
  until M5.5, so until then every pair raises it.
- The breakers stand on the wire in the lab; on a booted pair they come
  with M5.5's QEMU test.

## Tests

Unit and property tests of the codec, every refusal said; the router held
to RFC 9568's rules and timers, and two members on a wire of two ways driven
through any history of cut ways, failed health, restarts, a stranger's
advertisements and forgeries from the members' own addresses with any
priority and interval: one active member wherever a way connects them, and
nothing a forger sends on the LAN moves the pair while the link of their
own carries; a partner that dies is followed within the down interval of
its last word on the link of their own whatever a stranger forges in its
name on a shared link; with the link of their own down or absent, no
forged higher priority moves the active member before it has been heard
over three intervals without a lapse, and a real partner still does;
a member advertises and announces only while active, only its
own priority, the ineligible one or, leaving, nought; a primary whose
carrier flaps every five seconds moves the pair once, and takes it back
once, the carrier steady for its delay; a flood of forged noughts draws
out one answer a skew. Fuzzed: `read_vrrp_advertisement`,
`drive_vrrp_router`. Oracles: Wireshark's dissector reads the
advertisement and the gratuitous ARP; three lab tests run two members and a
stranger in network namespaces -- the breakers of the row: a stranger's
advertisements, a lost way, a priority of nought, the last with tshark
reading the virtual MAC address as the advertisements' source and the
bridge learning it on the new active member's port. keepalived
as a peer: measurement 0139, run by hand (A-3).
