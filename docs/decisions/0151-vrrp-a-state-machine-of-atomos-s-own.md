# 0151 -- VRRP is a state machine of atomos's own, decided on the partner's life signs

**Date:** 2026-12-20, re-scoped 2026-12-30 · **Status:** proposed (roadmap
M21.11, within the owner's decision of 2026-12-18 that atomos speaks VRRP
itself and keepalived is not used, Q-378's two ways and the refusal of the
router pair in [decision 0128](0128-a-router-pair-shares-its-leases-through-kea.md);
re-scoped by the block vrrpintake to the coordinator's ruling of
2026-12-23 on the study vrrpauth, under D-20261223-0818-3: the
advertisement leaves the wire, and a member whose keys do not open never
becomes active alone) · **Paragraphs:** §3, §5, §7 · **Cites:**
[0128](0128-a-router-pair-shares-its-leases-through-kea.md),
[0440](0440-one-reader-and-writer-of-a-packet-s-headers.md) · **Open:**
[Q-553](../QUESTIONS.md)

## Context

A router pair (Q-378, decision 0128) hands its clients one virtual address
per network it provides -- their router, resolver and clock --, held by one
member at a time. The owner decided on 2026-12-18 that the atomos Network
Manager speaks VRRP version 3 itself: keepalived would be a second writer of
addresses on links the reconciler owns, parse what anyone on the link sends
as root with `CAP_NET_ADMIN`, and steer the PPPoE dial and the tunnel from
outside (research `atomos-network-manager.md` section 4.16, item 5).

Q-378 asks more of the pair than RFC 9568 gives: the members check each
other over two ways, the LAN and a link of their own, and one takes over
only once both show its partner gone.

VRRP 3 authenticates nothing (RFC 9568, section 9). This decision's first
form (2026-12-20, with a security round on 2026-12-21) read the
advertisement off the wire and believed the link of the members' own over
a shared link while it had carrier. The study vrrpauth (2026-12-23, its lab
on the build machines) showed that this fails for the most common death:
a partner that loses its power drops the cable's carrier with it, the LAN
decides again, and a stranger forging the dead partner's advertisements
there keeps the backup from taking over. The owner then decided that a
pair's life signs must not be forgeable by anyone on the network
(D-20261223-0818-3), and the coordinator ruled on the study's two
questions as it recommended: the advertisement leaves the wire and travels
only inside the members' own tunnels, and a member whose keys do not open
never becomes active alone. The life signs' codec, their freshness, the
tunnels and their keys are roadmap M21.11's authentication, the block
`pairlifesigns`'s, which keys the tunnels as the link attestation does
(decision 0291 §4; D-20261222-2218: WireGuard's keys made on each member,
never in a vault).

This record is what stays of VRRP: its state machine and timers, and the
virtual MAC address.

## Decision

1. **One crate, `atomos-vrrp`, that decides and does nothing.** A member's
   virtual routers as one state machine (`router`), what it hears its
   partner say (`life_sign`), the virtual MAC address and the gratuitous
   ARP (`arp`). No socket, no clock, no address written: whoever runs it
   hands it the partner's word and what its links and health do, with the
   time on the boot clock, and does what it answers -- a standing to tell
   the partner, the state it is now in, the links whose groups to
   announce, a life sign it disagrees with and how. It depends on `atomos-packet`
   alone, whose ARP writes the announcement (decision 0440).
2. **No advertisement on any wire.** The partner's word reaches the router
   as a typed life sign -- its standing (backup or active, each with its
   priority, or leaving) and its interval -- handed on by the tunnels'
   heartbeat once it is authenticated and fresh, never read from bytes
   anyone on a link can send. VRRP's protocol 112 stays dropped from
   everyone: nothing in the ruleset admits it, and its input policy drops
   what no rule admits.
3. **RFC 9568's state machine, every group of a member moving together.**
   Initialise (the RFC's Initialize), Backup and Active as section 6.4
   writes them, the skew and the down interval of section 6.1 to the
   microsecond, a leaving partner followed after the skew alone, with the
   departures below. Preemption is always on, the RFC's default: an
   ineligible member hands over by it -- a partner eligible for its
   preemption delay takes over after its skew, counted from the first of
   the lower words, which RFC 9568's backup discards while its timer runs
   --, and a returning primary
   takes its place back once it has been eligible for its preemption delay,
   ten intervals by default. A backup's wait is reckoned from its partner's
   last word with the priority it says when the wait ends: one that falls
   ill within its skew waits its whole down interval instead. The
   virtual addresses accept what is sent to them (`Accept_Mode`): the
   pair's resolver and clock answer on them (decision 0128). Every group of
   a member is in its one state -- keepalived's synchronisation group --,
   so that a pair's clients are served every network's address by one
   member; the router knows its groups by their links alone.
4. **Both members tell their standing every interval.** A backup tells as
   an active member does, at every interval and at once where its standing
   changes, so that each member hears the other alive both ways (vrrpauth,
   section 4: freshness is two-way, as BFD's is). Only an active partner's
   word starts a backup's wait again; a backup partner holds nothing.
5. **Q-378's two ways, believed alike.** The partner is alive while any
   way brings its word: every way is authenticated, so none is trusted over
   another, and the router reads no way's carrier. A backup takes over only
   once its partner has been silent on every way for its down interval.
6. **A word the configuration does not give is said, and decided on as
   any.** A life sign whose priority is neither the partner's configured
   one nor the ineligible one, or whose interval is not the members'
   configured one, says that the two members' configurations disagree --
   one updated before the other, say --, and is said with how. It is not
   dropped, which would leave both members active through a rolling
   update: it is decided on as any other word, by the priorities the two members say, which both
   compare alike -- a member judging the partner's word by its own
   configuration while the partner judges by what was said would leave
   both active --; and a partner of another interval is waited on with
   the longer of the two, so that one that tells less often is not
   counted silent between its words. Only a tie of the priorities said is
   the configuration's to break: two members each configured as the
   higher one stay active while they say one priority, which only a
   rolling update that swaps the priorities, both ineligible, can make,
   and which ends with the second member's update.
7. **Eligibility.** A member one of whose groups' links has no carrier, or
   whose health adapter says it failed (the cluster entry's server not
   ready), says priority 1 in place of its own; an eligible partner then
   preempts it. A member's own priority is therefore 2 to 254 -- the plan's
   reader refuses 1, naming this decision -- and, with its partner's, its
   interval and its preemption delay, held once in the plan for all its
   groups, whose ids are once among them; two members never share a
   priority. The priority a member says is 1 to 254 by its type: the RFC's
   nought is said as leaving, and its 255, the owner's, no pair has. A virtual address is held by one group, once, and is no
   member's own on its link: the plan's reader refuses each. Where both
   members are ineligible the active one keeps serving, as well as it can,
   rather than none, and where both are active the one of the higher
   configured priority does. A backup none of whose groups' links has
   carrier takes over nothing -- it could serve nothing, and the PPPoE
   dial's PADT would cut a partner that serves well --, and once one comes
   back it is given its whole down interval to hear its partner.
8. **The virtual MAC address, RFC 9568's.** The active member answers for
   each group's addresses from `00-00-5E-00-01-{id}` and announces each by
   an RFC 5227 announcement from it on becoming active and when a group's
   link comes back, so that a client's cache never changes; clients that
   ignore a gratuitous ARP keep working. The reconciler makes, for each
   group, a macvlan link of that address on the group's link, up with the
   group's addresses on it only on the active member, and the group's link
   answers ARP only for its own addresses (`arp_ignore` 1). With no
   advertisement on the wire, a switch learns the virtual MAC address's
   port from a frame the active member sends from it at a fixed rate
   (vrrpauth section 3, the block `pairlifesigns`).
9. **Where it runs.** The reconciler holds the `Router`: which member holds
   the pair's addresses is its pure function of the partner's life signs,
   the member's links and its health. On `Became(Active)` it makes one
   transaction of the addresses (phase T6), the PPPoE dial -- a PADT for
   the session the partner left behind first, from the partner's session
   shared through the members' tunnels (research `pppoe-experience.md`
   section 4.3) -- and the tunnel. The reconciler takes the router up once
   the life signs reach it and a pair's plan names its groups (the block
   `pairlifesigns`, roadmap M5.5).

## Deviations from the RFC, with reasons

- **The interval is the configuration's, not learned.** RFC 9568's backup
  takes `Master_Adver_Interval` from the active router's advertisements.
  Every member of a pair is configured with one interval, so a life sign
  with another is a disagreement of the two configurations: said, and
  waited on with the longer of the two (item 6). A member that starts, or
  gets a link back, waits at its own interval until its partner's first
  word: of the shorter one, it may take over before that word and step
  down at it.
- **Priorities are distinct, and a tie is broken by them.** RFC 9568 breaks
  a tie of priorities by the higher primary address. A pair's addresses
  differ from link to link, so with several groups one member could hold
  some and the other the rest, or each step down for the other and leave
  none active. A configuration whose members share a priority is refused;
  the only tie left, both ineligible, goes to the higher configured
  priority, which both members know.
- **Preemption waits, handing over does not** (the coordinator, 2026-12-21,
  after the block's first review). RFC 9568's backup preempts a lower
  priority as soon as its down interval runs out. A primary whose carrier
  or health flaps -- a bad cable bouncing every few seconds -- would then
  hand over and take back at every flap, and each move tears down the
  virtual addresses, the PPPoE session (a PADT and a new dial) and the
  tunnel. As keepalived's `preempt_delay` and the vendors' preemption delay
  do, a member preempts only once it has been eligible for its preemption
  delay, counted from its start or from when it became eligible again: ten
  intervals by default, set per group in the plan and one for all of a
  member's groups. The handover waits as well: only a backup eligible for
  its delay that hears its active partner's lower priority -- an
  ineligible partner's -- takes over after its skew, as from a leaving
  partner, rather than after its down interval; one that came back itself
  only just waits for that partner as for a higher one, no better a place
  for the addresses.
- **A backup speaks.** RFC 9568's backup is silent. A pair's members tell
  each other their standing both ways (item 4).
- **A leaving is not answered.** RFC 9568's active router answers a
  priority of nought with an advertisement, for the other backups of its
  link; a pair has none.
- **No advertisement, and no interoperability.** Both ends of a pair are
  atomos (Q-378), so no third-party router has to understand them: the
  advertisement and its wire format are not kept, and keepalived is no
  peer of the pair (the closing table's line on keepalived; roadmap
  M21.11's "keepalived only as an interoperability peer in stage 3" is
  gone).

## What the re-scope took out

The form of 2026-12-21 (`feat/vrrp-engine` 1c681ad53) read the
advertisement and the IPv4 packet around it (`read_vrrp_advertisement`,
fuzzed) off raw sockets of protocol 112, trusted the link of the members'
own over a shared one while it had carrier, held a higher priority heard
on a shared link alone over three intervals (`CHALLENGE`), said a higher
priority heard on a shared link as `Discard::Unconfirmed`, answered a
leaving once a skew against a flood of forged ones, and was held to
keepalived on the wire in a lab of network namespaces, its measurement
numbered 0139 and never landed. Each defended against a forged packet that
can no longer reach the state machine, and is gone with it. So is that
measurement whole: what it measured besides keepalived -- the handovers'
times over the raw sockets, the advertisements' source on a bridge -- was
of the wire form;
the router's timers are held to the microsecond by its tests, and the
handovers over the tunnels are measured by the block `pairlifesigns`'s
namespace oracles.

## Alternatives

- **keepalived** -- refused by the owner (2026-12-18). Its package pulls
  `libsnmp` and `libperl5.40` into an image (decision 0128).
- **VRRP's advertisement on the wire, the link of the members' own
  trusted over a shared one** -- this record's first form; a forger on the
  LAN keeps a dead partner alive whenever its death drops the cable's
  carrier (vrrpauth's lab).
- **An authenticated VRRP** -- VRRP 2's authentication (removed by RFC
  3768 as it "would only cause multiple masters to be created"), IPsec's
  Authentication Header on protocol 112 with a manual key, CARP's HMAC,
  keepalived's `auth_hmac`: each fails across a restart, a replayed
  advertisement suppressing a failover (vrrpauth, section 2).
- **The advertisement kept on the LAN as a beacon nobody reads** -- it
  looks authoritative to an operator and to any third-party router of the
  same id, and anyone can still forge it.
- **Preemption off** (`nopreempt`, as measurement 0114's keepalived ran)
  -- an ineligible active member could then never hand over, and a
  returning primary would leave the pair's VRRP and Kea's roles apart.
- **Preemption without a delay** (RFC 9568 as written) -- every flap of a
  primary's carrier or health moves the pair twice.
- **A state machine per group** -- with crossed failures one member could
  hold some networks' addresses and the other the rest; a pair's clients
  are served by one member.
- **The decision in each link's engine** -- the two ways are two tunnels
  and the groups several links; only the reconciler sees them all.

## Consequences

- A true split -- both ways cut -- makes both members active: nothing can
  tell it from a dead partner (RFC 9568, section 9; the property tests show
  it, and one active member again once a way is mended). A provider
  refuses a second PPPoE session on one line; DHCP's failover is gated on
  the mastership by M5.5.
- Groups move together, so with crossed failures -- each member without
  carrier on another group's link -- the active member serves the groups
  whose links it has, and a group the backup could serve waits for a link
  to come back: the price of one state for all groups.
- What a forger on the LAN can still do is the tunnels' to answer (the
  block `pairlifesigns`; [Q-553](../QUESTIONS.md)), and what it does to the
  clients -- spoofing the virtual address's ARP -- is the switch's (M5.45,
  M5.72).
- The router is not run on a machine yet: a pair stays refused where it
  would be built (`awaiting_vrrp`, decision 0128) until the life signs
  reach the router and DHCP's failover follows it (the block
  `pairlifesigns`, roadmap M5.5).

## Tests

The router held to RFC 9568's rules and timers to the microsecond, each
departure above by a test of its own, and every life sign it disagrees
with said; two members on a wire of two ways driven through any history
of cut ways, lost carriers, failed health, stops and starts: one active
member wherever a way connects them and the primary holding once all is
mended, a dead partner followed within the down interval of its last
word whichever way it came on, a member that tells only its own standing
and announces only while active, a disagreeing priority moving a member
as one its configuration gives the partner would, two members that
disagree on their priorities and intervals but not on which is the
higher keeping one active, no member at any moment taking over from an
active partner it hears say as high a priority or higher,
a primary whose carrier flaps every five seconds moving the pair once and
back once; the announcement read back by `atomos-packet`'s readers as a
broadcast request from the virtual MAC address. Fuzzed:
`drive_vrrp_router`.
