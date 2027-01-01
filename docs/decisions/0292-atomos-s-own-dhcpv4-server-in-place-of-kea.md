# 0292 -- atomos's own DHCPv4 server in place of Kea

**Date:** 2026-12-30 · **Status:** proposed (roadmap M21.41, its first
block; the owner's answer 11.4 (b) of 2026-12-22, D-20261222-2056-10; the
coordinator's rulings K2 and K8 of 2026-12-30, `rulings-1230-0620.md`, on
simpler-r24-2 and -8); amended 2026-12-31 (the coordinator's ruling dhcp-1
(a), D-20261231-1108-3, point 1; and of 13:13 on coretech-r121, point 2) ·
**Paragraphs:** §5d, §7, §12b · **Amends:** nothing yet -- the switch from
Kea (decisions 0047, 0076, 0086, 0094, 0128) is this record's second part,
written when it is built · **Research:** the brief 47-dhcpserver and its
addenda (archreview-r25 R25-2, keavlantap, acts-r9); floodresolver's lab
rates (`offload-logs/floodresolver-lab-rates.txt`)

## Context

Every network a router serves runs a Kea that parses each client's DHCP
while it holds a packet socket (`CAP_NET_RAW`) that can send any frame on
any interface. Decision 0086 lets no parser of client input hold a
capability; it records Kea as the known gap, which no standing exception
covers (the owner's answer 11.4 (b): atomos's own server).

Kea offers what it believes free without asking the wire. A router that
lost its leases hands an address a client still holds to another: 20 of
20 lab rounds (floodresolver), and six hours of two clients on one
address after a pair's split (decision 0128, ~:385-396); Kea's ping check
is not in Debian's Kea 2.6.3.

`atomos-dhcp` (decision 0137) holds DHCP's one codec, the client as a
state machine that decides and does nothing, and conflict detection
(RFC 5227). `atomos-testd` answers DHCP with logic of its own.

## Decision

1. **The server is a state machine in `atomos-dhcp`** (`server`), beside
   the client and of its kind: a network's engine hands it what a client
   sent, what the link said in ARP, the time on the boot and the wall
   clock and its randomness, and does what it answers -- a reply, a
   record kept, a probe, a lease told to the Network Manager's model, a
   line of the journal -- and wakes it when it asks. RFC 2131 section 4.3:
   a discovery, a request in each of its four states, a decline, a
   release, an inform; RFC 2132's options; the client's identifier echoed
   (RFC 6842); Rapid Commit answered (RFC 4039), which atomos's client
   asks for on the project's own network.
   - **The network's authority.** A request for an address that is not
     the client's here is refused at once (Kea's `authoritative`); a
     refusal goes to every card.
   - **What it never does:** answer a relay -- no decision asks for one
     (RFC 3046); said once --, send FORCERENEW (RFC 3203; atomos's client
     refuses it), or hand a client anything the network does not declare.
   - **A release or a decline names a lease by what anybody on the link
     learns** -- the card's address, the identifier the server's own
     offers echo (RFC 6842), the address -- **so each is judged by the
     link** (attack-r25-2; Kea acts on a forged one, measurement 0487):
     - a release ends a lease once a probe a moment later finds nobody
       answering for its address (a client sends its own before it lets
       the address go); where a card answers, the lease runs to its end,
       said once an address. The residue: a holder that does not answer
       (asleep, a card in power save) loses its lease to a forged release,
       as it did with Kea;
     - a decline of a lease or an offer holds the address where another
       card answers the probe, or none does (RFC 2131 section 4.3.3);
       where only the client's own card answers, the decline is said and
       ignored -- a departure from 4.3.3's "MUST mark the network address
       as not available", since a client that found its address held
       stops answering for it and only a forger's decline leaves its card
       answering;
     - release and decline probes share the 32 probes with offers: one
       past them is not acted on -- the lease runs to its end, the client
       declines again.
   - **At most two leases that last a card** (`chaddr`), whatever
     identifiers it sends (attack-r25-3): a machine that boots over the
     network and then its system takes two, and a card a flood had leased
     takes no more by a new option 61, or none. A client known from
     another card counts as new on this one. The bound counts what a card
     cannot prove: a card naming an address and answering the probe for
     it itself holds it, and is acknowledged whatever leases a forger took
     in its name -- the bound's own refusal is no lever against a lease's
     holder. The residue: a forger sending with a card's address fills
     its two before that card discovers anew, which is then offered
     nothing until one ends (it keeps any address it renews); and a
     repeater that rewrites the card addresses of the clients behind it
     (0086's MAC-translating repeaters keep them) would give them two
     leases together.
   - **A card's answer to a probe counts as the asking client's only for
     the address it names** (option 50, or the address it renews): its
     card answering for an address allocation chose holds it under
     another identifier, and the address is held for it.
   - **A request in INIT-REBOOT from a client the server has no record of
     is not answered** (RFC 2131 section 4.3.2, a MUST; the coordinator,
     2026-12-30 16:00). Nothing is lost by it: the client discovers within
     seconds, asking for its old address (option 50), and is offered it
     where the probe finds it free or answered for by the client itself --
     every client keeps its address after a lost lease store. **Amended
     2026-12-31** (the coordinator's ruling dhcp-1 (a), D-20261231-1108-3,
     on norms-r34-4): the request is judged by its network first, as
     section 4.3.2 orders it -- `giaddr` is nought, the server answering no
     relay, so the network is the server's own --: an address of another
     network is refused with a DHCPNAK whatever the server's record of the
     client; only a client without a record on the right network is not
     answered. **A written departure** (the same ruling's second part): a
     client the server has a record of, asking in INIT-REBOOT for another
     address of the right network that is free for it, is acknowledged,
     where section 4.3.2 has a server refuse a client whose notion of its
     address is wrong (a SHOULD) -- every client keeps its address, and the
     one it remembers is the one it is given where nobody else holds it.
     Kea 2.6 refuses both that client and a client without a record (its
     `authoritative`); the differential of
     `crates/atomos-dhcp/tests/oracle.rs` lists the two with their clauses.
   - An offered address waits ten seconds for its client's request; at
     most 32 probes run at once, a client past them answered when it asks
     again; at most 4,096 leases last at once (decision 0136, REQ-NET-308),
     the oldest ended ones forgotten past them.

2. **Allocation is deterministic from the declared range.** A client is
   known by its identifier (option 61), or its card's type and address as
   that option would write them (RFC 2131 section 4.2). It is offered the
   address it holds or held last here, then the one it asks for where it
   may have it, then the first free one from a place in the range drawn
   from its key alone (the workspace's one FNV-1a, atomos-checksum's 64
   bits, reduced to the range's size -- amended 2026-12-31 by the
   coordinator's ruling of 13:13 on coretech-r121, in place of a 32-bit
   FNV-1a of the server's own; the same on every machine and build), an
   address no lease named before one whose lease ended longest ago. A
   client returning after its lease ran out, or after the server lost its
   leases, finds its old address again where nobody took it. **Exhaustion
   is said**, once until an address is offered again.

3. **The range's last eighth, rounded down, is its reserve**, which
   normal allocation never hands out: the addresses a server serving from
   memory gives new clients (point 6). A range of fewer than eight
   addresses has none.

4. **The probe before an offer** (RFC 2131 section 2.2 and section 3.1
   step 2, which say "e.g." of ICMP): RFC 5227's probe on the served link
   (section 2.1.1, sender address nought) -- hosts answer ARP where their
   firewalls drop echo, and the engine holds the link's packet socket
   anyway. **One prober**: `atomos_dhcp::acd::Probe`, which the client's
   conflict detection sends too (three probes, ended in 0.4 s at most),
   never a second ARP writer.
   - **When:** before an address is given to a client, unless a record of
     this server's own made since it started vouches for it, or it is the
     client's own lease. Every offer after a start without the kept place,
     every never-leased address, every address of a lease kept before the
     start that ended, every address a pair member takes over (48-dhcppair).
   - **A holder found** -- a card other than the asking client's answering
     for the address -- holds it for a lease's time (RFC 2131 section 4.3.3
     sets no time; atomos's own choice), kept, said in the journal once per
     address, and another address is offered. The asking client answering
     for the address is the client holding it. The address held is the
     holder's own to ask for: its renewal or its request is acknowledged,
     so a probe never renumbers the machine it found. A declined address is
     nobody's to ask for while it is held, its decliner's neither.
   - **No switch turns it off.** RFC 2131 section 3.1 says servers SHOULD
     let administrators disable probes; the default here is the protective
     one, and a switch would come only for a measured special
     environment, as an acknowledged weakening. It costs an offer 0.4 s
     where nothing vouches for the address.

5. **Leases are kept before they are acknowledged** (RFC 2131 section 3.1
   step 4): the engine is handed the record with the reply, and the reply
   leaves only once the record is kept. A record is a lease -- granted,
   renewed, released, ended -- or an address held by a card or declined;
   what the server knows of an address is its last lease and the last hold
   made after it, so a hold never hides a lease that lasts. A lease ended by
   a hold is kept ended before the hold. The form is
   `atomos_dhcp::server::kept` (one reader, fuzzed:
   `read_dhcp4_kept_lease`), each record one payload of the kept place's
   framing.
   - **Its clocks.** Every decision is made by the boot clock, which no
     step of the wall clock moves; the wall clock is only written into what
     is kept and told, where a lease outlives the boot. Read back at a
     start, a kept lease that lasts keeps its address its client's, but
     vouches for it to nobody else: its end is the wall clock's, which may
     have stepped while the server was away (the property of point 8 found
     a forward step ending a lease early). A kept lease of the reserve
     vouches for its address to its own client neither: a server serving
     from memory since hands the reserve out without a record.

6. **A kept place that does not import no longer keeps the server down**
   (simpler-r24-2; the coordinator's K2, 2026-12-30, by Q-499's "LAN,
   DHCP, DNS and the firewall keep working"). Told by the import unit's
   failure, an event, never a timer of the server's own, the server serves
   from memory:
   - new clients from the reserve alone, each address probed first;
   - a client renewing its own address answered after a probe (a request
     after its own restart is unanswered, the server having no record of
     it, point 1; the client discovers and is offered one of the
     reserve): **acknowledged where
     it answered for the address itself, refused where nobody did** --
     the address may be a kept lease's whose client is away, which only
     the kept place knows; the refused client is offered one of the
     reserve when it discovers. (The plain reading, acknowledging where
     nobody answers, lets the next start of the server give the address
     to the kept lease's client while the first holds it: the property of
     point 8 found it.)
   - leases of ten minutes, renewed at five;
   - an alarm at once -- the journal, the console, Identity, the mail path
     where one is configured -- never quietly (the engine's).

   When the place is back its records are merged: an unexpired kept lease
   wins where both name an address, whether the lease from memory still
   lasts or not; the client taken in from memory there is refused at its
   next renewal, its address kept as held by it until its lease from
   memory ends, and the kept lease's client is answered once a probe finds
   the other no longer answering -- by a server started again meanwhile,
   once the hold ends. A kept lease that
   ended yields to the client holding the address from memory. What memory
   served is kept then. No copy of the leases is kept off the pool (K2).
   Decision 0094's rule that a service whose place is not mounted does not
   start is amended for this server with the switch (its two reasons,
   "hide, and then lose", answered by the alarm and by the kept lease
   winning).

7. **What a client is told:** its address, the mask, the router, the
   resolver and the clock -- the server's own address; the resolvers a
   network names instead where it names them (04-routerparts'
   `networks.resolvers`); the network's domain; the lease's time, renewal
   at a half and rebinding at seven eighths. **Option 162** (DNR, RFC
   9463) is in the typed option set from the first commit, its service
   parameters by `atomos-dns`'s one reader and writer (`svcb`), fuzzed
   (`read_dhcp4_dnr`, `read_svc_params`); a network's encrypted resolvers
   are handed only to a client that asks for them, and only where the
   plan derives them -- the network's resolver atomos's and serving DNS
   over TLS (06-clientdnsannounce owns the derivation). A network that
   names resolvers of its own is told no option 162: a network declaring
   both is refused (acts-r6: option 6, no 15, no 162).

8. **One DHCPv4 server, in time** (the coordinator, 2026-12-30 16:00:
   02-dhcpserverunit). `atomos-testd`'s server is to answer
   through the state machine, so that what a machine under test meets is
   what it meets at home. Not in this block: the fixture's contract hands
   its one address to every client that asks (REQ-TEST-721), and the
   starvation oracle counts the leases a flood of made-up clients takes of
   it; a server that holds an address for its client gives one. The
   fixture's contract is decided again first -- a range of its own, and
   the claims reading the address handed out from what it writes.

## Consequences

- Held by tests in `crates/atomos-dhcp/tests/server.rs`: one test or more
  per row of RFC 2131 section 4.3, and the property that no address is
  offered or leased to a client while another holds it on the link and no
  acknowledgement leaves before its lease is kept, but from memory --
  over any order of messages, restarts with the kept place, without it,
  from memory and with it back, and wall-clock steps of up to three days
  either way; run once with a million cases (`ATOMOS_PROPTEST_CASES`),
  green. Its breaker: the same runs with the
  probes kept off the wire fail. The state machine and the kept form are
  fuzzed (`drive_dhcp4_server`, `read_dhcp4_kept_lease`).
- The engine that runs the server on a router, its sockets, its kept place
  and the switch from Kea follow in this record's second part.
