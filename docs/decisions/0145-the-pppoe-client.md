# 0145 -- The PPPoE client: a sans-IO protocol crate, a client automaton, and a provider simulator

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20 by the coordinator,
within the owner's decisions: A-7 (CHAP the default, PAP NAKed, any other
method only with a written acknowledgement), M4.29 (MS-CHAPv1 and EAP-MD5
always refused), own Rust for PPPoE and no cryptography of our own (MD5
from OpenSSL as a named row of the policy), and the owner's split by role
(voice, 2026-12-20, through the coordinator), and IPv4 inside and outside
(F06, the owner, 2026-12-15; Q-570 keeps a router's uplink there) ·
**Amended** 2026-12-21 by the independent review's fixes (below), and
2026-12-24 by roadmap M21.34 (the simulator on the shared automaton), and
2026-12-30 by block 46-pppengine (the reconciler's half, below; its
design ratified by the coordinator the same day, and Q-8 and Q-9 ruled no
settings) ·
**Built on** `feat/pppoe-client` (roadmap M21.9, the protocol half) ·
**Measured:**
[measurement 0134](../measurements/0134-the-pppoe-client-s-reconnection.md) ·
**Open:** [Q-547](../QUESTIONS.md) · **Paragraphs:** §3, §5, §5d, §7

## Context

atomos replaces pppd and its rp-pppoe plugin with its own Rust (roadmap
M21.9, the Network Manager research §11.1 row 21.9). A PPPoE session is
two protocols on top of each other: discovery (RFC 2516: PADI, PADO, PADR,
PADS, PADT) finds an access concentrator and a session number, and PPP
(RFC 1661) runs LCP, an authentication protocol (RFC 1334 PAP, RFC 1994
CHAP), and the network control protocols (RFC 1332 IPCP; RFC 5072 IPv6CP,
which atomos does not open) over it. The kernel carries the session's
frames once it is told the session (`AF_PPPOX`, `/dev/ppp`); deciding what
to say is user space's.

The test provider that `atomos test` dials (`Concentrator`, decision of
M4.29) already spoke this protocol, from its own side, in `atomos-pppoe`.
A client written beside it would have held a second codec.

## Decision

### Three crates, by role

| Crate | Role | Depends on |
| --- | --- | --- |
| `atomos-pppoe` | The protocol, both sides: the codec of Ethernet, discovery, session and PPP frames (`ethernet`, `discovery`, `session`, `ppp`) and RFC 1661's option negotiation automaton (`negotiation`). Sans-IO: no socket, no clock, no thread. | `thiserror` |
| `atomos-network-pppoe` | The client, product: discovery, LCP, the method A-7 admits, IPCP for IPv4 alone, the watch of the line and the dialling again, driven by events and answering with actions. One of the Network Manager's engines. | `atomos-pppoe`, `atomos-cryptography`, `zeroize` |
| `atomos-provider-simulator` | Test code, never shipped: the concentrator `atomos test` and the client's end-to-end tests dial, on a QEMU guest's network or a Unix datagram pair. | `atomos-pppoe`, `atomos-cryptography`, `atomos-qemu` |

The names follow CONTRIBUTING §5's rule that a crate is named for what it
is, in the vocabulary of its field: `pppoe` is the protocol's own name;
`network-` puts the client in the Network Manager's family beside
`atomos-network-manager` and `atomos-network-plan`; `provider-simulator` says
what the test side is to the machine -- its provider -- and that it is a
simulation, not a concentrator anybody could run. The old `Concentrator`
moved there unchanged in behaviour; its codec is the protocol crate's, so
no frame is read or written in two places.

The simulator runs LCP and IPCP on `negotiation::Negotiator` too
(amended 2026-12-24, roadmap M21.34): its own end of each is
`negotiation::concentrator`'s options, and the options' types and the
MRU's bounds are named once, in `ppp::lcp` and `ppp::ipcp`, for both
ends.

The split differs from `atomos-dhcp` (decision 0137), one crate with the
codec and the client whose test server lives in `atomos-testd`. The
owner's question of 2026-12-20 -- is `atomos-pppoe` our own pppd, or a
test simulator? -- asked for product and test sorted visibly (Q-597); the
coordinator's split answered it. With M21.34 the protocol crate holds what
both sides run, the table included. Which shape every engine takes is the
written engine pattern's to settle (Q-339's repository standards); the
step and the randomness are already one (next).

### The client is an automaton of events and actions

`Client::step(now, event, random) -> Vec<Action>`, the shape of
`atomos-dhcp`'s client (decision 0137). The events are the driver's:
`Start`, `Stop`, `Renew`, a discovery frame, a PPP packet of the session,
a timer that expired, and `EchoDue { received_idle }` (the kernel's idle
time of the channel, `PPPIOCGIDLE`). The actions are: send a discovery
frame, send a PPP packet into the session, arm or disarm one of ten named
timers, and report a fact. `now` is the driver's monotonic clock; it
measures round trips and a session's age and is never compared with the
wall clock. The client never opens a socket, never sleeps, and never
writes to the kernel: everything it learns is a `Fact` (`Discovered`,
`Link`, `Authenticated`, `Ipv4`, `Withdrawn`, `Ended`, `Noted`).

**Randomness** comes with each step, as `&mut dyn Randomness` -- one
method, `fill(&mut [u8])`, infallible, the same trait shape as
`atomos-dhcp`'s. Each value is drawn where it is chosen: a magic number, a
Host-Uniq, the spread of a wait. Nothing is drawn ahead and handed out
again, so no value comes round in a long discovery or negotiation (the
review's finding 7). The engine hands the kernel's (`getrandom(2)`,
`atomos-syscall`'s `random`): none of these values is a secret, and a
machine whose kernel gives no randomness is not dialling.

**A PPP packet to send is a `Packet`**, not a byte vector: wiped when it
goes, and printed by its protocol and length alone. A PAP request carries
the password, and an action is printed where a test fails or a driver
logs; every copy on the way to it is wiped too (the review's finding 5).

Why: the same automaton runs under the reconciler, under a test harness
that plays the concentrator frame by frame, under a fuzzer that feeds it
any sequence (`dial_pppoe`), and over a real card in the lab (measurement
0134) -- four drivers, one implementation.

### RFC 1661's automaton, as the RFC prints it

`negotiation::transition(state, event)` is the RFC's state table, cell by
cell: ten states, sixteen events, thirteen actions, without the three
options (no restart on Open, no passive wait; crossed connections as the
table has them). The test reads the table from the RFC's text form and
compares every cell. `Negotiator` runs it for one protocol around
`Options` -- what to request, how to judge a request, what a Nak or Reject
changes -- with these choices:

- **Max-Configure 10, Max-Terminate 2, Max-Failure 5** (RFC 1661 §4.6's
  defaults).
- **At most 30 exchanges** (`MOST_EXCHANGES`): a peer that Naks every
  request forever is given up, as TO- gives a silent one up. The RFC bounds
  neither; pppd bounds both.
- **An adaptive Restart timer** (§4.6 lets it start small and double): it
  starts at two round trips of discovery plus 100 ms, at least 200 ms, and
  doubles on each TO+ up to 3 s. With a fixed 3 s, one lost request cost
  the research lab 3 s a session.
- **One early retransmission.** Where the timer has already expired on a
  request of ours in Req-Sent, the peer's first Configure-Request is
  followed at once by the TO+ the timer would have brought. A concentrator
  whose PPP side starts after its PADS -- `pppoe-server` forks a `pppd` --
  drops what came before it listened. Its request is the first sign that it
  listens now, and waiting out the doubled timer cost 400 ms a session
  (measurement 0134). RFC 1661 §5.1 allows a retransmission at any time; it
  carries a new identifier, so an Ack of the earlier one is no Ack of it.
  It is bounded by the restart counter, as any TO+ is. It happens once, and
  only after an expiry in Req-Sent: any packet of the peer's since then
  shows that the peer listens, and ends the chance. Its residual cost: a
  peer that began to listen within a one-way delay of our expiry Acks the
  earlier request too, and the later one reaches it in Opened and makes it
  negotiate once more. That costs a round trip, before authentication.
- **A stray answer in Opened is discarded.** A Configure-Ack, -Nak or
  -Reject in Opened answers a request already answered. RFC 1661 §5.2–5.4
  discard a reply that is not to the last request, and pppd does the same.
  The table's RCA and RCN would take an open layer down for one stray
  packet.
- **A request is judged afresh on renegotiation.** `Options::renegotiated`
  runs when Opened is left, and before a request that arrives in Opened is
  judged. Without it, a renegotiation forgot the agreed method after
  judging.

### Discovery (RFC 2516)

- **Host-Uniq:** 8 random bytes, drawn afresh for every discovery and for
  every round begun again after unanswered PADRs; an offer or
  confirmation without it is somebody else's.
- **Service:** an offer carries the service asked for in any of its
  Service-Name tags (RFC 2516 §5.2), as pppd's plugin reads it.
- **PADI:** retried after 1, 2, 4 … 30 s, ±10 %.
- **Choosing an offer:** offers are gathered for 300 ms, one per
  concentrator and at most 16, since anyone on the segment sees the
  Host-Uniq and could answer without end. Then one is chosen by this order:
  1. one that agrees to RFC 4638's larger payload, where asked;
  2. the first.
- **Asked at once:** a preferred concentrator (Q-1) that answers is asked
  at once, without the window, whatever payload it agrees to. A line whose
  concentrator never agrees to the larger payload (Telekom's) so pays no
  300 ms at a renewal (the review's finding 3), and another concentrator
  on the segment does not win the session by offering more; a payload not
  agreed is reported (below). From the first session that carries IP, the
  client prefers that
  session's concentrator itself. A concentrator that only confirmed a
  session, and then failed to authenticate or to carry IP, is never
  preferred.
- **The rogue's limit, said openly:** CHAP authenticates the machine to
  the concentrator, not the concentrator to the machine. A rogue
  concentrator on the segment that wins one discovery, sends CHAP Success
  and offers IPCP has carried IP, and is preferred from then on. It is
  asked at once on every redial, and persisted by the reconciler (below).
  It has also seen a CHAP response, which it can attack offline against a
  weak password. PPPoE has no way to authenticate the concentrator; what
  limits the damage is a strong password, and a preferred concentrator
  that the operator can see and clear.
- **PADR:** tried three times, then discovery begins again with a fresh
  Host-Uniq.
- **Session numbers:** a PADS of session 0 or 0xFFFF is a refusal. RFC
  2516 §4 reserves both.
- **Error tags** (Service-Name-Error, AC-System-Error, Generic-Error) are
  reported as a refusal, with the concentrator's own words escaped. A
  refusing offer is said once a concentrator a round, and for at most 16
  concentrators: anyone who sees the broadcast PADI could refuse without
  end (the review's finding 6). A refusing PADS comes from the
  concentrator asked alone, and ends the attempt as
  `Failure::SessionRefused`, dialled again after a refusal's waits (30 s
  doubling to 5 min): a concentrator that refuses the session at once --
  one that allows one session a line, say, until it times the old one out
  -- is not asked again at the speed of a round trip.
- **A larger payload not agreed** in discovery is reported as
  `Notice::LargerPayloadRefused`, as a probe that never came back is.
- **Ending:** a PADT is honoured in every phase. It counts only when it
  comes from the session's concentrator, to this card, for this session;
  any other is a forgery or somebody else's.
- **A session left behind** after a crash or a power loss (Q-6) is ended
  with one PADT before the first discovery. `Established::left_behind()`
  gives the reconciler what to keep: the router pair shares it.

### LCP

- **MRU:** 1492. With RFC 4638 and a concentrator that agrees, 1500. The
  MTU is reported as at most 1492 until a full-size Echo probe has come
  back; there are 3 tries. A concentrator may ask for any MRU from 576 --
  the datagram every IPv4 host accepts (RFC 1122 §3.3.3) -- to ours; one
  below is Naked up to it.
- **Rejects quote no more than the concentrator receives:** a
  Protocol-Reject and a Code-Reject are cut to its MRU (RFC 1661 §5.6,
  §5.7), 1492 until LCP agreed one.
- **Magic number:** a random magic number, a fresh one drawn for each
  packet that may need one. A loopback is recognised after 5 sightings of
  our own number.
- **Echo:** sent only when the kernel says nothing came for an interval
  (`EchoDue`). The line is declared dead after the configured number of
  failures.
- **Echo turned off:** a peer that Code-Rejects Echo is not echoed again.
  Echo is also turned off by Q-9, which needs these conditions together:
  - as many echoes unanswered over the session as would declare the line
    dead, counted across the line's idle spells;
  - none ever answered;
  - traffic arriving all the same.

  One lost reply is no such sign.
- **Time-Remaining** (RFC 1570) is reported with the session's age; the
  concentrator's own message is escaped.

### The method: A-7 and M4.29

| The concentrator asks for | The client answers |
| --- | --- |
| CHAP with MD5 | Agreed. MD5 is OpenSSL's, through `atomos-cryptography::chap`, the policy's row `PppAuthentication` (`Profile::Chap`, EX-5): never ours. |
| PAP | Naked toward CHAP-MD5. With `Pap::Acknowledged` (the settings' `pppoe-password-in-the-clear`; since 2026-12-23 `Authentication::ChapAndPap`, item 7's note), it is agreed only when the concentrator asks for it again. |
| MS-CHAPv1, EAP (any) | Never agreed (M4.29): Naked toward CHAP-MD5, and when CHAP is refused too, the session fails. The failure names the method. |
| MS-CHAPv2, anything else | Not spoken (Q-547): Naked toward CHAP-MD5. |

**A failed negotiation names the method and the acknowledgement.**
`Failure::MethodRefused` carries the method the concentrator insisted on.
Where that method is PAP and PAP was not acknowledged, the failure's text
says which acknowledgement would allow it. Acknowledged PAP is never such a
refusal: it is Naked once so that a concentrator that takes either gets
CHAP, and agreed when asked again -- once meaning a Nak that was sent: a
request Rejected for another option suggested nothing. Of two methods
agreed in one request,
CHAP with MD5 is taken. A method refused on the way to an LCP that then
opened names nothing: LCP leaving Opened forgets it (`renegotiated`)
before the ending is named -- the review's finding 4, held by a test.

**Failures are reported in this order:**

1. stopped -- a Stop outranks whatever was closing the link already, a
   renewal or the concentrator's request, so a stopped client never dials
   again (a Start that came while it closed dials it once it has);
2. renewed -- a renewal is dialled again at once, whatever LCP was
   negotiating when it was asked for;
3. a method the policy refused;
4. the cause of the failure;
5. LCP's own reason for giving up.

The password is never sent except in a PAP Authenticate-Request that was
acknowledged, and only while the method runs: a timer that expires after
it succeeded sends nothing; and it is never printed. A property test
checks this over any sequence of events, with a concentrator's steps
weighted so that sequences reach the method and IPCP. The `dial_pppoe`
fuzz target checks it too.

A concentrator's Terminate-Request ends the link only in Opened. While LCP
negotiates, the table answers it and the negotiation goes on, so what ends
the session later is named for what ended it.

### IPCP, and IPv6CP refused

- **IPCP:** the address and the concentrator's address.
- **Name servers:** asked for and reported, or dropped by Q-8 for
  concentrators that refuse them.
- **IPv6CP is never opened** (the review's finding 2, option b): atomos is
  IPv4 inside and outside (F06), and Q-570 keeps a router's uplink to a
  provider "outside" until the owner says otherwise. A concentrator's
  IPv6CP is Protocol-Rejected, as pppd's `noipv6` does, and that it was
  offered is reported once a session (`Notice::Ipv6Offered`) -- what the
  owner's open question about such uplinks can be answered from.
- **IPCP that agreed no address of ours** is closed rather than left
  Opened; the link ends with `NoNetwork`.
- **`Withdrawn`** is reported only where IPv4 was said up.
- **DS-Lite:** IPv4 refused -- IPCP Protocol-Rejected, or its IP-Address
  Configure-Rejected -- with IPv6CP offered in the session, before or
  while the link closes, is `Failure::Ipv6Only`: a DS-Lite line, which
  atomos cannot carry. It is redialled after 30 min ±20 %. IPv4 refused
  without IPv6CP is `Rejected { Ipcp }`. IPCP given up otherwise --
  unanswered, never agreeing -- is that failure, with the waits of a
  failure, whatever was offered: a dual-stack line whose concentrator lost
  its address pool or its RADIUS is no DS-Lite line (the review's
  finding 1).

### Ending and dialling again

| How the session ended | Redial |
| --- | --- |
| `Renew` | One Terminate-Request, a wait of two round trips plus 100 ms, then PADT and PADI at once: one path for a forced and a manual renewal. |
| The provider ended it (Terminate-Request, PADT) | At once after a stable session (60 s of IP). Otherwise at once the first time, and as a failure after that. |
| A failure | 1 s doubling to 60 s, ±20 %. |
| A refusal (a refusing PADS, the method, the password) | 30 s doubling to 5 min. |
| A stable session | Resets the counts. |

**Amended 2026-12-27** (block dialrefused; [decision
0032](0032-networkmanager-asks-the-keyring.md), amended the same day): the
refusal rule's numbers are `atomos-pppoe`'s `redial` -- the first wait, the
longest and the spread -- no longer the client's own constants, so that
the keyring, a machine's program that reaches no network crate, paces the
sessions NetworkManager dials by the same refusal rule, and the provider's
tests count a machine's tries by it. The waits themselves, after a failure
and after a refusal, are the one doubling backoff's (`atomos_serving::Backoff`,
its pauses spread by a share either way, the caller drawing the number), no
second doubling beside it (coretech-r63 E-4, coretech-r83 A-1). The
client's behaviour is unchanged.

`Fact::Ended` carries:

- the failure;
- the redial;
- the session's age, a deadline fact for the reconciler and for M21.33's
  scheduled renewal.

### The quirks list

| Quirk | What the client does |
| --- | --- |
| Q-1 | The concentrator that carried IP last is preferred. |
| Q-6 | A session left behind is ended with one PADT. |
| Q-8 | Name servers a concentrator rejects are dropped from IPCP's request. |
| Q-9 | Echo is turned off for a concentrator that answers none, while the line carries traffic. |
| RFC 4638 | MRU 1500 is offered only where the card carries 1508 bytes, and believed only after a probe. |

### Tests

Every test kind (§7):

- **Unit and integration tests:** the table against the RFC's text, the
  negotiator's counters and timers, and 80 client scenarios through the
  public face.
- **Property tests:**
  - random event sequences;
  - two negotiators over a lossy link, which open or give up and never
    stall;
  - the layer going up and down in turn.
- **End-to-end tests:** against the provider simulator over a Unix
  datagram pair.
- **Breakers:**
  - a rogue AC;
  - a forged PADT;
  - a CHAP downgrade to PAP, MS-CHAPv1 and EAP;
  - an LCP loop of Naks;
  - a magic-number loopback;
  - what two independent reviews and a self-review found, each failing
    without its fix.
- **Fuzz targets:** `read_ppp_packet`, `read_pppoe_frame`, `dial_pppoe`
  (the client under any event sequence) and `negotiate_ppp` (two automata
  under loss, duplication and random packets).
- **Interoperability:** against rp-pppoe 4.0 with pppd 2.5.2, and against
  accel-ppp, over packet sockets (`atomos-syscall`'s `SocketAddrLink`) in a
  lab guest (measurement 0134).

## What the reconciler's block needs (M21.4, M21.5, M21.9's other half)

The client reports facts; the reconciler turns them into the kernel's
objects. Left for the block that has the Network Manager's transactions and
descriptor store:

1. **Discovery's socket.** A packet socket (`AF_PACKET`, `SOCK_RAW`,
   `ETH_P_PPP_DISC`) bound to the card. Frames from it become
   `Event::Discovery`; `Action::SendDiscovery` goes to it.
2. **The session.** On `Fact::Discovered`:
   - `socket(AF_PPPOX, SOCK_STREAM, PX_PROTO_OE)`;
   - `connect` with `sockaddr_pppox` (session, concentrator, card);
   - `PPPIOCGCHAN` on it;
   - `/dev/ppp` opened, `PPPIOCATTCHAN` for the channel's PPP packets.

   The channel's packets become `Event::Ppp`; `Action::SendPpp` is written
   to it.
3. **The unit.** `/dev/ppp` opened again, `PPPIOCNEWUNIT` and
   `PPPIOCCONNECT`.
   - **Kept across sessions:** the unit is kept across a renewal (the
     research's §4.1). The outputs allow it, since an `Ended` with redial 0
     is followed by a `Discovered`. Keeping the unit keeps the interface's
     index, its routes and its firewall sets.
   - **MTU and MRU:** `PPPIOCSMRU` and the MTU from `Fact::Link`.
   - **NPMODE:** IPv4's set from `Fact::Ipv4`, back to `NPMODE_QUEUE` on
     `Withdrawn` during a renewal and to `NPMODE_DROP` on `Ended`.
4. **The watch.** `PPPIOCGIDLE` gives `received_idle` for
   `Event::EchoDue` when `Timer::Echo` expires.
5. **The descriptor store.** It holds the discovery socket, the PPPoX
   socket and both `/dev/ppp` descriptors across a restart of the manager,
   together with `Established::left_behind()`. A restarted manager resumes
   the session or ends it with that PADT. The router pair shares
   `LeftBehind` so that the member taking over ends the other's session
   (Q-6).
6. **Persistence:**
   - the preferred concentrator (`Settings::preferred`, Q-1), from the
     `Discovered` of a session that carried IP: shown in `Explain`, and
     clearable by the operator, since a rogue concentrator can earn it
     (above);
   - a refused larger payload (`Notice::LargerPayloadRefused`), so that it
     is not offered again on that line.
7. **Configuration:**
   - A-7's acknowledgement in the schema: `pppoe-password-in-the-clear`, a
     warning by the risk analysis.
   - `ms_chap_v2` leaves `networks[].authentication` (Q-547).
   - Q-8 and Q-9 as per-line quirks.

   *2026-12-23, block pppmethods (Q-547's answer, archreview-r39 R39-1):
   the first two built for the configuration and the profile writer every
   image runs today. A session's methods are one type,
   `atomos_network_plan::Authentication` -- CHAP alone, the standard, or
   CHAP and PAP, written `pap` -- with the word
   `atomos_network_plan::PAP_ACKNOWLEDGEMENT` beside it, which the
   catalogue's entry and this client both read; the client's own `Pap`
   setting became that type. `pppoe-password-in-the-clear` is a held finding
   raised once for the network that writes `pap`; `chap` written is refused
   as the standard written and `ms_chap_v2` at its line. NetworkManager's
   profile refuses EAP, MS-CHAPv1 and MS-CHAPv2 always and PAP unless the
   set admits it; with PAP admitted pppd agrees to it whenever the
   concentrator asks for it first, where this client Naks it once (the
   table above), until 12-netswitch ends pppd. The engine's reading of the
   configuration and Q-8, Q-9 stay with 46-pppconfig.*

   *2026-12-30, block 46-pppengine (46-pppconfig folded in): the engine
   reads the plan's `atomos_network_plan::Authentication` from its call
   (`Line.authentication`) and hands it to the client as it is; the
   password is never in the call -- the call names the credential, which
   the engine reads from its own credentials directory before it is
   confined. A property test holds that no configuration admits PAP
   without `pppoe-password-in-the-clear` acknowledged
   (`atomos-config`, `no_configuration_admits_pap_without_its_acknowledgement`).
   Q-8 and Q-9 as per-line settings are not built: the client already does
   both of itself, from what the concentrator does -- a rejected name
   server is dropped from the next request, and Echo is turned off for a
   concentrator that answers none while traffic flows (the quirks list
   above) --, so a setting could only turn the right behaviour off.*

   *2026-12-30, the coordinator's ruling on the block's review (16:50):
   Q-8 and Q-9 are no settings -- the client adapts to both by what the
   concentrator does --, and REQ-NET-178 is withdrawn. A-7's
   acknowledgement stays as it is. The schema, the manual and `atomos
   validate` say what is built: the methods and their acknowledgement, and
   that the two quirks need no word.*
8. **Confinement:** the engine's seccomp filter. The client needs only
   `sendto`, `recv`, `ioctl` (the four PPP requests) and `poll` on
   descriptors it is handed.
9. **M21.33:** the scheduled session renewal (Q-588): automatic wherever
   a deadline is learnt from the line's behaviour and RFC 1570's
   Time-Remaining, on by default, with one optional field per PPPoE
   network -- a window or `never`. It drives `Event::Renew` and learns
   from `Ended.age` and `Notice::TimeRemaining`.
10. **Randomness:** the engine's `Randomness` over `atomos-syscall`'s
    `random::fill`, which waits at boot until the kernel's pool is ready.

*2026-12-30, block 46-pppengine: items 1 to 4, 8 and 10 built, item 2's
split changed; items 5 and 6 left. Decision 0139 hands an engine its
descriptors beside its one call alone, and a session's channel exists only
after discovery and dies with each session -- so an engine cannot be
handed its channel. What is built instead:*

- *The engine is handed three descriptors at its one call
  (`Slot::Discovery`, `Slot::Session`, `Slot::Unit`): discovery's packet
  socket (item 1), a packet socket of `ETH_P_PPP_SES` bound to the card
  whose filter passes the PPP control protocols alone (`0x8000` and above;
  the data is the unit's), and a copy of the line's unit. The client's
  session frames are read and written on that socket
  (`atomos_network_pppoe::frames::SessionFrames`: only frames from the
  session's concentrator to the card in the session are read), not on a
  channel; the kernel's PPPoE carries the same session's data to the
  unit.*
- *The reconciler alone opens `/dev/ppp` and `AF_PPPOX`
  (`hosting::line`): the unit is made once, before the line's first
  engine, and kept across every renewal, every engine that ends and every
  card that goes down; on `Discovered` the reconciler connects the
  `PPPoX` socket, attaches its channel and connects it to the unit; it
  sets the MRU from `Fact::Link` and IPv4's mode: pass on `Ipv4`, by a
  session the kernel still carries, and drop on `Withdrawn` and `Ended`
  (the socket closed). Item 3's `NPMODE_QUEUE` during a renewal is not
  taken: the kernel drops what a unit in that mode is to send as it does
  in `NPMODE_DROP` (`ppp_start_xmit`, Linux 6.12), so it would change
  nothing. The kernel's PPPoE ends every session of a card that goes
  down or changes its address or MTU while the engine's control packets
  go on by its own sockets; the reconciler asks the session's socket
  (`PPPIOCGCHAN`) at each look at its engines and before IPv4 passes, and
  a session the kernel ended ends its engine, the next dialling anew. The
  MTU waits for the unit's link to be the model's (the session's
  addressing).*
- *The engine asks its copy of the unit only `PPPIOCGIDLE` for the watch
  (item 4); its filter admits `ioctl` with that request on that slot
  alone, `sendto` on the two packet sockets alone, and `getrandom` (item
  8; `data/engine-system-calls`).*
- *A line's engine ends with its connection without a PADT, leaving the
  session to the kernel; the next engine takes it up
  (`Client::resume`, LCP negotiated anew on it, RFC 1661 section 4.3) --
  item 5 within one reconciler. Each session has an engine of its own,
  apart from the link's neighbours. A connection carries its one call:
  a renewal and a hang-up come as calls of their own with their callers
  (M21.33, a reload of the plan).*
- *Left, then: item 5 across a restart of the reconciler, item 6, the
  session's addressing in the model, the password's way from the vault to
  a line's engine -- by a template of the lines' own, so that no engine of
  a link's neighbours is handed a line's credential --, and the QEMU
  claims.*

*2026-12-30, the coordinator's ruling on the block's review (16:50):
design B above is ratified -- items 2, 3 and 8 stand as amended here, and
REQ-NET-168, 169, 170 and 179 as reworded. Why: the engine gains no reach
by it, since it can already write any frame on the raw sockets it is
handed, and decision 0139's one hand-over beside the one call stays as it
is; the alternative, a second call that hands the channel after
`Discovered`, would amend 0139 for nothing the engine needs.*

*2026-12-30, the block's fix round (the review's findings 2, 3, 4 and
10):*

- *Item 5 within and across a restart of the reconciler
  (`hosting::kept`): each line keeps its unit, its session's `PPPoX`
  socket and a record in systemd's file-descriptor store under names of
  its network's (`line.<network>.unit`, `.session`, `.record`), each kept
  anew as it changes. The record is the call the line's next engine would
  be made -- the session the kernel carries, the concentrator preferred,
  a session left behind and the card's hardware address --, read back by
  the engine interface's own reader, so that no form of its own is kept.
  A restart takes them up (`Engines::take_up`): the unit kept, and with
  it the network card's index, its IPv4 dropped until the next engine
  tells it carried; the session resumed where the kernel still carries it
  on the same card. The discovery socket and a second `/dev/ppp` are not
  kept: the reconciler makes a line's packet sockets anew for each engine,
  and holds no channel's descriptor of its own (design B). The service's
  unit holds the model's two and three for each line
  (`FileDescriptorStoreMax=`, REQ-NET-325).*
- *Q-6 within one machine: a session the kernel lost -- its card gone,
  down, made again or another, the kernel ending it while an engine
  serves, before the next engine resumes it, or at a restart -- is kept as
  the next engine's `left_behind`, which ends it by its PADT before its
  PADI, so that a concentrator of one session a line answers the redial.*
- *Item 3's MTU: on `Fact::Link` the unit's network card's MTU is set
  (`SIOCSIFMTU` on `ppp<number>`, through an `AF_INET` datagram socket)
  beside its MRU: the kernel leaves a unit at 1500.*
- *The line in a machine (the review's finding 4; atomos-testkit's
  `qemu::pppoe_line`, a guest of Debian's kernel dialling the provider
  simulator through the shipped engine, confined): a line comes up by CHAP
  and its unit takes the session's MTU; an engine killed is followed by one
  that resumes the session the kernel carries, with no PADI of its own and
  no PADT, the unit and its index kept; a session the concentrator ended
  is dialled anew on the same unit; a concentrator insisting on PAP is had
  only where the network admits PAP. Two facts of the kernel and of
  OpenSSL it found, both mended in the block: a `PPPoX` socket answers a
  network card's request (`SIOCSIFMTU`) with `ENOTTY` -- `pppox_ioctl`
  passes none on -- so the MTU is asked through a datagram socket of
  `AF_INET`; and OpenSSL reads its configuration's file at its first
  digest, which a confined engine may not open, so a line's engine
  computes one CHAP response before it is confined. The list of item 8 is
  the confined engine's trace in that guest: beyond the engine's own list
  it made `getrandom`, `ioctl` and `sendto`, and nothing else.*
- *Item 6, in part: the preferred concentrator is kept across engines and
  across a restart (the record). Not built: showing it in `Explain` and
  its clearing by the operator, which need the line in the model -- cut
  by the coordinator's ruling ("say where you cut"), carried by M21.9
  with the session's addressing in the model --; and a refused larger
  payload kept, which nothing can be until the plan says a card's MTU and
  the line offers it (RFC 4638, M21.9).*
- *Item 8: the engine's list is keyed by the slots its call hands it
  (roadmap M21.6): a line's calls are in a list of their own
  (`data/engine-line-system-calls`), added with their restrictions only
  where the call hands a line's three slots, so that an engine of a link's
  neighbours may make none of them.*

*2026-12-31, block netaround2 (roadmap M21.25, part 2 of 3; [decision
0032](0032-networkmanager-asks-the-keyring.md) as amended 2026-12-31): the
password's way from the vault to a line's engine. The call names no
credential any more (`Line.password` is gone): the reconciler asks the
keyring for the secret of the line's network before it starts each of the
line's engines, and hands the sealed memory file the keyring answers with at
a fourth slot of a line's, `secret` (`Slot::Secret`), which the engine reads
-- at most `serve::LONGEST_SECRET` bytes -- before it is confined, and
closes; no call on it is allowed after. Only a line's call hands that slot,
so no engine of a link's neighbours is handed a line's password, without a
template of the lines' own. No engine of a line is started before its
password is answered. The engine takes the bytes the vault holds as they
are, as NetworkManager's agent handed them, where the credential's reader
of before dropped one line ending at its end.*

## Follow-ups

- **The simulator on the shared automaton (roadmap M21.34).**
  `atomos-provider-simulator`'s LCP and IPCP become a `Negotiator` with
  concentrator-side `Options`, so that the test side's negotiation is RFC
  1661's table too: one LCP and IPCP, not two (the review's finding 9).
  Its frame codec is already the protocol crate's. **Built 2026-12-24**
  (providersim): `negotiation::concentrator::{LinkOptions, AddressOptions}`
  -- the method asked first and the methods verified, the MRU asked and
  the payload the line carries, the magic number, the address handed out
  and the name servers (none: quirk Q-8's Reject) as data; the simulator's
  LCP begins on the machine's first word in the session, its Restart
  timers run on its own clock, nothing but LCP is read before LCP is open
  and nothing but LCP and the method before the machine proved who it is
  (RFC 1661 sections 3.3 and 3.4); its sessions with the client read as
  before, held by a transcript recorded from the hand-written simulator
  (`docs/specification/pppoe.md`, REQ-PPPOE-1 to 11). What a peer other
  than atomos's client sees changed where the hand-written exchanges were
  laxer than RFC 1661 -- and such a peer is the acceptance tests' own:
  today's images dial with pppd through NetworkManager until 46-pppengine
  puts the client in, so `atomos test`'s and the acceptance tests'
  behaviour is held against pppd by the QEMU tests that dial the
  simulator (`atomos_test_stands_a_provider_in_front_of_a_network_the_image_dials`,
  `a_machine_dials_again_when_its_provider_hangs_up_or_its_line_dies`,
  `a_virtual_machine_opens_its_vault_from_its_hypervisor` by PAP, and
  `a_machine_asks_for_its_vault_s_passphrase_until_it_is_the_one` by
  MS-CHAPv1 declined, then PAP). What changed: an LCP option the provider
  does not take is Rejected and an MRU above the line's Naked; IPCP is
  up once both requests are acknowledged; Echo-Requests are answered in Opened alone; a Reject
  of the method ends LCP by a Terminate-Request; a machine that keeps
  suggesting a method the provider does not verify is asked again until
  the negotiation is given up; a protocol it does not speak is
  Protocol-Rejected once the machine proved who it is, not before; and a
  Protocol-Reject of IPCP or LCP by the machine ends that layer. A
  departure recorded by the coordinator's ruling of 2026-12-24 (decision 2
  (a)): `tests/concentrator.rs`'s bring-up negotiates LCP before PAP and
  both IPCP requests, its assertions unchanged -- the old helper spoke PAP
  before LCP, which RFC 1661 section 3.3 forbids, and a lax path for it
  would be a second way.
- **Interoperability as a gate (roadmap M21.26).** `interoperability.rs`
  runs only in a lab guest today. M21.26's matrix (rp-pppoe and accel-ppp,
  QEMU tier) runs it as its gate (the review's finding 11).
- **A faster first request.** accel-ppp listens about 20 ms after its PADS.
  Where our first request is lost and accel's arrives before our first
  expiry, the 200 ms timer still decides (measurement 0134, about 180 ms
  of accel's median). A retransmission gated on the round trip (our
  request older than two round trips) would remove that. It needs the
  negotiator to know the time; left until a real line shows it matters.

## Consequences

- pppd, its rp-pppoe plugin and their configuration leave the image with
  M21.27; until then, NetworkManager's PPPoE profile is what runs.
- A provider that demands MS-CHAPv2 cannot be dialled until Q-547 is
  answered. *(2026-12-23: answered (1) (a) -- such a provider cannot be
  dialled until one is named; block pppmethods.)*
- A dual-stack provider's IPv6 is refused on the line; a DS-Lite line is
  named and not carried.
- Each PPPoE session costs the image no C parser.
