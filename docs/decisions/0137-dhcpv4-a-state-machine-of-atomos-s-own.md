# 0137 -- DHCPv4 is a state machine of atomos's own, private by default

**Date:** 2026-12-20 · **Status:** proposed (roadmap M21.8, within the
owner's decisions A-1 to A-10 of 2026-12-17 and 2026-12-18 and the owner's
rule of 2026-12-18 on whose network is whose; numbered for QA to renumber)
· **Paragraphs:** §3, §5, §7, §14 · atomos-coordination
`research/atomos-network-manager.md` sections 4.4, 6.4, 6.5, 7.1 and 11.1
row 21.8, and `research/strands/protocols.md` sections 2, 3 and 10

> **Amended 2026-12-25** (M0.129 fix round 1, the review's pair 13): the
> "stationary" grounds of Q-539 (the coordinator, 2026-12-20, answering
> the block dhcp) are superseded by the owner's word of 2026-12-23 08:28,
> recorded on roadmap M21.8 and M0.138: whether a device is a server or a
> desktop, stationary or mobile, cannot be known, and nothing is built on
> that distinction -- an owner's decision over the coordinator's. What
> remains is the owner's rule of 2026-12-18: a network is the project's
> own only by a cryptographic proof (802.1X), on every machine; the plan's
> declaration of a wired network makes it the machine's own on none.
> Where this record says otherwise (Context, point 2, Consequences), this
> note holds.

## Context

The atomos Network Manager replaces NetworkManager on every image (A-1).
Every machine that learns its address on a link -- on a hotel's network,
on the uplink of the networks it serves, on a network the plan declares --
needs a DHCPv4 client. NetworkManager's is n-dhcp4, which asks for its old address
on every network it joins, gives up after four tries and waits five
minutes (an uplink stayed offline three minutes after its server came back,
measurement 0059), tells every network its host name, and puts the routes
a server names into the main table, where a rogue server's route to a
network precedes a full tunnel's rule (TunnelVision, CVE-2024-3661).

Three programs speak DHCP on atomos's side: the Network Manager's engine of
a link (M21.6), `atomos-testd`'s server, which a breaker or the prober
stands for in a test, and the installer's probe of the internet lines
(M8.22). Each had, or would have had, a parser of its own.

The owner's rule of 2026-12-18: a network is the project's own only by a
cryptographic proof, such as the 802.1X server's certificate -- never by
its SSID, its gateway or anything else a network can say of itself. The
coordinator's answer to Q-539 (2026-12-20), as amended 2026-12-23: a
wired network the plan declares counts as the project's own where the plan
places this machine on it (its address there is the plan's), on every
machine alike; every other network is the project's own by 802.1X alone.
*(Amended 2026-12-25: superseded -- own only with 802.1X on every machine;
see the note at the top.)*

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of
machine cannot be known and nothing is built on it): the answer to Q-539
first split a declared wired network by the machine's mobility -- own on a
stationary machine, foreign on a mobile one without 802.1X. Whether a
machine moves is known to nothing in a configuration or its hardware, and
decision 0201's amendment of 2026-12-22 had already rejected "a machine
marked portable" and "a 'stationary' machine that is moved" as heuristics
wrong at their edges. Mobility is gone from this record, from
`privacy::Grounds` and from the roadmap (M21.37 not taken): one rule on
every machine -- a declared wired network on which the plan places this
machine is its own, an 802.1X server certificate as before, and every
other network foreign (RFC 7844). The risk this accepts, said: the plan's
word is no cryptographic proof, so a machine plugged into a stranger's
cable that looks like the declared network tells it its host name and its
DUID -- the price of the plan's own lease names (decision 0076) until
802.1X proves the network. Whether the owner takes it or wants 802.1X
alone is his open question (rolesweep Q1); 802.1X alone is the `Declared`
arm removed and nothing else.

## Decision

1. **One crate, `atomos-dhcp`, that decides and does nothing.** The codec
   (`message`, `option`, `name`, `search`, `datagram`, `arp`), the client
   of one link as a state machine (`client`), the option policy (`lease`),
   the privacy of each network (`privacy`), conflict detection (`acd`),
   IPv4 link-local (`link_local`) and the Public Suffix List (`suffixes`;
   since decision 0207 the leaf crate `atomos-publicsuffix`, which the
   time service reads it with too).
   No socket, no clock, no randomness of its own: the engine hands the
   client what it heard and the time on the boot clock (`CLOCK_BOOTTIME`,
   which counts a suspended machine's time, so a lease that ran out during
   sleep is known to have run out), and does what it answers -- sends,
   wakes it, probes an address, reports a lease. `atomos-testd`'s server
   and frames move onto the codec; the installer's probe takes it with
   M8.22. It depends on `atomos-journal` alone, to say a refused option
   with its causes.
2. **Whose network it is, and what the machine tells it**
   (`privacy::Standing`). `Own` only with a `Proof` (`Proof::of`) -- the
   SHA-256 of the 802.1X server's certificate the supplicant verified
   (M21.13), on any machine and link, or the plan's declaration of a wired
   network on which it places this machine, its address there the plan's
   (Q-539; *amended 2026-12-25: no longer, see the note at the top*) --
   and the machine's identity there; `Foreign` otherwise: a
   cable to a network the plan does not place this machine on, any
   machine over the air without 802.1X, whatever the network says. On a
   foreign network RFC 7844's anonymity profile: the card's address
   randomised by the Network Manager before the client starts (locally
   administered and unicast, the engine's, M21.6), the client identifier
   type 1 and that address, no host name, no largest message size, no
   Rapid Commit, the fewest options asked for, and the options and the
   list of options asked for each in an order drawn as a transaction
   begins -- its retransmissions alike, as one that differed from its
   first would tell a randomising client apart -- (RFC 7844 sections 3.1
   to 3.7). On its own network: the identifier of RFC 4361 (type 255, the
   interface's identity association and the machine's DUID-UUID, RFC
   6355), the largest message the link carries, its host name where the
   machine has one, Rapid Commit (RFC 4039), and the options in the order
   of their codes.
3. **The client** (`client::Client`), as RFC 2131's state diagram, with
   these choices:
   - the first discovery after a moment of up to 50 ms, not the RFC's one
     to ten seconds a machine would wait on every boot;
   - discoveries sent again at 2 s doubling to 64 s, plus up to a second at
     random, **as long as the link is up** -- never given up; after three
     unanswered the engine is told (`Output::Unanswered`), which IPv4
     link-local may follow; the broadcast flag from the third on, as some
     bridges drop a unicast offer;
   - a request sent four times before the client discovers anew, each
     saying the seconds of the discovery whose offer it answers (RFC 2131
     section 4.4.1), as a standby server answers by them; a decline and a
     release say none (table 5);
   - INIT-REBOOT only for an address the engine remembers -- handed in
     only where the network was recognised and the card's address is the
     same --, broadcast, falling back to a discovery after one second
     unanswered, and never for a lease that ran out or was released;
   - renewing from the server after T1 and rebinding from any after T2,
     each retransmitted at half the time left and a minute at least (RFC
     2131 section 4.4.5), never past the next deadline; T1 and T2 each as
     the server says it where it keeps 0 < T1 < T2 < the end with the
     other -- said or the RFC's default, half and seven eighths --, its
     default where not, each left out said under its own code; both
     brought forward together by one random share of up to a twentieth, so
     that they stay in order;
   - a refusal (`DHCPNAK`) loses the lease, and the client discovers at
     once the first time, then after 2 s doubling to 64 s;
   - a reply is the client's only by its card, its transaction and, where
     the server echoes it, its client identifier (RFC 6842 section 3); an
     acknowledgement only by the server that offered and the address
     offered, and while renewing an answer -- an acknowledgement or a
     refusal -- only by the lease's server, naming itself, which alone was
     asked;
   - **FORCERENEW refused** (RFC 3203 asks it authenticated; atomos
     authenticates nothing of DHCPv4; CVE-2020-13529);
   - the carrier lost keeps a lease (the kernel keeps the address) and
     pauses a client without one, and abandons a probe, which without a
     carrier never ends -- the lease held keeps its times, renewed, rebound
     and lost at its end; the carrier back asks for the held address by
     INIT-REBOOT and **probes it whole**, whether a server confirms it or
     nobody answers, as a link newly connected must (RFC 5227 section 2.1:
     another host may hold it now, and a server's word is no probe); where
     nobody answers and nobody else holds it, the lease is kept as it was
     -- DNAv4 (RFC 4436) comes with M21.14;
   - another network (the engine's fingerprint changed) loses the lease,
     and the client takes that network's configuration -- the card's
     address there, whose network it is, what is remembered of it --
     before it sends anything, so that nothing told the last network is
     told the next; a forgotten network is given its lease back
     (`DHCPRELEASE`) and nothing else ever is.
4. **Conflict detection by the authority over an address**
   (`acd::Authority`, RFC 5227, the research's rule set of section 3.4),
   which the plan and the client decide and nothing guesses: an address
   the machine is the network's authority of is used at once, never
   probed, defended without end; a lease handed out (`Learnt`) is probed
   -- three probes within 0.45 s, faster than the RFC's seconds, as
   section 1.3 allows -- and announced twice 100 ms apart, as is every
   address asked for again by INIT-REBOOT, remembered or held as the
   carrier came back (another host may have taken it while the machine was
   away); the lease the card holds, which its server confirmed while the
   link stayed up (renewed or rebound to the same address: `Confirmed`),
   is used and announced at once; a manual address of a network the
   machine is not the authority of is probed and given up on a conflict. A conflict the
   probe of a lease finds declines it (`DHCPDECLINE`) and the client
   holds ten seconds, a minute from the tenth conflict on.
5. **The option policy** (`lease::Lease::of`): a lease without a server
   identifier that is a host's unicast address -- not the unspecified,
   loopback, link-local, multicast or broadcast address, to which renewals
   and the release would go: on a machine that serves the network its own Kea --, a lease time, a
   host's unicast address -- not its network's own or broadcast address,
   where the server says the mask -- or a sane mask (/8 to /32,
   classful where none is said) is refused; a lease shorter than 20 s is
   held for 20 s. Option 121 over option 3 (RFC 3442: a server that sends
   both means 121), a malformed 121 discarded whole; option 249 (the same
   routes, Microsoft's code) on the project's own network alone; no route
   wider than a /8 -- `0.0.0.0/1` and `128.0.0.0/1` are TunnelVision's
   default in disguise, and the plan's ways out decide the default, no
   server --; on a network the plan makes no way out, no route beyond the
   private ranges (RFC 1918, RFC 6598), as such a network is no way to
   the internet and its table is asked before the ways out's (6); one
   route to a destination; routes wider than the lease's network taken
   into its table, where (6) weighs them against every other table's; the
   MTU between 576 and what the card carries (1,280 at
   least where the link carries IPv6); at most sixteen name servers, NTP
   servers and routes; NTP's servers kept on the project's own network
   alone, shown and never handed to the clock (atomos keeps time by NTS
   alone, Q-243); the captive
   portal's API (RFC 8910) only over HTTPS and only on a foreign network;
   option 252 (WPAD) and 108 (IPv6-only, M21.28) never asked for; and
   every option left out is recorded with why (`Lease::left_out`).
   *(Note 2026-12-31, leaseprivate, finding acts-r5-1, the study
   leasewayout: the private ranges are one list,
   `atomos_ip_address::private_blocks`, which this policy and the profiles
   of today's path both draw from. On NetworkManager's path, which takes
   every route a server sends, this rule is rendered by the rules' order
   and selectors instead of a filter: the network's lease's routes and its
   own prefix in a table of its own, 2000 and its place among the learnt
   networks by name, asked by a rule per private block -- `to K`, passing
   over every route of the table shorter than K (`suppress_prefixlength`
   len(K) - 1) -- and one for the network's written `range`, after `main`
   asked without its default (`atomos_network_plan::learnt_routing`;
   docs/modules/networks.md). For one network that is no way out, the two
   paths answer every destination alike for every set of routes this policy
   takes at all; they differ, none of it making a way out, where
   NetworkManager takes what this policy refuses: (a) a seventeenth route
   and later; (b) a route through a router no host may be; (c) option 249
   off the project's own network; (d) option 33's classful routes, a
   private one answering inside its block; (e) two networks that are no way
   out, the first asked answering the other's site by a wider private
   route, which (6) refuses; (f) on a machine with places, a lease route
   wider than a route a place's table holds, used outside that route, which
   (6) leaves out whole; (h) inside the network's own subnet, a narrower
   lease route, answered through its router by NetworkManager's table and
   on the link through `main` by this policy's. Each is pinned by a test
   of its own (crates/atomos-network-manager/tests/aside.rs). The premise
   above -- "its table is asked before the ways out's" -- did not hold for
   a machine's one way out without a place named before the network: its
   default, in its own learnt table, was asked first by the order of names
   (the study's F2). It is asked after every network that is no way out
   now, from 32,844. What neither path keeps: R0 and this policy's order
   let the machine's own routes answer first only where `main` holds one
   narrower than its default, so a private or shared-space address the way
   out reaches by its default alone -- a resolver an LTE or carrier-grade
   NAT provider's lease names in `10.0.0.0/8` or `100.64.0.0/10` -- is
   answered by a lease route of a network that is no way out inside that
   block, where its server sends one. That makes no way out, but takes the
   resolver's upstream in private space; it is named in
   docs/modules/networks.md, and the claim `networks:no_way_out` looks up
   each resolver the way out's lease names (the coordinator's ruling of
   review 2's decision 3, 2026-12-31).)*
6. **Per-link tables against TunnelVision.** The intended state puts a
   lease's routes in a table of the link's own, never `main`: a way out's
   place's table where the plan gives one, otherwise table `2000 + n`, the
   `n`th learnt network's, asked by a rule at `32800 + n` -- after `main`
   (32766), so that a route the plan wrote or the kernel made for a subnet
   is asked first, and before every way out's place (33000 on). The
   default route only where the plan makes the network a way out; a route
   to a router off the lease's network on the link before the default
   through it; one route to a destination, the first, as two in one table
   at one metric are one to the kernel. A full tunnel whose rule is asked
   before `main` -- as WireGuard's full tunnels are -- thus precedes
   everything a server says; a tunnel whose routes are in `main` alone
   would not, and the ways out's tunnels (M21.10) are built the first
   way.

   **A lease's route never outranks another table's.** Rules are asked in
   order and the first table with a route answers, so no rule's place
   gives the longest prefix across tables: a lease's table asked at
   32,800 would carry a narrower subnet a split tunnel keeps in its way
   out's place, asked from 33,000. Where tunnels' subnets live today: the
   kernel's prefix route of a WireGuard link's address in `main`, asked
   before every lease; the plan writes no other route of a tunnel, and a
   place's table holds its default alone. M21.10 will write a split
   tunnel's subnets into its place's table, so the intended state holds
   every lease's route to the rule for any table: a route a lease names is
   left out where it overlaps a route of another table -- the plan's or
   another lease's, its default aside -- that a rule asks as late or
   later. Wider, it would carry the other's subnet; the same, take its
   place; narrower, carve a piece out of it -- each TunnelVision for a
   split tunnel, or one network's server taking another's. A route asked
   after the other's stands, as the other answers first; `main` is asked
   before every lease and never outranked; of two leases over one subnet
   the one asked first yields, so that no server on one network carves up
   another's. *(Amended 2026-12-30, routeleak, attack-r7-1: tunnels' subnets
   no longer live in `main`, nor wait for M21.10. Each tunnel of the
   project -- a site link, a WireGuard network of its own, an access beside
   a wire -- keeps the prefixes the configuration says it carries in a
   table of its own, 3,000 and its place among the machine's tunnels by
   name, asked by a rule at 31,000 and the same place: before `main` and
   every lease, so a lease's route, however narrow, never answers for
   them, and the rule above leaves it in place -- the tunnel's table is
   asked earlier, never as late or later. The plan writes that table, its
   routes and its rule, and NetworkManager's profile the same
   (`atomos_settings::Tunnel::routing`); while a tunnel is down, the
   firewall drops what would leave for its prefixes by another link
   (docs/modules/networks.md, Hardening). A split tunnel's subnets in its
   way out's place stay M21.10's.)*
   *(Note 2026-12-31, leaseprivate, finding acts-r5-1: on today's
   NetworkManager path a network that is no way out has its lease's table
   asked **before** `main`, behind a rule that asks `main` first without
   its default (`table 254 suppress_prefixlength 0`), from 32,500 -- not
   after it, as here: `main` there holds the machine's one way out's
   default, which a table asked after it would never be reached past (the
   study's row A, measured). On a machine with places, `main` holds no
   default, and the network's rules stand from 34,500, after the places'
   marked rules and before their tables whole. The own engine keeps this
   section's order. G2 and G3 -- option 33's classful private routes taken,
   and of two networks that are no way out (or, with places, a lease route
   wider than a route a place's table holds) the first asked answering by a
   wider private route -- are accepted on today's path until 12-netswitch,
   which removes that path (the coordinator's ruling "lw.",
   rulings-1230-1315.md); neither makes a way out.)*
7. **Public suffixes refused as search domains and as the domain**
   (`suffixes`): Debian's Public Suffix List
   (`/usr/share/publicsuffix/public_suffix_list.dat`; *amended 2026-12-31:
   Debian's `publicsuffix` on an image laid from Debian's packages,
   libpsl's recipe output on one laid from the recipes, see the note under
   Consequences*), its rules of both
   sections, internationalised rules held as Punycode (RFC 3492, the
   crate's own encoder), wildcards and exceptions; a top-level domain the
   list has a rule under is public; no implicit `*` rule beyond that
   (libpsl's `PSL_TYPE_NO_STAR_RULE`): a single label the list does not
   know, such as `lan`, is a search domain a network may give. A search
   list (option 119, RFC 3397) with a public suffix in it is refused
   whole.
8. **IPv4 link-local** (`link_local`, RFC 3927): candidates from a
   generator seeded by the card's address, so that a machine tries the
   same address again, over 169.254.1.0 to 169.254.254.255; after ten
   conflicts one attempt a minute.
9. **The codec reads what a stack would deliver.** A message's options
   long and split (RFC 3396) and overloaded into `file` and `sname`, read
   in that order; DNS compression in option 119 only backwards, each
   pointer before the last, and a name counted as it is walked, refused at
   the label that makes it longer than DNS's 255 bytes; an IPv4 header whose checksum holds, no
   fragment, UDP's length agreeing; UDP's checksum held where the kernel
   says it is ready (`datagram::Checksum`, `TP_STATUS_CSUMNOTREADY` of
   packet(7)) -- a datagram a virtual card's peer sent with its checksum
   left to the offload carries only the pseudo-header's sum, which the
   kernel's own stack passes over too. The writer pads a message to 300
   bytes, puts option 53 first and splits a long option.

## Deviations from the brief, the research and the RFCs, with reasons

- **One clock for everything**, the boot clock -- n-dhcp4 retransmits on
  the monotonic clock. A retransmission due during a suspend is due when
  the machine wakes; the difference is not worth a second clock.
- **The carrier back keeps the lease where no server answers its
  INIT-REBOOT** and the probe finds nobody else holding the address,
  rather than losing it: the server may be slow after the same power
  failure; DNAv4 (M21.14) will tell a moved link apart.
- **A single way out without a place moves its default from `main` into
  a table of its own.** The routing is the same for its traffic, and a
  full tunnel's rule now precedes it.
- **Rapid Commit is off on foreign networks** (RFC 7844 does not forbid
  it): a two-message exchange tells a network the client is one that
  offers it, which fingerprints the operating system for nothing on a
  network that is not the project's.
- **No Rapid Commit oracle**: trixie's Kea (2.6) has none for DHCPv4.

## Alternatives

- **n-dhcp4 or `dhcproto`**: n-dhcp4 is C and the machine's NetworkManager
  goes (A-1); `dhcproto` is a codec only, with its own types the policy and
  the server would then translate, and a decoder we would fuzz anyway.
- **Recognising the project's network by SSID, gateway MAC or DHCP server
  identifier**: each is said by the network itself, which is what the
  owner's rule refuses.
- **The routes of a lease in `main`**: TunnelVision.
- **libpsl through its C library**: a binding for a lookup of a few
  hundred lines; the list's file is Debian's either way. *(Amended
  2026-12-31: the file is laid at the same path either way, Debian's or
  libpsl's recipe output; see the note under Consequences.)*

## Consequences

- The engine (M21.6) hosts the client: packet sockets bound to the link,
  their receive filter, `PACKET_AUXDATA` read for the checksum's state,
  the wakes, the lease remembered across restarts (a reader
  `read_dhcp4_lease`, fuzzed, comes with it) and the fingerprint of a
  network; the reconciler takes a lease as the intended state's `Lease`.
- On every machine, a wired network the plan declares and places this
  machine on is its own: the machine's host name and DUID, and Kea's
  lease named after it (decision 0076). A cable to any other network
  without 802.1X is foreign: no host name, a random MAC (Q-539, amended
  2026-12-23). *(Amended 2026-12-25: superseded -- nothing is built on
  whether a machine is stationary; a wired network is the machine's own
  only with 802.1X; see the note at the top.)*
- `publicsuffix` is a package of every image that learns an address.
  *(Amended 2026-12-31, publicsuffixfile, D-20261229-0227: the file is the
  base line's, laid by libpsl's recipe from its signed release -- the list
  the library compiles in -- on every image whose base is laid from the
  recipes; Debian's package lays it at the same path only on an image
  still laid from Debian's packages. `atomos_publicsuffix::LIST` names the
  path.)*
- Fuzzed: `read_dhcp4_message`, `read_dhcp4_datagram`, `read_arp_packet`,
  `read_domain_search`, `read_public_suffix_list` and the sequence target
  `drive_dhcp4_client`, which drives the client, conflict detection and
  link-local through any order of inputs and holds what each sends to the
  rules above.
- Held by Kea 2.6 and busybox's client as oracles (CONTRIBUTING §7), and
  measured against both (measurement 0126).
