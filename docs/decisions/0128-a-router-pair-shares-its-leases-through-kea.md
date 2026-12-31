# 0128 -- A router pair shares its leases through Kea's own failover

**Date:** 2026-12-20 · **Status:** accepted 2026-12-20, by the owner's voice
(F11, answered (a); [Q-527](../QUESTIONS.md#settled)); the mode, the
timings, the port and the pair's own authority the builder's, within it, the
timings measured ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md));
keepalived not taken, and the pair refused where it would be built until
the network subsystem's VRRP engine holds its addresses (the coordinator,
2026-12-20, option (2); roadmap M21.11) and DHCP's failover is gated on it
(roadmap M5.5); amended the same day by the coordinator's decisions on the
review of the block (F11, M7.34; [below](#amended-2026-12-20-what-a-member-serves-without-its-certificate-and-what-the-review-found)).
Built on `feat/router-independence`
(roadmap M5.5, M5.120) but for what [below](#limitations) leaves open ·
**Amends:** [0076](0076-lease-names-read-from-kea-s-leases.md) (a member of
a router pair loads two hook libraries) · **Research:** atomos-coordination
`research/stateless-ha.md` §4.7, §10 (F11) · **Paragraphs:** §5a, §7, §12,
§12c, §12f

**Amended 2026-12-22 ([decision 0207](0207-the-time-service.md), roadmap M5.155), in what it says of chrony:** a member serves the time with `atomos-time serve` in chrony's place: its sockets bound by systemd at its own address and at the pair's on each network it runs (`FreeBind=yes`, so that the member that does not hold the shared address binds it all the same), open to the served networks by `IPAddressAllow=` where chrony had `allow` lines; its NTS certificate, issued by the keyring to `atomos-time-serve.service`, names the pair as well as the member, and the server requires the keyring as chrony did. Each member keeps cookie keys of its own, in memory alone: a failover costs each client one key exchange (RFC 8915 section 6), and no key moves between the members.

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): a router is
defined once as a machine that serves networks, and the rules say so --
"a machine that serves networks depends on no other machine", "is never a KubeVirt
guest"; the owner's words of 2026-12-20 stay quoted as he said them.

**Amended 2026-12-24 (leasetruth, archreview-r25 R25-2), in "Context":** the citation of RFC 2131 corrected from section 4.2 ("DHCP server administrative controls") to the sections that ask a server to keep its leases: section 4's opening and section 3.1, step 4.

## Context

A router -- here and below a machine that serves networks, the function and
never a kind of machine (Q-465) -- hands its clients their addresses, names
and clock, and is their way out. A pair of routers (Q-378) shares that job: one
virtual address per network, which one member holds at a time, so that a
member that fails costs the clients a few seconds and nothing else. What the
two members have to share beyond the address is the leases: a client that
renews its address from the member that took over has to be given the same
one, and a new client must not be handed an address the other member gave
out a minute before. RFC 2131 (section 4, its opening, and section 3.1, step
4) asks a server to keep its leases in permanent storage, across a restart;
two servers serving one pool have to keep them across each other.

The high-availability research of 2026-12-18 asked how (F11): (a) Kea's own
High Availability hook between the members; (b) Kea's PostgreSQL lease
backend on the platform's database; (c) leases as scratch, lost with a
member. The owner answered on 2026-12-20, by voice, with a rule wider than
the question:

> "A router never depends on a database, k3s or anything else for its
> operation."

> "A router pair syncs DHCP leases through Kea's own HA hook (libdhcp_ha)
> over TLS, in hot-standby or load-balancing as the risk analysis decides;
> our CA issues the certificates."

Two facts of Kea 2.6 shape what follows. Its HA hook sends every lease it
hands out to its partner over HTTP, and the partner's lease commands hook
(`libdhcp_lease_cmds`) takes it: both hooks have to be loaded, which
[decision 0076](0076-lease-names-read-from-kea-s-leases.md) had kept Kea
free of. And over TLS Kea checks **no name** of its partner's certificate:
it accepts any certificate that chains to the trust anchor it is given
(Kea's Administrator Reference Manual for 2.6.3, the HA hook's TLS
section; held by an oracle, [below](#consequences)).

What holds the pair's virtual address is not Kea's. The owner decided on
2026-12-18 that atomos's own network subsystem speaks VRRP version 3 itself
(roadmap M21.11); that engine is not built.

## Decision

**A router pair's members share their leases through Kea's own High
Availability hook, in hot standby, over mutual TLS on the network itself,
each member proving itself with a certificate of an authority that belongs
to the pair alone. Nothing else runs between them, and a machine that
serves networks depends on no other machine for its operation, nor on its own vault and keyring to
serve: a member that is given no certificate serves alone as the primary,
and not at all as the standby. Until the network subsystem's VRRP engine
holds the pair's addresses and DHCP's failover is gated on it, a pair is
read, assembled and tested, and refused where it would be built.**

- **A pair is one entry of the project**, `instances: pair` (Q-378): read
  as two machines, `<name>-a` and `<name>-b`, each built from the pair's one
  file, `<name>.atomos.yaml`, each with its own image, vault and address. A
  pair's name is at most 61 characters, so that a member's is a host name;
  a member's name that is another machine's or a network's (Q-331) is
  refused at the pair's. `atomos validate gw`, the pair's name, selects
  both members. Everything else knows the pair by its name alone: an
  administrator's right scoped `machines: [gw]` holds on both members, and
  a right never names `gw-a` or `gw-b` (`Entry::known_as`).
- **On each network the pair provides**, the address the project gives the
  provider -- written, or the range's first host -- is the pair's virtual
  address, and each member has an address of its own there, derived from its
  member's name as a single machine's is. So a pair provides only a network
  with a `range` ("a network without a range, provided by a router pair" is
  refused). The virtual address counts as held: it lies outside the
  network's `dhcp` run, and no other machine may write it ("the router pair
  gw holds ..."). The clients are told the virtual
  address as their router, resolver and clock (Kea's `routers` and
  `domain-name-servers`, chrony's `allow` by range); Unbound listens on it
  too and answers the pair's name with it, and its reverse with the pair's
  name; chrony's NTS certificate names the pair as well as the member.
- **Who holds the virtual address is VRRP's**, the network subsystem's
  engine (roadmap M21.11): VRRP 3 on each provided network, the takeover
  the reconciler's function of both ways (Q-378), every address of the pair
  moving together. Until it is built, and Kea's failover is gated on which
  member holds the addresses (roadmap M5.5), `atomos validate` and `atomos
  build` refuse a member at `machines.instances`, naming both rows
  (`atomos_config::project::awaiting_vrrp`, which the command line calls
  as it assembles a machine): "not built yet (roadmap M21.11), nor DHCP's
  failover gated on it (roadmap M5.5), without which two members started
  apart hand one pool out twice". A pair whose clients are told an address
  nothing holds would serve nobody, and a pair whose members started apart
  serves one pool twice ([below](#limitations)): the refusal is lifted once
  both are built, never the engine alone.
- **Kea's HA hook, in hot standby.** On each network the pair hands
  addresses out on -- provided, with `dhcp` (`Config::failovers`, which the
  openings, the claims and Kea's step all read) -- each
  member's Kea loads `libdhcp_lease_cmds.so` and `libdhcp_ha.so`, by name,
  from the one directory Kea 2.6.3 loads hooks from. Member `a` is the
  primary and answers the clients; member `b` is the standby, takes every
  lease `a` hands out, and answers nobody while `a` lives. Both with
  `auto-failover`.
- **The timings, measured** ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)):
  `heartbeat-delay` 2,000 ms; `max-response-delay` 10,000 ms;
  `max-ack-delay` 30,000 ms; `max-unacked-clients` 1. The standby takes
  over only when its partner has stopped answering for ten seconds **and**
  more than one client has gone unanswered for thirty: a dead partner, not
  a channel lost between two that had reached each other. The thirty seconds are above the
  ten to twelve a primary that lost its channel holds its answers back
  before it serves alone, so that the clients it answers stop asking before
  the standby counts them.
- **Its own listener.** The hook's dedicated HTTPS listener, inside Kea's
  process, on the member's own address and TCP port 8001
  (`atomos_config::project::FAILOVER_PORT`) -- no control agent, no second
  daemon. The dedicated listener needs Kea's multi-threading, which every
  Kea of atomos's runs, pair or not: Kea's own default since 2.4, written
  as `"multi-threading": { "enable-multi-threading": true }` so that
  nobody reads a Kea as single-threaded (logged as
  `DHCP4_MULTI_THREADING_INFO enabled: yes, number of threads: 16` on a
  host of sixteen threads). The hook's own block adds
  `http-dedicated-listener` and pins its thread counts to four each,
  `http-client-threads` and `http-listener-threads`
  (`atomos_modules::kea::FAILOVER_THREADS`): Kea's default is one for each
  packet thread, as many as the machine has cores, and each thread that
  asks keeps a connection of its own to the partner, which the partner's
  firewall counts. Four carry a lease update each at once, more than a
  network's clients ask for. The listener takes the HA hook's own commands
  and no other (`restrict-commands`).
- **Mutual TLS, from the partner alone.** `require-client-certs`: each side
  proves itself to the other with the one certificate, which is a server's
  and a client's at once (`serverAuth` and `clientAuth`). The firewall
  admits 8001/tcp on each network the pair hands addresses out on from the
  partner's address there alone, never proxied, at a ceiling of its own,
  `FAILOVER_RATE`, 120 new connections a minute with a burst of 30. While
  a member's Kea is down -- stopped, restarted, or between renewals of its
  certificate -- the partner's heartbeat begins a connection anew every
  two seconds, thirty a minute (measured: "Connection refused" every 2 s),
  which SSH's ceiling of thirty a minute would spend whole; twice that, and
  a burst that lets every thread's connection through with its SYN sent
  again a few times, once the Kea is back and its partner syncs with it
  ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md#run-11-the-firewalls-ceiling-on-the-failovers-port)).
- **The pair's own authority.** As Kea checks no name, a trust anchor that
  any other certificate chains to would let that certificate's holder speak
  for a member. So each pair has a root of its own, `<instance> pair
  <name>`, a key `atomos` derives once for both members (vault entry
  `pair_<name>`, its certificate `pair-<name>.crt` beside the project's
  keys), carried by both members' vaults and by no other machine's. Today
  `atomos vault rotate` makes it; a build will make it where the vault lacks
  it once M21.11 and M5.5 let a pair be built -- `atomos lock` and every build
  refuse a pair before anything is made for it. At
  every start the keyring issues from it a fresh intermediate, `<instance>
  pair <name> peers`, and from that the member's certificate for its own
  name under the instance's domain (`gw-a.office.example.com`), a new key
  each time -- Kea checks no name, so the authority is what counts; the trust anchor
  Kea is given is the pair's root, and nothing else. The keyring is told
  by a line of its own, `peer` ([the keyring](../boot/atomos-keyring.md)),
  which takes only an authority whose entry begins with `pair_`, never the
  internal CA's `ca_root`, and hands Kea the certificate, the key and the anchor as three systemd
  credentials. No certificate of the project's internal CA, a server's of
  the same machine included, is accepted by a member. This departs from
  the owner's words, "our CA issues the certificates": the pair's root is
  made by atomos and kept beside the project's keys, but it is not the
  project's CA, as a trust anchor every project certificate chains to would
  admit any of them as a member. The departure is the builder's, held by
  the oracles, and awaits the owner's confirmation (Q-527).
- **Without its certificate, a member still serves** (F11; the
  coordinator's decision of 2026-12-20 on Q6). Each member's certificate,
  key and authority certificate are kept in the machine's runtime vault
  (decision 0033's kept store, Q-128) each time the keyring issues them
  (`atomos_keyring::issue::issued_at_start` and, once the device vault is
  placed, `issue::kept_as_placed`, each kept as `peer_` and its
  entry's name escaped, `issue::kept_as`). Where they cannot be issued --
  the vault lacks `pair_<name>`, or it does not issue -- the ones kept from
  the last issue are given instead, said as critical ("`<unit>` is given the
  certificate for its router pair kept from when it was last issued, as
  another could not be: ..."); where nothing is kept, nothing is given,
  said as critical too. The keyring's watch then issues again at every
  look until it can, keeps the new one, and asks systemd to restart the
  member's Kea to take it. The member's Kea **wants** the keyring and is
  ordered after it (`Wants=`, `After=atomos-keyring.service`), never
  requires it; it is given each of its three credentials by the keyring's
  socket (`LoadCredential=`) with an empty default (`SetCredential=<name>:`),
  which systemd (247 and later, measured on 257) gives where the socket
  cannot be read -- so the unit starts with the keyring down. **Amended
  2026-12-24** (roadmap M7.34, fix round 1): systemd 257 takes an empty
  default from a transient unit, as measurement 0114's run 8 did, but
  ignores it in a unit file ("Invalid syntax", the vaulted machine's boot)
  and then fails the start; the default is the words
  "not given: its source gave nothing at this start" (`atomos_secret::credential::NOT_GIVEN`), and the
  script below takes those as no credential, as it takes an empty one. It starts
  through `/bin/sh -c` and a script of the module's (`kea::started`): with
  all three credentials non-empty it serves the pair's configuration;
  otherwise the primary, member `a`, serves **alone**, from
  `/etc/kea/kea-dhcp4-<network>-alone.conf`, a Kea of no pair written
  beside it (`kea::alone_configuration`), and says so at priority 2
  ("`<member>` is given no certificate for its failover on `<network>`, and
  serves it alone as the pair's primary"); the standby, member `b`, serves
  **nothing**, says so ("... and as the pair's standby serves nothing until
  it is") and exits 1, to be started again -- the unit's recovery, a wait
  growing to a minute -- until it is given them. Both serving alone would
  hand one pool out twice; the primary alone serves every client, and the
  claim `dhcp:failover/<network>`, failing on both members, is the pair's
  alarm. Where the primary alone is given none and the standby is given
  its own, the standby never reaches its partner and serves too
  ([below](#limitations)).
- **No dependency.** The forwarding, DHCP, DNS, clock and firewall of a
  machine that serves networks
  run with no database, no k3s, no management service and no other machine
  of the project; threat feeds are fetched from their publishers and fail
  open. The audit of 2026-12-20 found no built code that breaks this
  (roadmap M5.120). Within the machine, among a router's services only a
  pair member's Kea and chrony's NTS take credentials from the keyring:
  Unbound, the routing and the firewall take none. Kea wants the keyring,
  as above; chrony requires it for its NTS certificate (the
  [`time`](../modules/time.md) module), which is the clock's and not
  DHCP's, DNS's, routing's or the firewall's, and is left as a follow-up
  (roadmap M5.120). **Amended 2026-12-24** (roadmap M7.34, the
  coordinator's ruling on Q-499): chrony's NTS certificate and key are
  optional to it -- given a default where the vault did not open, it keeps the
  clock and serves no NTS -- so neither DHCP, DNS, routing, the firewall
  nor the clock waits for the vault.
- **What one machine alone can hold is refused on a pair** until what
  follows the active member is built (roadmap M5.5), each refusal naming
  the row: a PPPoE session, a WireGuard access on a network the pair
  provides, a dynamic name, an end of a link between sites, and a test that
  names the pair by `by` or `on`. A fixed address on a network the pair
  does not provide is refused too, as one address cannot be both
  members'. A pair provides at least one network, its project has a domain,
  and its vault opens at boot -- the authority's key is what each member's
  certificate is issued from, and the runtime vault that keeps the last one
  opens with a key derived from the vault.

## Alternatives

- **keepalived** for the virtual addresses, which
  [decision 0047](0047-k3s-and-the-cluster-stack.md) had named for the
  routers. Not taken, for two reasons. The owner decided on 2026-12-18 that
  VRRP 3 is an engine of atomos's own network subsystem (roadmap M21.11),
  which replaces keepalived. And Debian 13's keepalived 2.3.3 pulls
  `libsnmp` and `libperl5.40` into a router's image, against the owner's
  rule of 2026-12-13 that no Perl is in a finished image. It was built
  briefly on this branch, and its evidence is kept: in network namespaces
  two keepalived with unicast to the partner, one synchronisation group and
  no preemption moved the address 0.6 s after a clean stop and 2.7 to 2.9 s
  after the partner was cut off; its own check, `keepalived -t`, refused a
  keyword the module had written (`use_pid_dir`), which no review had seen
  ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md#evidence-for-a-rejected-alternative-keepalived)).
- **Load balancing**, Kea's other mode for two servers: each answers half
  of the clients, and each serves its partner's half too once it finds the
  partner gone. Its detection is the same as hot standby's, but where the
  channel between two living members is lost, both serve the whole pool in
  partner-down from their two databases, and a client can be handed one
  address twice. Hot standby keeps a living primary the only server in
  that case ([measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md)),
  and ISC's manual recommends it for a pair. The owner's rule leaves the
  mode to the risk analysis; nothing in a router pair's risk calls for the
  second server's capacity. The coordinator decided on 2026-12-20 (Q4 of
  the review, under F11): hot standby by default, and load balancing only
  where a network asks for more than one Kea's measured capacity -- the
  measurement of one Kea's lease rate on router hardware is roadmap M5.122,
  after which the risk analysis may choose it.
- **One shared server identifier on the virtual address**, so that a client
  renews to whichever member holds it: Kea's raw packet sockets accept only
  a broadcast or the socket's own address, and a unicast renewal to the
  virtual address on the member that does not hold it never arrives. Each
  member answers from its own address; a client that renews by unicast to a
  dead primary falls back to a broadcast rebind at 87.5 % of its lease, which
  the standby answers.
- **The project's internal CA as the trust anchor**: every server
  certificate of the project would be accepted as a member, since Kea checks
  no name -- a web server's of the same project could feed a member leases.
  Refused; the pair's own root is the only anchor that names exactly the
  two members.
- **Kea's control agent** in front of the hook, the way Kea's examples show
  it before 2.4: a second daemon, a second socket, and nothing the dedicated
  listener does not do.
- **A database lease backend** (F11 (b)): DHCP would stop when the database
  does, which the owner's rule forbids for a router.
- **Leases as scratch** (F11 (c)): a member that takes over would hand out
  addresses its partner holds for live clients, with Kea's conflict
  detection the only guard.

## Consequences

- For DHCP a pair's clients see a member's failure as nothing until a client
  needs an answer: a client holding a lease keeps it, and the standby, which
  has every lease, renews it as the primary would have. Measured with Kea
  2.6.3 in two network namespaces, the build's configurations and the
  keyring's certificates: a lease was in the standby's lease file as the
  primary handed it out; after the primary was killed, a client asking for
  its old address again was given it by the standby.
- Decision 0076 holds for the names: Kea still tells nobody anything, and a
  member's `atomos-lease-names` reads its own Kea's lease file, which holds
  the partner's leases as well. What 0076 refused -- a control channel into
  Kea -- exists now on a pair alone, confined as above: the partner's
  address, the pair's certificate, the HA hook's own commands. A Kea taken
  over by a client could speak to the partner's Kea with the member's
  certificate; what the listener takes from it is the HA hook's commands --
  leases and the failover's state -- and a lease that reaches the partner's
  lease file is held to 0076's rules by the partner's names reader as any
  other. The same holds for any holder of a certificate of the pair's
  authority: measured from a third address with no ruleset loaded, a
  client without a certificate is refused at the handshake ("tlsv13 alert
  certificate required", `require-client-certs`), and a third holder of a
  pair certificate is answered `config-get` with HTTP 403 Forbidden
  (`restrict-commands`) but `ha-heartbeat` with result 0 -- it can speak
  the failover's own commands. Only the firewall's partner-address rule
  keeps it out: with each member's ruleset loaded, that third address
  reached no handshake at all, the partner's one.
- **A compromised member** holds the pair authority's private key in its
  vault (`pair_<name>`), from which its keyring issues at every start, and
  so can issue a certificate the partner takes. There is no revocation:
  Kea checks no CRL, no OCSP and no peer name. The remedy is `atomos vault
  rotate pair_<name>` and both members built again with the new authority;
  until then the partner-address rule of the firewall is the defence.
- What a member claims of the pair, on each network with a pool, both
  members ([kea](../modules/kea.md#tests)): `dhcp:failover/<network>` (L3),
  the **last** state the network's Kea reached in this boot's journal hot
  standby (`journalctl --boot --output=cat
  --unit=atomos-kea@<network>.service --grep=HA_STATE_TRANSITION
  --lines=1` says "to HOT-STANDBY state"), so
  that a pair no longer in hot standby -- a partner down, a channel lost, a
  member serving alone -- fails it; and `dhcp:failover/<network>/handshakes`
  (L3), no `HTTP_CONNECTION_HANDSHAKE_FAILED` in that unit's journal this
  boot. Each is the pair's alarm, as the coordinator decided on 2026-12-20
  (Q2 of the review): a pair not in hot standby, and every handshake
  refused on 8001, at the level the risk analysis gives it (Q-338); wiring
  them into the monitoring is roadmap M7.50. Each oracle asserts what the
  two claims see. The serving member `a` claims
  `services:dhcp/<network>`; the standby does not, and is not asked to
  answer DHCP by the firewall's claims, as it answers nobody while the
  primary lives.
  What holds the virtual address is the VRRP engine's to claim (M21.11).
- Tests ([kea](../modules/kea.md#tests)): the members' images in
  `crates/atomos-modules/tests/pair.rs`; the project's reading in
  `crates/atomos-config/tests/project/pair.rs`, the refusal until M21.11
  and M5.5 among it (`a_member_waits_for_what_holds_the_pair_s_addresses`,
  and the command line's
  `a_router_pair_is_refused_until_something_holds_its_addresses`), and
  both claims (`each_member_claims_its_failover_and_the_serving_member_alone_its_dhcp`);
  the keyring's `peer` rule, its issuing, its keeping and its watch
  ([the keyring](../boot/atomos-keyring.md)); `openssl verify` taking a member's
  certificate as a client's and a server's against its pair's root and
  refusing a server certificate of the project's own CA
  (`openssl_verifies_a_pair_member_as_client_and_server_against_its_pair_alone`);
  and six oracles of two Kea in network namespaces --
  `two_keas_of_a_pair_share_their_leases_and_the_standby_serves_once_the_primary_is_gone`,
  `a_pair_whose_channel_is_cut_is_served_by_its_primary_alone`,
  `a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets`,
  `a_pair_s_kea_refuses_a_stranger_s_certificate_a_client_without_one_and_all_but_the_failover`,
  `a_member_given_no_certificate_serves_alone_as_the_primary_and_not_at_all_as_the_standby`
  and `the_failover_lives_within_the_firewall_s_ceiling_on_its_port`.
- Reversing it: the hooks are one block of Kea's configuration, the
  authority one vault entry; a pair without them would hand out one pool
  from two databases.

## Limitations

Stated openly; each is in [measurement 0114](../measurements/0114-a-router-pair-s-dhcp-failover.md):

- **No pair is built yet.** Until the VRRP engine (M21.11) holds its
  addresses and DHCP's failover is gated on it (M5.5), a pair is refused at
  `machines.instances` by `atomos validate` and `atomos build`; what is
  built here is what the engine will need beside it. A router that has to
  be built now is `instances: one`.
- **A quiet network waits for its clients.** The standby counts only clients
  that ask: after the primary dies it takes over once a second client has
  asked unanswered for thirty seconds, measured at 34.5 s to 38 s from the
  kill. A single new client alone on a network is never answered by the
  standby, however long it asks (Kea needs *more* than
  `max-unacked-clients` unanswered). On a network with no client asking,
  nothing is lost by the wait: nobody needs an answer. A client renewing by
  broadcast counts as one. The coordinator accepted Kea's own detection on
  2026-12-20 (Q3 of the review), with the claims' alarm above.
- **A client that always says it has just begun is never counted.** Kea
  counts a client as unanswered only by the `secs` field of its DHCPv4
  request exceeding `max-ack-delay`. A client that always sends `secs` 0 --
  some embedded stacks, lwIP's among them -- is never counted, so on a
  network of such clients alone the standby never takes over from a dead
  primary. Not measured: no such client is among the oracles' (measurement
  0114 states the mechanism).
- **A member that never reaches its partner serves alone.** Kea does not
  count unanswered clients in its waiting state, before it has reached its
  partner once: a member that starts while the channel is broken -- a
  switch that comes up after the routers, a certificate refused -- goes
  from waiting to partner-down after about twelve seconds, on both sides
  where both start so, and both serve the pool: a split brain, measured
  (`a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets`).
  Where the network is split as well, each side's client hearing one member
  alone, the two members handed **one address to two clients**
  (192.168.10.100 to both); where both members hear both clients, each
  member's iterative allocator moved past what it had offered, and the two
  were given different addresses. Once the channel is back, the two reach
  hot standby within four to five seconds and sync; the newer lease of the
  address replaces the older, and the client that held the older is handed
  another when it next asks -- in service at its renewal, half of a
  twelve-hour lease: **up to six hours of two clients on one address after
  a split ends**. Kea's ping check hook, which would find the address in
  use before handing it out, is not in Debian's Kea 2.6.3. The same holds
  for a broken certificate: a partner given a certificate that does not
  chain to the pair's root is refused at the handshake ("certificate verify
  failed"), the two never reach hot standby, and the primary goes from
  waiting to partner-down after about eight seconds and serves alone, as
  does a standby that never reached its partner -- among them a standby
  given its certificate while its primary, given none, serves alone: it
  went from waiting to partner-down after eleven seconds and made offers
  of its own beside the primary's (measurement 0114, run 14). Gating Kea's failover on which member holds the VRRP addresses --
  the second way of telling a partner gone that Q-378 asks for -- removes
  the case where the channel alone is broken (a certificate refused, the
  port blocked), and is why the refusal waits for M5.5 as well as M21.11.
  It does not remove a true split of the network between the two routers:
  VRRP's own advertisements are lost there too, and both members become
  its master.
- **What a member serves without its certificate** depends on what is
  kept. The certificate kept in the runtime vault is the last one issued:
  its partner refuses it once it has ended, and a runtime vault kept in
  memory, on a machine without a pool, keeps it for that boot alone. The
  keeping needs an open vault, as the runtime vault's key derives from it:
  a member whose vault does not open at boot runs without it (Q-499,
  roadmap M7.34, built 2026-12-23) -- its Kea given its certificate
  empty, as an optional credential is: a primary then serves alone, as a
  server of no pair, and a standby not at all, started again until it is
  given it (F11, `kea::started`).
- **A third holder of a pair certificate speaks the failover.** Kea checks
  no name and `restrict-commands` lets the HA hook's own commands through,
  so any holder of a certificate of the pair's authority can send the
  failover's own commands (`ha-heartbeat` answered, measured); the firewall's partner-address
  rule is what keeps it out (measured, [above](#consequences)), and the
  pair's authority, rotated, is the only remedy where a member is
  compromised.
- **Clocks.** Kea's HA terminates when the members' clocks differ by more
  than 60 seconds; NTS keeps each member's own (the `time` module), and a
  terminated pair is said in the journal and by the failed
  `dhcp:failover/<network>` claim.
- **Kea 2.6's support.** ISC's support for 2.6 ended in June 2026; Debian 13
  maintains the version it ships (CVE-2026-3608 fixed in 2.6.3-1+deb13u1).
- **What follows the active member** -- the virtual addresses themselves, a
  PPPoE dial, a link's tunnel with one key per logical end, conntrackd --
  and the test of a pair in QEMU, a primary dying while desk clients keep
  and renew their leases from the partner, are not built (roadmap M21.11,
  M5.5); each is refused on a pair, naming its row.

## Amended 2026-12-20: what a member serves without its certificate, and what the review found

The review of the block (2026-12-20) found nothing that blocked it, as every
pair is refused where it would be built, and three findings to close before
that refusal is lifted. The coordinator decided on them the same day, under
the owner's F11 and roadmap M7.34; none of what follows is the owner's own
word.

- **DHCP never waits on the vault or the keyring** (the review's first
  finding; the coordinator's Q6, (b), agreeing with M7.34, G6 and Q-499: on
  every machine that serves networks a runtime vault failure stops only
  what needs the vault, raises a loud alarm, and keeps routing, the
  firewall and Kea on their current certificates). Built here for a pair's
  members: the kept certificate, the unit that wants the keyring, the
  empty credentials and the primary alone ([above](#decision)). Each part
  of what the keyring issues is now issued on its own: the internal CA's
  failing no longer withholds a member's certificate, nor the other way
  round, which removes the earlier limitation that one broken entry
  stopped every certificate of a start. The rest of Q6 is M7.34's.
- **A split brain at the start, measured, and the refusal's condition**
  (the second finding): lifted once M5.5 gates the failover on VRRP, not
  M21.11 alone ([limitations](#limitations)).
- **Clients that never say how long they have asked** (the third finding):
  a limitation, stated and not measured.
- **The alarm** (Q2, (b)): a pair not in hot standby, and every handshake
  refused on 8001, at the level of the risk analysis (Q-338); the claims
  are built, the monitoring's wiring is roadmap M7.50.
- **Kea's own failure detection accepted** (Q3, (a)), with that alarm.
- **Hot standby by default** (Q4, (b)); load balancing only above a
  measured capacity of one Kea (roadmap M5.122).
- **A machine that serves networks is never a KubeVirt guest** (Q5, (a)): one run as a
  KubeVirt guest depends on k3s by definition, so the guest cases of
  roadmap M11.2, M11.14 and [decision 0079](0079-a-guest-s-vault-key-in-two-halves.md)
  do not apply to a router.
- And from the review's smaller findings: the firewall's own ceiling on
  8001 and the failover's pinned thread counts, measured with each
  member's ruleset loaded; every Kea of atomos's written multi-threaded,
  as it already ran; the third oracle renamed for what it asserts, a
  client without a certificate and a third holder of a pair certificate
  now among it; a compromised member's remedy stated; and the departure
  from "our CA issues the certificates" stated as one, awaiting the
  owner ([decision](#decision)).
