# 0458 -- The serving layers: systemd binds, atomos-serving accepts, the proxy balances, the address moves

**Date:** 2026-12-31 · **Status:** accepted 2026-12-31 by the coordinator
as the study servinglayers drafted it (the coordinator's rulings of 19:2x
on the study), with one reading: nothing in it takes away a layer's bound
that stands today before its successor is proven (point 5 names each bound
and the block that proves its successor). Two parts are the coordinator's
own rulings of 2026-12-31 19:2x, told to the owner on 2026-12-31, both on
his own words of D-20261225-0414 ("a router update without interruption on
a single machine isn't built (whole images only); who needs none runs
several routers"): point 7's one machine at a time (servinglayers-1,
D-20261231-1920) and point 8 (servinglayers-2, D-20261231-1920-2). It
answers the owner's D-20261231-1827-2 ("the layering of accepting, load
balancing, high availability and the reverse proxy is examined as a whole,
so that each stands once and where it serves best"); recorded by the block
servinglayersrecord · **Amends:**
[0381](0381-atomos-reactor-the-one-i-o-engine.md) point 3 and its amendment
of 2026-12-29 (the listening forms), point 5 (its options, set on the
sockets handed) and point 7 (the reactor binding its own datagram group);
and the edge's record of D-20261225-0902 (the study httpcore's draft, which
the block edgedecision records; here "the edge's record") at its point 4
(its "a new binary takes the listening sockets over") · **Measurement:**
[0589](../measurements/0589-listening-sockets-held-by-systemd.md) (the
study's lab, two runs on build VMs) · **Paragraphs:** CONTRIBUTING §3, §5
(the home of the balancing part), §7a rule 17 (the owners' rows of accept),
§14 · **Evidence:** the study servinglayers (its report, kept outside the
repository)

## Context

atomos accepts connections in some forty places: atomos-serving's one
paused accept (`Accepting`, Unix today, TCP by the owner's yes of
2026-12-31 18:27, D-20261231-1827-2), the reactor's threads, 26 services
and test servers still on loops of their own (`ci/listeners.tsv`), and
systemd itself for the `Accept=yes` units. The planned reverse proxy,
atomos-edge (the edge's record), balances to endpoints with health checks
of its own; the pooler fails over PostgreSQL's primary; the router pair
moves addresses by VRRP (M21.11); the cluster entry's address is planned by
VRRP too (0047, row "Virtual addresses", as amended). No text said which
layer does what, and five jobs were planned twice or more: per-source
limits in five places, endpoint health in three, the hand-over of listening
sockets to a new binary in two forms, two listening forms in the reactor,
and failover of the edge nowhere.

Every system read for this record (the kernel, systemd, nginx, HAProxy,
Envoy, Pingora and Cloudflare's Oxy, Katran, Maglev, IPVS, keepalived,
Kubernetes, MetalLB; sources in the study) keeps the same layers apart: an
address that moves, a distribution of packets or flows, the kernel's
queues, a proxy that terminates and balances, the service process, and the
data's own replication. None of them balances or fails over in the step
that accepts. Measurement 0589 found the step below it -- the listening
sockets -- best held by systemd: a socket unit hands a program a whole
`SO_REUSEPORT` group of TCP or UDP sockets without any right to bind, a
TCP connection that comes while the program restarts waits in the queue
systemd holds and is served, and a classic BPF program the unprivileged
service attaches steers among datagram sockets so handed.

## Decision

1. **Six layers, each once.**

   | Layer | Who | Does | Never does |
   |---|---|---|---|
   | A. The address | the Network Manager's VRRP engine (M21.11), its one health adapter (M5.5) | moves a virtual address between the members of a router pair or of the cluster entry (point 7); takes the readiness of the services on its member as a fact of its eligibility (the health adapter), so a failed edge gives the address up | knows a connection or a request; starts, stops or restarts a program |
   | B. Packets before a socket | the firewall (nftables, XDP, the SYN proxy); kube-proxy inside a cluster | drops floods and per-sender excess before any accept; kube-proxy carries pod-to-Service traffic inside the cluster alone | counts a service's connections; carries traffic from outside a cluster to a workload |
   | C. Listening sockets | systemd, by socket units atomos-modules writes (`systemd::sockets`) | binds every listening socket of every service -- on a shared address with `FreeBind=yes` --, for a program that serves on several threads a `SO_REUSEPORT` group of N members (TCP, UDP), and holds them across restarts below the service's start limit; the kernel queues and spreads | accepts (but `Accept=yes`, point 4); sets a program's protocol options |
   | D. Accepting and admission | atomos-serving (`Accepting`, `Census`, `Caps`, the rate bucket beside the census) | `accept4`, its failures (a rest after `EMFILE`), the caps in all and per source -- an address prefix, a user, an identity --, a connection over a cap closed as it comes | binds a listening socket in production; balances, retries or knows a protocol |
   | E. Connections | atomos-serving's loop (one thread) or atomos-reactor (a thread per processor) | deadlines, TLS, linger, a drain on stop, outbound connections, socket options on each socket it is given | routes; chooses an endpoint by a protocol's meaning |
   | F. Protocols and endpoints | atomos-edge (HTTP; TLS and TCP routes), atomos-pooler (PostgreSQL), both choosing by `atomos-balancing` (point 6) | routes, balances to endpoints, judges their health, retries within a budget, drains an endpoint | accepts by itself; counts per source by itself; moves an address; starts or stops a backend |

   High availability of data stays the application's (decision 0376,
   D-20261226-1644).

2. **systemd binds every listening socket** (amends 0381 point 3 and its
   amendment of 2026-12-29, and point 5). A program that serves on several
   threads is handed a group: the socket unit says its address N times with
   `ReusePort=yes` (`ListenStream=` and `ListenDatagram=` alike); the
   reactor's `Listening` has one form, the sockets handed, and its `Bound`
   form and its own datagram group leave production (a test builds its
   group through a helper of test code). Every member handed is watched by
   one of the program's threads; which members take connections, the
   program says by a classic BPF program on the group (the reactor's
   steering, for TCP as for QUIC; measured for TCP by this point's carrier
   before it lands, as 0589 measured it for UDP), so that N is fixed in the
   unit and the number of threads is the machine's. The reactor sets its
   options -- `TCP_CONGESTION`, and `TCP_NOTSENT_LOWAT`, new to 0381 and
   added by 05-reactorsending's item 4 -- on every socket it is handed. A
   Unix listener, which the kernel balances in no group, stays one socket
   shared by the threads (`EPOLLEXCLUSIVE`). Reason: a TCP connection that
   comes while the program restarts waits and is served, as long as the
   backlog takes what comes in the gap (measurement 0589: every connection
   of the gap answered, against 55 of 800 refused with a socket the program
   bound itself); no server holds the right to bind; a member is never
   closed while connections wait on it (a group a program binds itself and
   closes a member of resets those waiting: 95 of 200); one form serves
   every program. Datagrams of the gap are kept only by the receive
   buffers, and QUIC's connections end with the process.

3. **One accept, everywhere** (D-20261231-1827-2): `Accepting` over Unix
   and TCP sockets, with `std`'s `accept`, `incoming` and
   `atomos_syscall::net::accept_from` granted to atomos-serving's
   `accepting.rs` alone; the reactor's own `Listener` goes; every
   `ci/listeners.tsv` row goes with its service's move.

4. **`Accept=yes` only where a process per connection is the protection**
   (a peer's work kept apart from every other peer's by the kernel); its
   bounds are the unit's `MaxConnections=` and `MaxConnectionsPerSource=`,
   which `Caps` mirrors; no service does both.

5. **One admission, keyed by what is known when it is asked:** the peer's
   address prefix or user at the accept, an identity after the login (the
   pooler's per-identity limits); one count-min census and one rate bucket
   in atomos-serving for all. The bound of a process is built, not
   counted: each thread's cap is derived at start from the unit's
   `LimitNOFILE=` and the threads, all together at most half of it, so
   that the want of a descriptor is never the bound. **No bound that
   stands today goes before its successor is proven** (the coordinator's
   reading of 2026-12-31): the reactor's 16,384 connections a thread and
   256 a source (`Bounds::default`) stay until 06-edge3's derived bound of
   a process is tested; atomos-time's 32 key exchanges at once and 4 an
   address (`serve::CONNECTIONS`, `serve::PER_PEER`) until 01-servingusers1
   counts them by the census; the Network Manager's 64 connections of the
   accounts its table has no row for and 8 each of root and every account
   of the table (`scope::CONNECTIONS`, `scope::PER_ACCOUNT`) until
   02-servingusers2 counts them by the census. Each goes in the block that
   proves its successor, never before.

6. **Balancing is the proxy's, and written once.** A proxied service's
   endpoints come from one source each -- a cluster's EndpointSlices (ready
   and serving endpoints alone) or the project's file --; each endpoint has
   one state of health: the cluster's readiness where it has one, the
   proxy's passive ejection on failed connections and answers, and active
   checks only for an endpoint without readiness. The choice (two random
   choices by least requests), the ejection, the retry budget and an
   endpoint's drain are one part beside the reactor's outbound connections,
   used by the edge and the pooler alike. Its home is a crate of its own,
   **`atomos-balancing`** (05-balancing; the coordinator's ruling on the
   study's SL-R7, by CONTRIBUTING §5's crate rules): a leaf with no input
   or output, judged by property tests without a socket or a clock -- the
   form §5 records for the pooler's engine; not a module of atomos-reactor,
   whose layer E never chooses an endpoint by meaning (point 1); not
   atomos-http-server's, for the pooler speaks no HTTP; never the edge's or
   the pooler's alone, for it has both as users. The accepting layers never
   balance: the kernel's spread over a program's threads is no balancing
   between machines.

7. **Failover is the address's.** A machine that fails or reboots for an
   update hands its virtual address to its partner (a router pair; the
   cluster entry's machines), whose services are already listening on it
   (`FreeBind=yes`, point 1's layer C), so a takeover binds no listener
   again and restarts no service (the address layer's own work -- links,
   the tunnel, PPPoE -- stays M21.11's). **One machine at a time takes a
   site's outside traffic, the other stands by** (the coordinator's ruling
   servinglayers-1, D-20261231-1920, told to the owner on 2026-12-31):
   several at once -- several addresses in DNS, ECMP, an L4 tier -- is not
   built. **The cluster entry** is a pair of the cluster's members, holding
   its virtual address by the router pair's VRRP and life signs
   (`atomos-vrrp`'s machine of two members; the life signs of
   09-pairlifesigns, inside the members' own tunnels), its virtual router
   derived as the router pair's is; the one health adapter serves both
   (roadmap M5.5, the block 10-pairplan). Connections that ended on the
   failed machine are lost and made again by their clients; connections
   forwarded through a router pair are kept by the pair's connection table
   kept in step (M5.5). The edge never retries a request that is not
   idempotent.

8. **No hand-over of listening sockets between binaries** (the
   coordinator's ruling servinglayers-2, D-20261231-1920-2, told to the
   owner on 2026-12-31). An atomos update writes a slot and takes effect
   only by a reboot (decision 0067; D-20261225-0414: a single machine's
   update interrupts, several machines hide it); a program is replaced in a
   running system only by its own restart, in which point 2 keeps every TCP
   connection not yet accepted. What changes while the edge runs -- routes,
   certificates -- is swapped in place without a dropped connection: the
   reload without a dropped connection the owner accepted with the study
   httpcore (D-20261225-0902) stays whole. The edge's drain on stop is the
   core's (04-httpserver2 item 7 (b)), its deadline short enough that the
   queue holds what comes until the new process stands.

## Alternatives

- **The kernel's accept queue alone, each program binding its sockets**
  (the coordinator's starting point). Refused: a restart refuses
  connections (measurement 0589: 55 of 800), a closed member of a group
  resets those waiting, and a server on a privileged port needs the right
  to bind.
- **One socket shared by every thread (`EPOLLEXCLUSIVE`)**, the form for a
  socket given today. Refused as the only form: one queue all threads take
  from spreads by the waiting order (measurement 0525: one idle thread took
  61 to 91 %); systemd can hand a group instead.
- **A new binary taking the sockets over (SCM_RIGHTS, nginx's, HAProxy's,
  Envoy's, Pingora's way) or by the descriptor store.** Refused: no atomos
  update replaces a running program (point 8); it would be a second
  restart path for nothing.
- **Balancing or failover in the accepting part.** Refused: no system read
  does it; the accepting part knows no endpoint, no health and no request.
- **The balancing part in atomos-reactor, in atomos-http-server, or in the
  edge.** Refused: point 6's reasons.
- **ServiceLB or MetalLB for the cluster entry.** Refused: both are pods
  on the restricted pod security's exceptions, and ServiceLB forwards
  through kube-proxy's DNAT (the edge's record's reasons); the cluster
  entry is the Network Manager's VRRP, as 0047's row says.
- **An L4 balancer tier (IPVS, Katran, ECMP by BGP).** Not now: atomos's
  sites have one uplink and a few machines; one active machine with a
  standby carries them. It is the next layer if a site outgrows one
  machine's edge, and it would stand between A and C, never in D.

## Consequences

- The reactor's `Listening::Bound`, its datagram binding in production and
  its `impl Listener` over `accept_from` go: the first two with
  05-reactorlistening, which measures TCP's steering on a group handed
  (its key, the members' order, a socket systemd bound as root and handed
  to a service's user), the last with 01-tcpaccepting.
- By point 8, 07-edgereload item 2 is struck and 07-edgereload2 set aside
  (QUIC's generations across binaries); the block edgedecision records the
  edge's point 4 as "configuration and certificates are swapped in place; a
  restart loses no connection not yet accepted". Should servinglayers-2 be
  reversed, both come back.
- A site whose single machine reboots for an update is unreachable for the
  reboot; only a pair or a cluster entry hides it, by its address.
