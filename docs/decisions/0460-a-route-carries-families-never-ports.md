# 0460 -- A route carries families of the protocol catalogue, never ports

**Date:** 2026-12-31 · **Status:** amended; accepted 2026-12-22 by the
coordinator, delegated by the owner (D-20261222-2056-16: F-A1, option (a),
item 11.2 of D-20261222-2056-10), following from the owner's Q-336
(2026-12-10, in writing) as Q-479 confirmed it (2026-12-16); this record
written by the block routeservices · **Amended by:** the coordinator's
ruling of 2026-12-31 on the block's review, decisions 1 (b) and 4 (a): a
route carries its families' servers' ports, never their registered ones,
and the catalogue gains `streaming` · **Paragraphs:** rules.md S-PRINCIPLE-7, S-CLASS-3,
S-CLASS-12 · roadmap M5.67 · [Q-336](../QUESTIONS.md#settled),
[Q-479](../QUESTIONS.md#settled), [Q-492](../QUESTIONS.md#settled),
[Q-561](../QUESTIONS.md#settled) ·
[0082](0082-no-compatibility-before-1-0.md),
[0284](0284-mdns-and-ssdp-reflected-one-way.md)

## Context

The owner's rule is "services, never ports: a configuration says which
service is reachable how and from where, and the firewall follows" (Q-336),
and "the principle holds throughout" (Q-479). A service already says what it
`speaks` from atomos's protocol catalogue, and its `ports` was removed on
2026-12-23. A route -- a permission to forward from one network to another
-- still took `ports: [tcp/80, tcp/443]`, a list of numbers, as its one
narrowing (the conformance audit of 2026-12-22, cluster SERVICES-NOT-PORTS;
decisions-r60 R60-1 counted 44 such lines in the documentation, the
examples and the tests).

The coordinator put the owner's question as F-A1: (a) a route names named
traffic classes of atomos's catalogue, and `ports` is refused; (b) `ports`
stays as a named, acknowledged exception. It answered (a), as following
from Q-336 and Q-479. The catalogue already groups its protocols in
families by their use (`docs/schema/protocols.md`, "Families"), each
protocol with two sets of ports: those a server of it answers on, and
those the IANA registry assigns it over each transport, a port of either
belonging to one family alone. What selects traffic by its use selects
families: a guest network's allowlist (Q-561), the outward denylist of
internal networks (M5.124), and a route.

## Decision

1. **A route says what it carries by family**: `carries: [web, mail]`, each
   a family of the one catalogue (`atomos_config::protocols::Family`) --
   never a second list of classes. The route carries the ports a server
   of each of the families' protocols answers on (`protocols::served`),
   and nothing else, no echo among it: what it opens is what something
   answers on (CONTRIBUTING §12, "single things are opened"). The ports
   the registry assigns a protocol over each transport stay the reading of
   a list that shuts traffic out, a denylist, which must leave no half of
   a protocol open (`protocols::registered`, M5.124). *Amended 2026-12-31*
   (the coordinator's ruling (b) on the review): first written as the
   registered ports, which opened udp/22, udp/80, udp/631 and others that
   no server answers on.
   Without `carries` it carries every TCP and UDP port and an echo, as a
   route without `ports` did (Q-255): `carries` is a narrowing (S-CLASS-3).
2. **A route's `ports` is refused at its line**
   (`schema::removed::RoutePorts`), naming Q-336, this record and decision
   0082: nothing is translated before 1.0.
3. **One reading.** `openings::carried` stays the one reading of what a
   route carries: the forward chain, the named limits a rate counts
   through, the claims of the route (`firewall:port/<pair>/<port>`, one for
   each port of its families, said of the line naming the family) and the
   reflector's pairs (decision 0284) all take it.
4. **A family the catalogue lacks is added there**, with its protocols and
   their judgement for the risk analysis, never written beside it. With
   this record the catalogue gains `messaging` -- XMPP between a client and
   a server and between servers, MQTT and MQTT over TLS -- and `printing`
   -- IPP and AppSocket --, which the routes to a printers' network in the
   documentation carry, and `streaming` -- RTSP, a camera's or a media
   server's stream --, which a route to a cameras' network carries
   (*amended 2026-12-31*, the coordinator's ruling (a) on the review):
   RTSP's connection on tcp/554 and a stream interleaved in it, never RTP
   over UDP, which flows from the camera back on ports each session
   negotiates and which the route from the client's network to the
   camera's does not carry -- it crosses only where a route from the
   camera's network to the client's carries its ports; a client asks for
   the stream over TCP.
5. **The same permission twice** is judged by families: a family twice in
   one entry, and two entries for one pair, are refused as the ports were.
6. **No route within one network.** A route from a network to itself stays
   refused whatever it carries: where the network's clients are kept apart
   it would open every client to every other, the blanket trust Q-492 rules
   out. A path between two clients names its ends: a machine of the
   project's service by its `reachable_from` (the hairpins of M5.67's first
   slice), and a device that runs no atomos by its entry of the device
   directory, whose present addresses the firewall's owner fills at run
   time, once roadmap M5.294 builds it on the directory (M18.33).

## Consequences

- What a route lets through widens to whole protocols: `carries: [web]` is
  tcp/80, tcp/443 and udp/443 (HTTP/3), where `ports: [tcp/443]` was one.
  That is the price of naming traffic by its use, and the reason a family
  is one of whole protocols.
- A route that carries `vpn` alone reaches UDP alone (IPsec, OpenVPN and
  WireGuard answer over UDP); the reflector's judgement of such a pair,
  SSDP's location reached at no TCP port, holds for it.
- A route carries its families' ports by their standards, and a service
  may answer elsewhere: PostgreSQL moved to `postgresql/15432`, a web
  console on a protocol with no port of its own (`administration/9090`).
  Such a service behind a route that names its family, the route's
  source network reaching it through the route alone, is refused at the
  family while the project is assembled, naming the machine, the service
  and the port (REQ-FIREWALL-254; *added 2027-01-02*, the coordinator's
  ruling (c) on the block's second review), so that no route leaves it
  unreachable with nothing said; until roadmap M5.303 is built, such a
  service is reached through a route that names no family, which carries
  every TCP and UDP port. M5.303 derives the lasting answer: a route that
  names a family also carries the ports the project's own services of that
  family answer on at its destination, moved or unassigned ones included,
  read from the assembled project as the firewall follows the services
  (Q-336); the refusal then falls away. Software the catalogue does not
  describe (`tcp/7777`) belongs to no family and is carried only by a
  route that names none.
- 03-yamlwordsnet renames `firewall.routes` to `firewall.forwarding`; it
  carries `carries` across unchanged.
