# reflect

## Summary

Multicast DNS and SSDP passed one way between the networks a router provides,
along the firewall's own allowances (roadmap M5.68, Q-492), by
`atomos-reflect` -- a program of atomos's own, a service with no capability
([decision 0284](../decisions/0284-mdns-and-ssdp-reflected-one-way.md)).

A device sees an announcement only if it may reach what is announced
(network-isolation research, section 5.1). So the reflector reflects exactly
what the firewall already lets through, and nothing else:

- **Between two networks**: a route `from: T` `to: S` makes the pair
  *announcer S, listener T*. What is announced on `S` -- a printer's `_ipp._tcp`,
  a media server's SSDP `NOTIFY` -- is re-sent into `T`, filtered to what `T`'s
  clients may reach: the route's `ports`, or every port where it names none.
  What `T`'s clients ask is passed into `S`. Nothing of `T` is reflected into
  `S`: that needs a route the other way.
- **Within one network whose clients are kept apart** (`isolation: clients`,
  the default): a client reaches another only through the router, at the
  openings of the project's machines on it ([`firewall`](firewall.md), the
  hairpins). Those machines' announcements are reflected to the network's
  clients, filtered to those openings -- never an opening narrowed to one
  sender, such as a backup hub's -- and only as the machine says them
  itself: what another client announces of the machine's address, or its
  goodbye for it, is never passed. A client's question goes to the machines
  alone, by unicast from the router's address, so that no other client
  hears what was asked. Their answers come as the client asked for them:
  to a multicast DNS question asked from port 5353 with the
  unicast-response bit clear, by multicast into the network, as RFC 6762
  section 6 asks and as a conforming querier takes them alone -- what any
  client could have asked for itself with the bit set, so all the others
  learn is that someone asked (decision 0284, amended 2026-12-30: the
  ruling mdnsqm-1 (a)); to one with the bit set, a legacy one and an SSDP
  search, to that client alone.

A name a responder on a network has claimed -- by a unique record or a probe
-- is never passed into that network from another, for as long as the claim's
TTL: probes are not reflected, so multicast DNS's own conflict resolution never
runs across the router, and a device elsewhere could otherwise take over a
listener's names with a cache-flushing record.

The pairs are derived once, by `atomos_config::reflection`, from the routes --
their ports read by `atomos_config::openings::carried`, as the firewall's
forward chain reads them -- and from the openings, by
`atomos_config::openings::hairpins`, as the firewall's hairpins are; the module
and the claims read the pairs.

What the build writes for it, where anything is reflected:

- **Its table**, `/usr/lib/atomos/reflect/table.json`, on the verified root:
  the networks that take part, each with the router's own address and prefix,
  every pair with what the listener may reach, and the port the SSDP searches
  are sent from. Written by the program's own writer, and read back by the
  program's own reader before it is written, so that the build never lays down
  a table the program would refuse.
- **Two units**, `atomos-reflect@mdns.service` and
  `atomos-reflect@ssdp.service`, through [`systemd-unit`](systemd-unit.md) and
  so under the baseline every unit carries, each running
  `/usr/lib/atomos/atomos-reflect <mdns|ssdp> /usr/lib/atomos/reflect/table.json`
  (its command line, `atomos-reflect PROTOCOL TABLE`; it answers `--help` and
  `--version` as every program does), in the base's network layer,
  `base-network.slice` ([decision 0152](../decisions/0152-layer-isolation.md)),
  beside the resolver whose protocol multicast DNS is: what a router provides
  between its networks never depends on what runs above its base.

The program is one atomos ships beside the `atomos` binary in a release, or
in the directory `atomos build --programs` names ([the CLI](../../manual/src/reference/commands.md)); the
build puts it into the image where this module writes its units, and refuses
a build that needs it and was handed none.

## Parameters

None of its own. What is reflected follows from fields other modules read:

| Field | Effect here |
| --- | --- |
| `firewall.routes` | A route between two networks this machine provides, each with a wire and no internet behind it, makes a pair: its destination announces, its source listens |
| `firewall.routes[].ports` | What the listener may reach of the announcer; every port where the route names none |
| `networks[].isolation` | `clients` (the default): the openings of the project's machines on the network are reflected to its clients. `none`: the clients reach each other directly, and nothing is reflected within the network |

Decided here and not offered:

- **One way.** A pair never reflects back; a route the other way makes a pair
  of its own.
- **Never with the internet.** A network the internet is behind or reaches
  into, a WireGuard-only network, and one this machine does not provide take
  no part: multicast lives on one link, a tunnel carries none, and a network
  somebody else runs is theirs (Q-330).
- **Rate-limited twice**: the program holds each sender to 20 packets a second
  and 50 at once, and a network to 500; the firewall holds each sender to 100
  a second and 100 at once before the program sees anything.
- **What it sends bounded by bytes**: what a sender's datagrams make it send
  is held to 29,440 bytes a second and 73,600 at once, a network's to
  736,000 a second -- the datagrams above, at the 1,472 bytes a reflected
  datagram holds -- and what it sends for one datagram to any one place to
  twice that datagram's bytes and twice the datagrams of 1,472 bytes they
  fill (`atomos_reflect::mdns::AMPLIFICATION`). Twice, because a response
  its sender compressed must still pass whole in datagrams that each state
  their names anew, written compressed as multicast DNS writes them (RFC
  6762 section 18.14); and no more, so that no stranger's datagram is
  multiplied past it toward anyone (CONTRIBUTING §12, C-AMPLIFICATION-1;
  `ci/datagram-answers.tsv`). A place is a network's group or one host,
  whichever of its ports it asked from; SSDP's reflector sends one place
  at most two datagrams of at most twice the bytes heard
  (`atomos_reflect::ssdp::AMPLIFICATION`), so that many searches from one
  host, or in its name, bring it two copies of an answer at most. A legacy
  answer's SRV target is written whole (RFC 6762 section 18.14).
- **A record once a second**: a record is multicast into a network at most
  once in a second (RFC 6762 section 6); a repeat within the second is
  withheld and counted.
- **A goodbye inside the second does not pass.** A goodbye heard less than
  a second after its record was multicast into a network is withheld like
  any repeat, and the record stays passed: listeners keep it until the
  sender's next goodbye, which passes a second on, or its TTL, as they do
  when a goodbye is lost, and the reflector's own goodbye as it stops says
  it a second after its last multicast. Why: a goodbye is the same record
  (section 10.1), and one let through within the second would let any
  sender make the reflector multicast twice a second what it may once.

## Prerequisites

- **Declares** [`system-file`](system-file.md) and
  [`systemd-unit`](systemd-unit.md).
- **Needs** nothing else: no package, no secret, no account.
- **Nothing** where no pair exists: no step, no file, no unit, no port opened,
  and no program in the image.

## Declared ports

On each network that takes part in a pair ([`firewall`](firewall.md#declared-ports)):

| Port | From | Why |
| --- | --- | --- |
| `udp/5353` | each network of a pair | Multicast DNS, to the group `224.0.0.251` |
| `udp/1900` | each network of a pair | SSDP, to the group `239.255.255.250` |
| `udp/61900` | each announcing network | The answers to the SSDP searches the reflector sends there |

Each is held to 100 packets a second and a burst of 100 per sender. None of the
three answers a unicast probe to the router's own address: the multicast sockets
are bound to the groups' addresses, so a probe of 5353 or 1900 finds no listener
and is told so, and the search socket answers nothing it did not ask first -- so
`firewall:answers/<network>` lists none of them.

The search port, `REFLECTOR_SEARCH_PORT`, is 61900, above Linux's ephemeral
range (32768 to 60999), so that nothing else on the router is handed it as a
source port.

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-reflect@mdns`](../rights/atomos-reflect@mdns.md),
[`atomos-reflect@ssdp`](../rights/atomos-reflect@ssdp.md).

- **A user of the moment with no capability and no device** (`DynamicUser=yes`,
  `CapabilityBoundingSet=`, `PrivateDevices=yes`): the ports 5353 and 1900 are
  unprivileged, joining a group asks for nothing, and binding a socket to its
  card (`SO_BINDTODEVICE`) asks for nothing since Linux 5.7.
- **Local sockets and the internet's families alone**, for systemd's
  notification and the multicast sockets; no netlink -- a card that appears,
  vanishes or is renumbered is noticed by asking the kernel for its index, and
  the program ends with exit 75 to be started anew.
- **Its table read-only** (`ReadOnlyPaths=`), on the verified root.
- **64 MiB and four tasks.** What it remembers is bounded, a few thousand names,
  searches and senders.
- **Watched** (`WatchdogSec=1min`) and started again after every failure, two
  seconds after the first, waits growing to a minute, and never given up on.
- `systemd-analyze security` scores each unit 1.4; each is held under the
  ceiling its unit says (`X-AtomosExposure=`,
  `hardening:confined/atomos-reflect@mdns.service`,
  `hardening:confined/atomos-reflect@ssdp.service`).

## Cut to atomos

**Checked:** 2026-12-22

A program of atomos's own, cut to the protocols it reflects:
[RFC 6762](https://www.rfc-editor.org/rfc/rfc6762) (multicast DNS: link-local
scope, a response from beyond the link discarded, a hop limit of 255),
[RFC 6763](https://www.rfc-editor.org/rfc/rfc6763) (DNS-based service
discovery, the records filtered one by one), and the
[UPnP Device Architecture 2.0](https://openconnectivity.org/developer/specifications/upnp-resources/upnp/)
(SSDP: `NOTIFY` and `M-SEARCH`, a hop limit of 2, the answer to a search at the
port it came from). A sender's address on a link can be forged: the isolation of
the port the sender is on prevents that, not the reflector.

| For | Decision | Why |
| --- | --- | --- |
| Security | What is reflected is what the firewall lets the listener reach, derived from the same allowances | A device that sees an announcement it cannot reach is told about a network it has no business with |
| Security | One way, and never across the internet | A reflector that reflects both ways makes every network as visible as the most open one |
| Security | A reach of one machine admits what the machine says of itself alone; within a network, questions go to its machines by unicast, and the answers come as the asker asked: by multicast to a QM question, to the asker alone otherwise | Isolation keeps a network's clients apart: one must not speak for a server, nor overhear another's questions |
| Security | A name claimed on a listener is never passed into it from elsewhere | No device on another network takes over a listener's names by flushing its caches |
| Security | No capability, no device, no netlink | Nothing it reads from the network can make it more than a user of the moment |
| Stability | Exit 75 on a card changed, started again after two seconds, never given up on | A socket bound to a card that went away hears nothing; starting anew binds every card as it then is |
| Stability | Rate-limited per sender and per network, in the program and in the firewall | One chatty or hostile device spends its own budget, never another's |
| Security | What it sends for a datagram is at most twice the datagram, by bytes and by datagrams, to any one place, and a budget of bytes sent per sender and per network | A reflector is no amplifier: a stranger's datagram is not multiplied toward a network or a host |
| Interoperability | A record once a second into a network, a QM question answered by multicast, a QU one by unicast | RFC 6762 sections 5.4 and 6: a conforming querier discards a unicast answer to a QM question |
| Speed | One process, one loop, no thread per network | A handful of packets a second at rest |

## Tests

**Mechanism (L1).** `crates/atomos-modules/tests/reflect.rs`:

| Assertion | Why it is there |
| --- | --- |
| `what_the_build_writes_is_the_table_the_reflector_reads` (oracle): the table the build writes, read by the program's own reader, holds the route's pair one way, its ports, the router's addresses and the search port | What the build writes is what the program does |
| Within a network kept apart, the table reaches the server's address and its opening alone | Never the whole network, never more than the server opens |
| Each unit: notify, watchdog, restart after two seconds with no start limit, a user of the moment, no capability, no device, `AF_UNIX AF_INET` (IPv4 alone, Q-570), 64 MiB, four tasks, its table read-only, started at boot, in `base-network.slice` (and `crates/atomos-modules/tests/layers.rs` holds every golden case's instance there) once the networks are up (`network-online.target`) and waited for by no target, which would hold the boot with it (no default dependencies, after `basic.target`) | The hardening above, as systemd reads it |
| Nothing is written, and no reflector port opened, with one provided network or two with no route between them | Nothing where nothing is reflected |
| The firewall opens 5353 and 1900 on both networks of a pair, and the search port on the announcer alone | The listener is never searched |
| A step with no table is refused | Nothing the planner does not produce |

**The derivation** (`crates/atomos-config/tests/reflection.rs`): a pair exactly
for each route between two provided, wired, internet-less networks, one way;
its reach the route's ports, or every port; within an isolated network the
machines' openings and none narrowed to one sender; nothing touching the
internet, a tunnel or a network another machine provides; and a property test
over generated route sets against a model written from those rules.

**The program** (`crates/atomos-reflect`): its table's reader, mDNS filtered
record by record, SSDP read and filtered by where its devices are, and its
budgets, with property tests and afl targets. `tests/amplified.rs` holds
archreview-r123 F2's two inputs of 1,441 and 8,978 bytes to the factor of
two, every record passed (before the writer compressed names: 6.50 and
7.29 times them), the allowance's cut, and a response heard ten times in
a second multicast once; `serving.rs`'s tests hold a sender's responses
to its budget of bytes, red without it; the afl target `reflect_mdns`
holds every datagram heard to the factor and every record to the second.

**Golden copies**: `tests/golden/reflect/routed.txt` and
`tests/golden/reflect/isolated.txt`.

**Derived claims**, asked on the running machine: `reflect:mdns/<S>/<T>`,
`reflect:ssdp/<S>/<T>`, `reflect:one_way/<S>/<T>` and `reflect:rate/<N>` (for a
network announcing into another), each with a breaker, and
`reflect:same_network/<N>` -- a client announcing a machine's opening at the
machine's address is not seen -- which no table makes untrue and the program's
own tests show able to fail; and `hardening:confined/` and
`hardening:running/` for both units.

**Isolation (netns oracle)**: `crates/atomos-reflect/tests/within.rs` builds a
switch whose ports are kept apart in network namespaces, a server and two
clients on it, and the program on the router: one client's question reaches
the server by unicast; asked as a conforming querier of multicast DNS asks,
its answer comes by multicast into the network when the unicast-response bit
is clear -- red where it comes by unicast, which that querier does not take --
and by unicast to it alone when the bit is set; SSDP's answer to it alone.
The other client hears no question or search and no SSDP answer, of
multicast DNS the multicast answer alone, though it hears what the router
sends to both groups, the control that it is not deaf.

## Pitfalls

**A route is what reflects.** A printer on `printers` is not found from
`private` until a route `from: private` `to: printers` lets `private` reach it;
and then only the services on the route's `ports` are announced.

**One way means one way.** With a route `from: private` `to: printers` alone, a
printer never sees `private`'s announcements: nothing on `printers` may reach
`private`.

**`isolation: none` reflects nothing within the network**: its clients hear
each other's multicast directly, as on any switch.

**A card that changes restarts the reflector**, for a moment: what was
remembered of announcements is asked again.

**On a router pair both members reflect** (decision 0128): each table names
the pair's virtual address and the partner's own, whose packets are never
reflected again, so nothing loops between the two; a listener hears each
announcement twice, once from each member, as a responder does after its own
repeats.

## Example

A router whose office reaches the printers on IPP and raw printing:

```yaml
# gw01.atomos.yaml
networks:
  - network: private
    socket: pci-0000:00:10.0
    tagged: false
    role: provider
  - network: printers
    socket: pci-0000:00:11.0
    tagged: false
    role: provider
  - network: external
    socket: pci-0000:00:12.0
    tagged: false

firewall:
  routes:
    - from: private
      to: printers
      ports: [tcp/631, tcp/9100]
    - from: private
      to: external

dns:
  upstream: [9.9.9.9, 149.112.112.112]

vault:
  unlock: passphrase

acknowledge:
  - warning: state-in-memory
    digest: 51d43e018ac773eceb891e124234cb772570679b7dba58315b712078309a3ca7
    because: what it keeps is fetched or handed out again at every start
```

The printers' `_ipp._tcp` announcements reach `private`, filtered to
`tcp/631` and `tcp/9100`; nothing of `private` reaches `printers`.

## See also

- [decision 0284](../decisions/0284-mdns-and-ssdp-reflected-one-way.md) -- the reflector, and what it is held to
- [firewall](firewall.md) -- the routes and openings the pairs are derived from
- [systemd-unit](systemd-unit.md) -- the baseline its units are written under
- [the roadmap](../planning/roadmap.md), M5.68 -- the reflector, and what it lands with
