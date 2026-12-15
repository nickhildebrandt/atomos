# 0086 -- XDP, and the limit on a DHCP client

**Date:** 2026-12-14 · **Status:** accepted 2026-12-14, by the owner's voice
(Q-408 answered (c), extended; Q-444); the foundation and the DHCP limit
built 2026-12-15 on `feat/xdp-foundation` (roadmap M5.49), the router
hardware's measurement waiting for stage 3; M5.50 not built ·
**Amends:** roadmap M5.28 (its XDP part moved to M5.49) · **Research:**
atomos-coordination `research/atomos-as-a-switch.md` §3, §7,
`research/gateway-security.md` §1;
[measurement 0095](../measurements/0095-what-a-packet-socket-sees-before-the-filters.md)
· **Paragraphs:** §3, §12

## Context

CONTRIBUTING §12 says everything has a rate limit, and that one client
must never trigger a limit for everybody. Kea answers a client without an
address over a raw packet socket, which is handed every frame before
`tc` and nftables (measurement 0095), so the firewall's per-address DHCP
limit no longer limits Kea (Q-408). A DHCP starvation or flood therefore
reaches Kea unbounded on Debian 13, whose Kea 2.6 has no `limits`. XDP sees
a frame before any packet tap.

## Decision

**(c), extended: an XDP program on every interface Kea serves limits DHCP
per port and per MAC address, plus a total**, built with the XDP
foundation (roadmap M5.49). Until then there is none, and the `kea` page
says so. DHCP starvation and flooding are to be solved properly, not
approximated.

**XDP for security atomos-wide**, in the owner's words "get everything out
of it that there is", as long as speed and performance do not suffer:

- **The foundation**: programs in C compiled at build time by Debian's
  clang in the build sandbox and embedded in the program that loads them;
  the loader **aya**, pure Rust on stable over the `bpf` system call (no
  libbpf, no external command); `CAP_BPF` held by `atomos-node` alone;
  native XDP where the driver has it, generic otherwise; a claim compares
  the tag of the program on every interface it is attached to with the
  tag of the image's object; a breaker detaches. Kernel 6.12
  checks no BPF signature, so integrity rests on the verified image and on
  no other service holding `CAP_BPF`; signed BPF is revisited with forky.
- **What it does**: rates per port, per MAC and in total by traffic class
  (storm control in front of the nftables floor), DHCP per MAC on
  unbridged interfaces, and M5.28's drops of what the ruleset would drop
  anyway -- **only ever stricter than the ruleset, never a bypass** (Q-341).
- **SYN floods on exposed services**: nftables' synproxy, derived for every
  TCP service an `internet: exposed` network reaches, its MSS from the
  path's MTU; XDP SYN cookies only where stage 3 measures synproxy
  saturating.
- **Every program measured**: throughput, latency and power with and
  without, on the router hardware; `bpf_jit_harden=2` stays and its cost is
  measured.

On a bridged network the packet socket sits behind the bridge's hooks, so
there the ruleset's per-client limit applies again (decision
[0085](0085-atomos-as-a-switch.md)); XDP still bounds the port.

## As built (M5.49)

- **The object lies on the verified root, not inside `atomos-node`.** The
  `ingress` module compiles the program in the build facility (decision
  0056) with `clang-19 -target bpf -mcpu=v3 -O2 -nostdinc -Werror`, keyed
  by the sources, the arguments and every package of the environment, and
  writes it to `/usr/lib/atomos/xdp/ingress.o`, which dm-verity holds to
  the signed image as it holds the program that loads it. Embedding it
  would have meant a compiler run by `atomos-node`'s build script on the
  machine that builds atomos -- an external command outside the facility,
  which §3 grants nowhere -- for the same integrity.
- **aya 0.16** loads it, with its default features off; **aya-obj 0.6**,
  aya's own reader of an object, is a development dependency alone, with
  which a test holds the compiled object's maps and program to the layout
  the loader writes. Both are MIT or Apache-2.0. No atomos crate has an
  `unsafe` block for it.
- **Native where the driver has XDP, generic otherwise**, on every
  attachment. Each link is made by `bpf(BPF_LINK_CREATE)`; the unit opens
  no socket of any family, so aya's fallback to netlink -- an attachment
  that would outlive the process -- cannot happen, and the program leaves
  every interface when `atomos-node` ends.
- **The DHCP limit** is a theoretical arrival time per budget (the generic
  cell rate algorithm, ITU-T I.371), kept by compare-and-swap; an exchange
  lost to other processors four times drops the frame and is counted as
  contention, apart from the budgets. **A client is known when it holds a
  lease**: `atomos-node` reads Kea's lease file every round (five seconds)
  and writes the hardware addresses that hold a lease in the subnet Kea
  serves on an interface into a table the program only reads. A known
  client is held to the ruleset's 60 a minute, and to 64 a second per port
  and 256 in total; every other hardware address is a newcomer however
  often it is seen -- 30 a minute each, four a second per port and sixteen
  in total. **Known means asking for itself**: Kea keys a lease by the
  BOOTP `chaddr`, not by the frame's Ethernet source, so a message is a
  known client's only where its `chaddr` is an Ethernet address (htype 1,
  hlen 6) equal to the frame's source and that source holds a lease; a
  sender that borrows a known client's source to ask for other addresses
  is a newcomer under that source, held to one newcomer's 30 a minute
  (security review of c3f67d8e, finding 2). It is not dropped outright: a
  Wi-Fi repeater that rewrites the source of the clients behind it (MAC
  address translation) sends exactly this, and its clients stay served as
  newcomers. Kea's default `match-client-id: true` keys a lease by the
  client identifier (option 61) where one is sent, as RFC 2131 §4.2
  requires: a sender that borrows a known client's source *and* hardware
  address and varies its client identifier is held to that client's own
  60 a minute -- spoofing one client's address at layer 2 always costs
  that client its share -- and takes at most that many leases; the
  program reads no options. A lease takes two messages (RFC 2131 §3.1), so **a starvation
  takes at most eight leases at once and two a second per port after**:
  the newcomers' budgets bound how fast a pool empties, and a client that
  holds a lease is served whatever the flood sends. **What is not
  claimed**: a pool never empties under a flood that lasts long enough --
  at two leases a second a /24 lasts about two minutes -- and a new client
  competes with the flood for the newcomers' share while it lasts. No
  setting at layer 2 tells a made-up address from a new client's; ports
  of a switch that limit the addresses each port may use (IEEE 802.1X,
  port security) do.
- **Records are made only for what is let through.** A newcomer's, a
  broadcaster's and a multicaster's record each lie in a table of their
  own (least recently used first out), made only once a frame of the source
  passes its budgets; a broadcaster's and a multicaster's only within a
  budget of new records per port (256 and 512 a second), so that a flood of
  made-up sources turns a table of 65,536 over in no less than two minutes
  and never evicts a client with a lease, which lies in a table the program
  never writes. The ports' budgets lie in a hash table sized to every
  budget of 256 ports, never evicted, and forgotten with the port.
- **VLAN tags**: every packet tap of a port, Kea's packet socket among
  them, sees a tagged frame before the kernel hands it to the VLAN's
  interface -- the first boot of the gateway showed a voice VLAN's flood
  reaching Kea's socket on its port untouched. So a frame is read behind
  its tags on the port, as the kernel strips them, up to two: a tag for a
  VLAN of the machine's carries the judging to that VLAN -- its
  protections, budgets and clients, the `vlans` table `atomos-node` writes
  from the VLAN each attachment names, as the configuration declares it,
  and the port `/sys/class/net/*/iflink` says (the kernel's `/proc/net/vlan`
  is root's alone, which the first breaking boot found the loader could not
  read: it was told of no VLAN, so a VLAN's floods were held by its port's
  budgets alone, and a client known on the VLAN only was judged as a
  newcomer of the port, which the spoofed-source flood on the voice VLAN
  showed by a lease its mend could not win; that claim now fails wherever
  the program is told no VLAN) -- a priority tag
  (VLAN 0, IEEE 802.1Q), which the kernel strips and reads past, is read
  through, and a tag for a VLAN that is none of the machine's ends the
  carrying, the frame judged where it stands by what lies behind all its
  tags. A third tag is dropped. **A tag within a tag is judged, never
  passed** (security review of c3f67d8e, finding 1): the first build
  passed it on the port as "the inner VLAN's", whose interface stood aside
  for everything, while that interface strips the inner tag and hands its
  own packet taps -- Kea's socket on the VLAN -- the frame as untagged, so
  a double-tagged flood was judged by nobody. The VLAN's own attachment
  now stands aside only for what reaches it untagged, which its port
  judged; a frame that reaches it still tagged is judged there again by
  its own walk, which also covers a card whose offload took the outer tag
  off before the port's program ran. A card that takes the tag off in hardware would hide it:
  the kernel's way to read it beside the frame
  (`bpf_xdp_metadata_rx_vlan_tag`, Linux 6.8) needs a program bound to one
  device and is not offered by igb, e1000e or virtio-net, so a drop-in
  turns the offload off on every card: beside udev's default link and
  beside its link for USB cards, which a USB card matches first -- udev
  applies one link file only, and the first build's drop-in to the default
  alone left a USB card's offload on, its VLANs judged by the port's
  budgets (security review of the amended build).
- **A client's DHCP message from 0.0.0.0** to its server by unicast (RFC
  2131 §4.4.4) is not dropped for its source: Kea's packet socket, which
  the ruleset's drop never stood in front of, answers it.
- **A message to a server is read at least as widely as Kea's packet
  filter reads one**: every UDP datagram to port 67 in a first fragment,
  from whatever port, to whatever address and of whatever length its IPv4
  header claims. The first build budgeted
  only UDP from 68 to 67 whose header left room for UDP's, while Kea's
  filter (`PktFilterLPF`) asks the destination port and address -- the
  broadcast address or the interface's own -- and nothing of the source
  port or the length, and Kea answers a message from any port -- a
  relay's 67 among them -- and commits a lease on a request with no offer
  before it: a flood from port 1234 went past every budget (security
  review of the amended build). A narrower reading than the server's own
  is a way around the limit, so the program reads at least as widely as
  the server does; it asks no destination address, so a datagram to port
  67 the gateway would route elsewhere is held to the same budgets, as
  the first build held one from port 68. A relay on a protected interface
  is held to the newcomers' share, as any message whose `chaddr` is not
  its source.
- **An IPv4 header the stack refuses** -- a version other than 4, a header
  shorter than 20 bytes -- is dropped on every protected interface, counted
  apart: the stack never takes it (`ip_rcv_core`), and a packet tap still
  reads it; Kea's filter reads no version, and one that claims a short
  header reads the port where it should not.
- **The link is asked of the kernel each round**: the file descriptor
  information of each link (`/proc/self/fdinfo`) says the interface it runs
  on, nought once another process detached it; a link no longer on its
  interface is attached again and said at the journal's warning.
- **A detach takes the VLANs with it, in the same step.** The loader
  tells the program which VLANs it judges on their ports (`vlans`), and
  sets a VLAN's interface to stand aside for what reaches it untagged. A
  detach that left either behind opened a window until the round's end:
  a VLAN's interface detached left its entry naming protections that went
  with it, which the program reads as none, so the port passed the VLAN's
  tagged frames and no program judged them on the VLAN's interface; a
  port detached left its VLANs' interfaces standing aside for frames no
  port judged. The loader's detach now first sets the port's VLANs'
  interfaces to judge for themselves, then takes away every entry that
  names the interface as port or as VLAN -- the port judging such a frame
  as its own -- and only then closes the link; each state between two of
  its writes judges every frame, and the reattach claim asks the program's
  verdicts at each step. What remains is the kernel's: a port's link
  another process detaches leaves its VLANs' interfaces standing aside
  until the next round sees it (at most `ROUND`, 5 s) -- as such a process,
  holding `CAP_NET_ADMIN` and `CAP_BPF`, could take every link off anyway.
- **A port is attached before what is stacked on it.** Linux attaches no
  XDP program to an interface one of whose upper interfaces runs one
  (`dev_xdp_attach`: "Cannot attach when an upper device already has a
  program"), and a VLAN's interface is its port's upper interface. The
  first build attached in the configuration's order and reattached a lost
  link alone: a port whose link went while its VLAN's stayed was refused
  every round, for good -- the port unjudged and the VLAN's interface no
  longer standing aside -- and a VLAN listed before its port would have
  refused the port from the first round (found by the reattach claim's
  first boot with a VLAN). Each round now attaches lower interfaces before
  upper ones, as the kernel lists them (`/sys/class/net/<port>/upper_*`),
  and a port attached anew has the attached interfaces stacked on it taken
  off first and attached again after it, within the round.
- **The object is pinned**: its SHA-256 is written in `atomos-node`'s
  layout. The build refuses a compile of any other digest, naming both,
  before it keeps it; the pin is part of the key a result is kept under,
  so a kept result is one the pin admitted. An oracle holds a compile of
  the sources to it, and the claim holds the image's object to it.
- **IPv4 alone**: the program reads no IPv6 header. Nothing it does applies
  to IPv6, DHCPv6 or router advertisements; the ruleset still decides
  those, and DHCPv6 is not served by atomos.
- **The claims**: the kernel's verdicts on frames the daemon makes, run by
  `BPF_PROG_TEST_RUN` on the image's object -- the early drops, a priority
  tag, DHCP from 0.0.0.0, headers the stack refuses, a client with a
  lease, newcomers never made known by being seen again, a VLAN's frames
  on its port, a tag within its tag in every reading and a third tag, a
  tagged frame on the VLAN's own interface, a known client's source
  borrowed to ask for other addresses, messages to the server's port from
  any port and of any claimed length, and 300,000 broadcasts and as many
  discoveries from made-up sources after which every record is kept --
  with what a frame
  costs; on every interface it is attached to, the attached program's tag
  equal to the tag the kernel gives the image's object, and the object's
  digest the pinned one; and from the prober's wire a starvation, each
  made-up address asking twice and taking what it is offered, holding to
  the newcomers' leases while a client with a lease is leased again and a
  new client after it finds a free address -- sent from the made-up
  addresses (`ingress:dhcp_flood/<n>`), from the known client's borrowed
  source (`ingress:dhcp_flood_spoofed_source/<n>`, held to one newcomer's
  budget), and on a network that arrives tagged with a priority tag within
  its tag (`ingress:dhcp_flood_double_tagged/<n>`); and `atomos-node`'s own round,
  over an instance of the image's program on a veth the daemon makes,
  attaching it again after the kernel took the link off -- the interface
  deleted and made again at the same index, so that only the link's
  `fdinfo` tells. Breakers: the object hidden (`ingress:verdicts`,
  `ingress:reattached`); for `ingress:attached/<n>`, the unit's restart
  held back by a runtime drop-in and its process killed while it runs, so
  that the kernel takes its links with it and nothing of the unit's says
  so; `atomos-node` stopped for each flood. A breaker that calls
  `BPF_LINK_DETACH` on the unit's own link is not built: no safe interface
  atomos may use offers it (aya 0.16 keeps `BPF_LINK_GET_FD_BY_ID` to
  itself and has no detach; netlink refuses to detach a link), and a link
  pinned in bpffs so that a breaker could remove it would outlive a loader
  that dies, against "nothing it did outlives it". Deleting the interface
  is the kernel's one other way to take a link off, and the reattach claim
  uses it where deleting harms nothing.

## Alternatives

- **(a) accept the gap until Kea 3.0** (forky): "no limit" is not a state
  atomos ships (§12).
- **(b) ISC's Kea packages**: a second package source and its key, against
  §12a.
- **(d) limit what Kea answers**: limits the wrong thing; the flood still
  costs Kea its work.
- **libbpf-rs, or programs in Rust (aya-ebpf)**: the first adds C libbpf
  for nothing aya lacks; the second needs nightly and `build-std`, which
  the toolchain rule forbids.
- **XDP SYN cookies first**: behind a 500 Mbit/s line nftables already
  drops everything the line can carry; XDP pays off on internal 10 GbE and
  for per-MAC limits.

## Consequences

- One mechanism for every early drop, with the ruleset still the one
  place that decides what passes.
- A card without native XDP gains little: generic XDP costs about what
  nftables costs, which the documentation says per driver.
- No setting on a router stops a volumetric attack above its line rate;
  only the provider can, and the documentation says so openly.
