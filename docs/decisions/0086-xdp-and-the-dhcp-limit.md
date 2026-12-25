# 0086 -- XDP, and the limit on a DHCP client

**Date:** 2026-12-14 · **Status:** accepted 2026-12-14, by the owner's voice
(Q-408 answered (c), extended; Q-444); the foundation and the DHCP limit
built 2026-12-15 on `feat/xdp-foundation` (roadmap M5.49), Kea held behind
it fail-closed 2026-12-16 (the coordinator's decision on the attach window
stage 3 found); split into oneshot units that alone hold `CAP_BPF`, the
program pinned, 2026-12-16 (the owner's approval of the daemon
responsibilities research, §8.3, §9), a missing card a fault of the
hardware and no failed boot (the owner's decision of 2026-12-16); a card
of a bond judged by a oneshot of its own as it appears, in place of a
restart of its networks' units from a udev rule, 2026-12-25 (the review of
controlclients, finding 1; roadmap M21.50; *A card of a bond* below); the
router hardware's measurement waiting for stage 3; M5.50 not built ·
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
  libbpf, no external command); `CAP_BPF` held by the short-lived units
  that load and attach the program alone, no process holding it once they
  are done (see *Placement and privileges*);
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

## Placement and privileges (2026-12-16)

One job per program run, the least privilege each, and no code that parses
what a client sent in a process that holds a capability (CONTRIBUTING
§12b; the daemon responsibilities research, §8.3, §9). The first build ran
one resident daemon, `atomos-node`, holding `CAP_BPF` and `CAP_NET_ADMIN`
for the machine's life while it parsed Kea's lease file -- text every DHCP
client shapes. It is split by what each part needs:

```text
 boot ─► run-atomos\x2dingress-bpf.mount   bpffs, mode 0750, owned by atomos-ingress
            │
            ▼
   atomos-ingress.service            oneshot, CAP_BPF + CAP_NET_ADMIN, a network
   `atomos-ingress load`             namespace of its own: loads the object, pins
            │                        program + maps; a check of the boot
            ├──────────────► atomos-ingress@<network>.service   (one each)
            │                oneshot, CAP_BPF + CAP_NET_ADMIN, the machine's
            │                interfaces, no socket; BindsTo= its interface's
            │                device: `attach <attachment>` enters
            │                (interface, VID) -> network on every interface the
            │                network's frames are judged on, links each, pins
            │                the links, states "protected on port N"
            │                                   │ BindsTo=, After=, wanted by
            │                                   ▼
            │                atomos-kea@<network>.service       (one each served)
            │                Kea on the network's interface alone, as _kea,
            │                its own configuration and lease file
            │
            ├──────────────► atomos-ingress-card@<socket>.service  (one each card
            │                of a bond) oneshot, as a network's unit; BindsTo=
            │                the card's device, by the name udev gives it from
            │                its socket: `attach-card <socket> <attachment>...`
            │                enters each network on the bond for the card and
            │                links it; a network's unit on the bond is after it
            │
            ├──────────────► atomos-ingress-clients.service
            │                user of the moment, no capability, no network:
            │                reads every Kea's leases (group _kea), writes the
            │                one pinned table its group may write (0660);
            │                Type=notify, a watchdog
            │
            └ after all ───► atomos-ingress-assessment.service
                             the account, no capability: `assess <attachments>`
                             classes each network by what the kernel runs;
                             a check of the boot
```

- **What outlives a run is pinned, not held.** The program, its maps and
  each link are pinned in a BPF file system of the program's own at
  `/run/atomos-ingress/bpf` (a mount unit, `nosuid,nodev,noexec`, mode
  0750, owned by the system account `atomos-ingress`). A pinned link
  outlives the process that made it, and unlinking its pin detaches it;
  so the oneshots exit, and **no process of the machine holds `CAP_BPF`
  once they are done** -- the claim `ingress:privilege_unheld` holds every
  process of atomos's units but the test daemon to it. The loader's stop
  (`unload`) takes every pin away, and with the links' pins the program
  off every port.
- **The clients' teller holds nothing.** Linux 6.5 and later govern
  `BPF_OBJ_GET` on a pin by the file's mode alone;
  `kernel.unprivileged_bpf_disabled` gates only `BPF_MAP_CREATE` and
  `BPF_PROG_LOAD`. A spike (2026-12-16, a bare QEMU guest on Debian's
  6.12 kernel, `unprivileged_bpf_disabled=2`) showed a process with
  no capability at all, in the directory's group, open a 0660 pinned map
  and update it, and one outside the group refused (`EACCES`); and showed
  a pinned link outliving its maker and its pin's unlink detaching it. So
  `atomos-ingress clients` runs as a user of the moment with no
  capability, no network, in Kea's group to read its leases and in the
  account's group to write the one table the loader pins 0660 (`clients`);
  every other map is 0600. The OpenSSH-style split into a privileged
  writer and an unprivileged parser, held in reserve, is not needed. Its
  `bpf` call is a case of the unit module's closed list of its own
  (`PacketFilterTable`), argued in its unit.
- **One Kea for each network, bound to the network's unit** (the review of
  the split, 2026-12-16; the resilience research's G2). Debian's single
  `kea-dhcp4-server.service` served every network in one process, so a
  packet that crashed it, or a restart of any network's unit -- which it
  followed (`PartOf=`) -- stopped every network's DHCP. Each network Kea
  serves now has `atomos-kea@<network>.service`, atomos's own unit under
  the baseline: Kea on the network's interface alone
  (`/etc/kea/kea-dhcp4-<network>.conf`, `"interfaces": [ "<network>" ]`),
  its leases in a file of its own (`/var/lib/kea/kea-leases4-<network>.csv`),
  its process's file in a runtime directory of its own and no lock file
  (`KEA_PIDFILE_DIR`, `KEA_LOCKFILE_DIR=none`). It is bound to the
  network's unit of the program (`BindsTo=`, `After=`) and wanted by it,
  and the network's unit is bound to its interface's device: Kea runs on a
  network exactly while the program protects it, and a network that goes
  -- its card taken out, its VLAN taken down -- stops its own Kea and no
  other's. A failed Kea starts again after a wait growing from a second to
  a minute, with no start limit (`RestartSteps=`, `StartLimitIntervalSec=0`,
  the research's G3 for this unit). The runtime list of interfaces
  `atomos-ingress served` wrote, Kea's `PartOf=` cascade and the 30 s
  patience beside the device are gone: per-network units make each of them
  unnecessary, and a dependency is the kernel's and the service manager's
  truth where the list was a copy of it.
- **The boot's assessment tells the version's faults from the hardware's**
  (the owner's decision of 2026-12-16, refined by the review).
  `atomos-ingress-assessment.service` runs once every network's unit and
  Kea had their start, as the account with no capability, and classes each
  network by what the kernel runs (research/resilience.md §2): *protected*
  -- the statement names the port the interface is on now, the program's
  table names the network on every interface its frames are judged on, and
  a pinned link runs the program on each; *absent*, a fault of the
  hardware -- neither its interface nor any card the machine's binding
  names for it (a hardware address, or a PCI slot as an ancestor of the
  interface's device) is there: said at the journal's critical level, and
  the boot goes on; *unmade*, a fault of the image or its configuration --
  the interface is not there and a card it arrives on is: a VLAN or a bond
  NetworkManager did not make; *unprotected*, a fault of the image -- it is
  there, and the program does not protect it; and *unserved*, a fault of
  the image -- the program protects a network Kea serves, and within a
  minute its Kea holds no packet socket on the interface (packet(7)'s
  list, owned by Kea's user): a Kea that fails at every start never fails
  its unit, which restarts it without a limit. The assessment and the
  loader are checks of the boot (`boot-complete.target` requires them):
  a version on trial with an image fault falls back; one with a card
  missing does not. The units that may be absent -- a network's unit and
  its Kea -- are no checks: a device that never comes leaves them not
  started ("dependency", never "failed").
- **A port that appears later is protected before Kea answers on it.**
  Plain ordering covers boot: a VLAN or a bond NetworkManager makes after
  the loader started is the device the network's unit is bound to, and the
  network's Kea waits for the unit. After boot, each network's device
  upholds the network's unit (`Upholds=`, a drop-in of the device's unit):
  while the device is there, systemd starts the unit whenever it finds it
  stopped -- as the interface appears anew, and once a stop its going
  queued has run, though NetworkManager made it again within 30 ms, before
  the stop ran (the router's boot, 2026-12-16, where neither a start
  wanted by the device, `SYSTEMD_WANTS`, nor a `systemctl restart` run from
  a udev rule survived: the one is dropped against the queued stop, the
  other runs while udev still handles the event and fails `BindsTo=`). The
  network's Kea, bound to the unit, starts again after it: an interface
  made again or a card plugged in is attached for, stated and only then
  served (`ingress:late_port/<network>`, a card taken off its PCI bus and
  found again; `ingress:vlan_remade/<network>`, a VLAN NetworkManager takes
  down and makes again). A bond's card plugged in again is no new interface
  of the bond's: it is judged by a unit of its own (*A card of a bond*,
  below). The drop-ins lie under `/etc`, which wins over `/run`: a breaker
  holds them aside rather than shadowing them (CONTRIBUTING §7).
- **A card of a bond is judged by a unit of its own** (amended 2026-12-25,
  roadmap M21.50; the review of controlclients, finding 1, and decision
  0313's last item). The first build restarted every network's unit on a
  bond from a udev rule, `RUN+="/usr/bin/systemctl --no-block restart
  atomos-ingress@<network>.service"`, when a card of the bond appeared:
  root and unconfined, started by udevd, and every network on the bond,
  its Kea with it, stopped and started for one card. Now each card the
  machine's binding names for a bond has
  `atomos-ingress-card@<socket>.service`, a oneshot of the network units'
  account, capabilities and confinement, which enters every network on the
  bond into the table for the card -- its index, each network's VLAN --
  and links the program to it, whether or not the bond holds the card yet;
  what a card that went left -- its networks' entries at an index no
  interface has any more, a link's pin no entry needs -- it takes away as
  it starts and as it stops. It is bound to the card's device and the
  device upholds it, as a network's device upholds the network's unit.
  The card's device is named by udev from the socket, an alias of its
  unit (`SYSTEMD_ALIAS=/sys/subsystem/net/atomos-cards/<socket>`,
  systemd.device(5)): by the PCI slot (`KERNELS==`), or by the hardware
  address the card came with -- `ATTR{address}==` while no bond holds it,
  `ATTR{bonding_slave/perm_hwaddr}==` once one does, since a bond gives
  each card it holds the bond's address, which is another card's -- only
  an interface with a device beneath it, and at every event of the card's
  but its going, since udev writes a device's properties anew at each. The
  rule names a device; it runs nothing. The unit attaches the program to
  the card, not the card to the bond: the bond's members stay
  NetworkManager's to make, and atomos's own network manager's after it
  (roadmap M21.3, M21.5). The units and the rule are a bridge: the network
  manager's attach in its phase T3, before it brings a link up -- a bond's
  card plugged in again among them -- is roadmap M21.20's, which retires
  them with `atomos-ingress@`, so that the table never has two writers;
  until it, this block's units are the only ones. No network is bridged
  yet ([0085](0085-atomos-as-a-switch.md)), so no bridge's port has a
  unit; the change that bridges one says how its ports are judged.
  **Why the two ways that failed do not apply**: no start is run from a
  rule, so nothing runs while udev still handles the event; and the start
  is the device's upholding, not a start wanted by it, which systemd makes
  whenever it finds the unit stopped while the device is there -- after a
  stop the card's going queued has run, whenever the card came back.
  **What now holds**, in place of "a card plugged in restarts every
  network on the bond": the bond, its networks' units and their Kea run on
  while a card goes and comes back -- the addresses' servers go on
  serving on the bond's other cards, and nothing of the bond's restarts
  when the card returns; the card is judged by its own unit as it
  appears, before NetworkManager makes it the bond's where the unit's
  start comes first; and a network's unit leaves an entry on a card its
  bond does not hold to the card's unit, taking its own away only where
  its frames are judged under another VLAN now, or where the interface
  went. A network's unit on a bond is ordered after its cards' units:
  `After=` orders the starts queued together -- at boot among them -- so
  that it states the network, and its Kea starts, once each card's start
  has ended, judged or failed; it waits for no start still to come. A card
  there at boot is judged all the same, since the network's unit enters
  each card of its bond that is there itself. A bond taking a card gives
  it the bond's address -- another card's -- and opens it, tens to
  hundreds of milliseconds on a real card, before it keeps the card's own
  (`bond_enslave`, Linux 6.12): a card's run inside that window finds no
  card by its socket and fails. So a card's unit that failed is started
  again after 200 ms, the waits growing to 30 s, with no start limit
  (`Restart=on-failure`): the device's upholding alone is held to
  systemd's five starts in ten seconds, and would leave the card failed
  and unjudged inside the window -- a debt until M21.20 attaches the
  program before the link is up. The poll by which a network's unit
  waited up to 30 s for each card to be the bond's (`ci/polls.tsv`, owner
  programpolls) goes with it: a card being made the bond's carried the
  bond's address and could not be found by its own, and the card's own
  unit, started again, judges it once the bond keeps the card's address.
  **What is not claimed**: after boot, that the card's unit runs before
  NetworkManager makes the card the bond's is an order of events, not of
  units -- both act once udev has handled the card's event -- and a card
  made the bond's inside its unit's failed run is unjudged until the run
  started again; REQ-FIREWALL-145 (a port that appears protected before
  Kea answers on it) holds for a bond's card plugged in after boot only
  once M21.20 attaches the program before the link goes up. A card's unit
  the kernel refuses for good leaves the card unjudged while the bond's
  networks are served on its other cards, said at the journal's error
  level at each run, where the first build's restart left the bond's
  networks unserved. `ingress:card_returned/<network>`, once a machine on
  the first network Kea serves on a bond, takes a card of the bond off its
  PCI bus and finds it again: every network's Kea runs on in its start
  throughout, and the card, back at a new index, runs the image's program
  and judges a frame of the network arriving on it as the network's;
  broken by each card's device's upholding drop-in held aside.
- **A bond's networks are judged on its cards.** The kernel's receive path
  (`__netif_receive_skb_core`, Linux 6.12) runs a program attached to an
  interface first, then takes a VLAN tag off and hands the frame to the
  bond's receive handler: a program on the bond itself sees every frame
  untagged, judging a VLAN on the bond as the bond's own network (the
  review's H3). So the program is attached to each card of the bond --
  natively where the card's driver can, generically otherwise -- and the
  tables are keyed by the card's index; the bond itself carries none, and
  Linux refuses a program on a card whose upper device runs one. A card is
  found by the bond's `lower_*` entries and by the identity the machine's
  binding gives it, so that a card NetworkManager has not enslaved yet is
  judged before its first frame for the bond. `ingress:judged/<network>`
  runs the live program on a tagged frame as arriving on each card.
- **No `CAP_PERFMON`.** The kernel's verifier holds a loader without it
  to the rules it holds an unprivileged one to: no write to part of a
  stack slot that holds a spilled pointer, and its mitigations of
  speculative execution kept. The first boot of the split loader was
  refused so: LLVM had given the slot of the spilled context, once no path
  needed it, to a 32-bit value. Granting `CAP_PERFMON` would have lifted
  the mitigations as well, so the object is compiled with no spilled
  register's slot shared (`-mllvm -no-stack-slot-sharing`), at a cost of
  24 bytes of stack (232 of 512); the router's boot loads it.
- **Least privilege, measured**: `systemd-analyze security --offline`
  scores the loader 1.2, a network's unit 1.6 and the clients' teller 1.0
  (systemd 257), each held under its ceiling (1.5, 1.9, 1.3) on the
  booted machine.

## As built (M5.49)

- **The object lies on the verified root, not inside `atomos-ingress`.**
  The `ingress` module compiles the program in the build facility
  (decision 0056) with `clang-19 -target bpf -mcpu=v3 -O2 -nostdinc
  -Werror -mllvm -no-stack-slot-sharing`, keyed by the sources, the arguments and every package of the
  environment, and writes it to `/usr/lib/atomos/xdp/ingress.o`, which
  dm-verity holds to the signed image as it holds the program that loads
  it. Embedding it would have meant a compiler run by `atomos-ingress`'s
  build script on the machine that builds atomos -- an external command
  outside the facility, which §3 grants nowhere -- for the same integrity.
- **aya 0.16** loads it, with its default features off; **aya-obj 0.6**,
  aya's own description of an object, is a dependency of the program as
  well as of a test since the split: a pinned program is opened by its
  attach type, a name aya does not re-export. Both are MIT or Apache-2.0.
  No atomos crate has an `unsafe` block for it.
- **Native where the driver has XDP, generic otherwise**, on every port
  and every card of a bond's (above). Each link is made by `bpf(BPF_LINK_CREATE)` and
  pinned; the units open no socket of any family, so aya's fallback to
  netlink -- an attachment no pin governs -- cannot happen.
- **The DHCP limit** is a theoretical arrival time per budget (the generic
  cell rate algorithm, ITU-T I.371), kept by compare-and-swap; an exchange
  lost to other processors four times drops the frame and is counted as
  contention, apart from the budgets. **A client is known when it holds a
  lease**: `atomos-ingress clients` reads Kea's lease file whenever Kea
  writes its directory (inotify), and at the latest when the first lease
  it knows ends, and writes the hardware addresses that hold a lease in the
  subnet Kea serves on a network, keyed by the network's number, into a
  table the program only reads. A known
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
  budget of 256 networks, never evicted, and forgotten with the network.
- **The program runs on ports alone, and judges a frame as its network's.**
  Every packet tap of a port, Kea's packet socket among them, sees a tagged
  frame before the kernel hands it to the VLAN's interface -- the first
  boot of the gateway showed a voice VLAN's flood reaching Kea's socket on
  its port untouched. So the program is attached to each network's port --
  the network's interface, or the one its VLAN is on, which the kernel's
  `iflink` names -- and its table of networks is keyed by **(the port's
  index, the VLAN's number)**, 0 for what arrives untagged, each entry the
  network's protections and number: a frame is read behind its tags as the
  kernel strips them, up to two; a priority tag (VLAN 0, IEEE 802.1Q),
  which the kernel strips and reads past, is read through; the first tag
  of a VLAN the port carries for a network carries the judging to that
  network -- its protections, budgets and clients -- and a tag for a VLAN
  that is none of the machine's leaves the frame the port's own network's,
  judged by what lies behind its tags. A third tag is dropped, and **a tag
  within a tag is judged, never passed** (security review of c3f67d8e,
  finding 1). The first build attached the program to the VLAN's interface
  too, which stood aside for what its port judged; a VLAN's interface no
  longer runs it, so no detach of one can leave a frame unjudged, and the
  stacking rules the first build needed -- a port attached before what is
  stacked on it, VLANs taken off with their port in one step -- are gone.
  The VLAN is told from the configuration, as the network declares it (the
  kernel's `/proc/net/vlan` is root's alone). A card that takes the tag off
  in hardware would hide it: the kernel's way to read it beside the frame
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
- **A port's link is shared by its networks, and goes with the last.** A
  network's unit takes a lock on the pins' directory for its run, enters
  its network at (port, VID), removes the network's entries at any other
  port, links the port where no live link runs the program there (a link
  is asked of the kernel through its descriptor's information, nought once
  the kernel took it off), and unlinks a port no network names any more;
  its stop withdraws the statement first, then the entries, then each link
  no network needs. Two networks on one port, started at once, see each
  other's entries whole.
- **The object is pinned**: its SHA-256 is written in `atomos-ingress`'s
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
  known client's source borrowed to ask for other addresses, messages to
  the server's port from any port and of any claimed length, and 300,000
  broadcasts and as many discoveries from made-up sources after which
  every record is kept -- with what a frame costs (`ingress:verdicts`;
  every frame as arriving on the loopback, the one interface every
  machine has, the kernel refusing a test run on an index no interface
  has); on every interface a network's frames are judged on -- its port,
  or each card of its bond -- the attached program's tag equal to the tag
  the kernel gives the image's object, and the object's digest the pinned
  one (`ingress:attached/<n>`, level three: asked again while the machine
  settles); the live program judging a frame tagged with a network's VLAN,
  run as arriving on each of those interfaces, as the network's
  (`ingress:judged/<n>`); each network's Kea serving it as the program
  protects it, or -- its interface not there -- not running, and the boot's
  assessment saying it missing (`ingress:served/<n>`); a network's Kea
  stopped and holding no socket while its unit is held in its start, every
  other network's running on, and its own back once the unit attaches
  (`ingress:dhcp_held_back/<n>`, once a machine); a card taken off its bus
  and found again, the Kea of each network on it stopping with it and
  serving the new port only after the program is on it, every other
  network's running on (`ingress:late_port/<n>`, once a machine, on the
  first network on a card); a card of a bond taken off its bus and found
  again, every network's Kea running on in its start and the card judged
  by its own unit once it is back (`ingress:card_returned/<n>`, once a
  machine, on the first network Kea serves on a bond); a VLAN taken down
  and made again by NetworkManager, its Kea back only after the program
  (`ingress:vlan_remade/<n>`, once a machine); no process of atomos's
  holding `CAP_BPF` or `CAP_SYS_ADMIN` but the test daemon
  (`ingress:privilege_unheld`); and
  from the prober's wire a starvation, each made-up address asking twice
  and taking what it is offered, holding to the newcomers' leases while a
  client with a lease is leased again and a new client after it finds a
  free address -- sent from the made-up addresses
  (`ingress:dhcp_flood/<n>`), from the known client's borrowed source
  (`ingress:dhcp_flood_spoofed_source/<n>`, held to one newcomer's
  budget), and on a network that arrives tagged with a priority tag within
  its tag (`ingress:dhcp_flood_double_tagged/<n>`). Breakers: the object
  hidden (`ingress:verdicts`); the links' pins taken away, which detaches
  them (`ingress:attached/<n>`) -- the detach the first build could not
  offer, as nothing was pinned; the network's unit started again attaching
  the next VLAN (`ingress:judged/<n>`); the network's Kea told to serve no
  interface (`ingress:served/<n>`); its binding to the network's unit taken
  out of its unit file, which no drop-in can do (`ingress:dhcp_held_back/
  <n>`); each network's device's upholding drop-in held aside, so that
  nothing starts a network's unit as its interface appears
  (`ingress:late_port/<n>`, `ingress:vlan_remade/<n>`); each card of a
  bond's device's upholding drop-in held aside, so that nothing judges a
  card as it comes back (`ingress:card_returned/<n>`, amended 2026-12-25);
  a unit of atomos's name started holding
  `CAP_BPF` (`ingress:privilege_unheld`); and for each flood, the limit
  lifted on its network -- its unit started again with an attachment
  limiting no DHCP, still protecting it, so that its Kea serves it.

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
- DHCP on a network depends on that network's unit of the program: where
  it fails, or a card is missing, that network is not handed addresses and
  the journal says why -- the rest are. Where the loader fails, every
  network's unit and Kea with it stop: no network is served without the
  limit (§12), and the boot's check fails. Clients keep their leases
  (twelve hours) through such an outage; new clients wait.
- A network's unit restarted -- its interface made again, a card plugged
  in -- starts that network's Kea again and no other's: a few seconds in
  which its new clients wait. One process for each network costs a few
  MiB of memory each. A card of a bond plugged in again starts no
  network's unit and no Kea again: its own unit judges it (amended
  2026-12-25).
- A card without native XDP gains little: generic XDP costs about what
  nftables costs, which the documentation says per driver.
- No setting on a router stops a volumetric attack above its line rate;
  only the provider can, and the documentation says so openly.
