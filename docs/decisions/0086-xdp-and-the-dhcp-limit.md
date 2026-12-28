# 0086 -- XDP, and the limit on a DHCP client

**Date:** 2026-12-14 · **Status:** amended 2026-12-24 (the compiler of
the XDP programs, below); accepted 2026-12-14, by the owner's voice
(Q-408 answered (c), extended; Q-444); the foundation and the DHCP limit
built 2026-12-15 on `feat/xdp-foundation` (roadmap M5.49), Kea held behind
it fail-closed 2026-12-16 (the coordinator's decision on the attach window
stage 3 found); split into oneshot units that alone hold `CAP_BPF`, the
program pinned, 2026-12-16 (the owner's approval of the daemon
responsibilities research, §8.3, §9), a missing card a fault of the
hardware and no failed boot (the owner's decision of 2026-12-16); the
router hardware's measurement waiting for stage 3; M5.50 not built;
amended 2026-12-24 (D-20261224-1421): every unit that holds a protection
kept on while the machine runs, [below](#kept-on-while-the-machine-runs-2026-12-24) ·
**Amends:** roadmap M5.28 (its XDP part moved to M5.49) · **Amended by:**
the owner's decisions of 2026-12-24 (D-20261224-0010, -0014, -0016,
-0205; transitionrecords: the official Clang compiles the XDP programs) ·
**Research:**
atomos-coordination `research/atomos-as-a-switch.md` §3, §7,
`research/gateway-security.md` §1;
[measurement 0095](../measurements/0095-what-a-packet-socket-sees-before-the-filters.md)
· **Paragraphs:** §3, §12

> **Amended 2026-12-24** (transitionrecords; the owner, voice, 00:10,
> 00:14 and 00:16, D-20261224-0010, D-20261224-0014, D-20261224-0016; and
> 02:05, D-20261224-0205). The XDP programs in C are compiled by the
> official Clang/LLVM release, fetched finished at its newest stable
> version, in the build sandbox, in place of the distribution's compiler:
> the Debian stable environment the sandbox runs in gives tools only
> ([0300](0300-the-exit-from-debian.md) point 2 as amended). Until the
> facility's recipes take that toolchain (roadmap M24.5), the ingress
> program is still compiled by Debian's `clang-19` from the environment
> (`atomos_modules::ingress`). The rest of the foundation stands.

> **Amended 2026-12-25** (block xdploader; the dependency audit's item 9,
> roadmap M5.159; the owner's rule against polling, D-20261223-0720-2):
> **atomos loads the program itself, and a bond's cards are heard, not
> polled.** aya and aya-obj -- some 33,000 compiled lines and 710 `unsafe`
> tokens for 17 lines of use, which reached the configuration, the test
> daemon and the `atomos` command -- gave way to eight calls of `bpf(2)` of
> `atomos-syscall`'s (`bpf`: `BPF_MAP_CREATE`, the four element commands as
> one, `BPF_PROG_LOAD`, `BPF_OBJ_PIN`, `BPF_OBJ_GET`, `BPF_PROG_TEST_RUN`,
> `BPF_OBJ_GET_INFO_BY_FD`, `BPF_LINK_CREATE`, under SC-19) and a reader of
> the one object of atomos's own (`xdp::object`, fuzzed by
> `read_xdp_object`): an ELF-64 relocatable file of little-endian BPF, its
> maps legacy definitions in `maps` and its relocations the maps'
> (`R_BPF_64_64`) alone -- no BTF, no CO-RE relocation, no global data, no
> subprogram, none of which the object has. D-20261222-2201 ships the XDP
> programs prebuilt "as CO-RE objects"; the ingress object stays none --
> it reads no kernel structure, so a CO-RE relocation would have nothing
> to move, and the reader refuses `.BTF` and `.BTF.ext` -- until a program
> first reads one, and the relocator of BTF and CO-RE is written then
> (roadmap M5.219; the coordinator's ruling of 2026-12-25 on the block's
> review). The object is compiled without BTF -- no `-g` among the
> compiler's arguments -- and its digest is pinned. The spike before
> it (0.5 day) said yes: the object, read section by section, needs only
> those relocations (`llvm-readelf-19`, `llvm-objdump-19`), and the loader
> on the gateway under QEMU loads, pins, links and runs it as aya did (the
> acceptance test `a_prober_asks_a_gateway_what_only_its_networks_can_answer`,
> passed on the block's tree, 2026-12-25).
> What the build, the units and the test daemon share of the program is a
> crate of its own, `atomos-ingress-definition`, so the configuration and
> the build link none of the loader; the interface a link runs on is asked
> of the kernel (`bpf_link_info`), no longer read from `/proc`. **A network
> on a bond** waits for its cards in a run of its own before its attaching
> unit: `atomos-ingress join <attachment>`, by
> `atomos-ingress-cards@<network>.service` -- the account, no capability,
> the machine's network namespace with netlink alone, one for each network
> the machine's binding gives a card, which the network's unit wants and
> comes after, and which is part of the network's unit (`PartOf=`), so
> that every restart of the network's unit -- a card plugged in again, a
> claim's breaker or mend -- waits for the bond again before it attaches:
> a `Wants=` of a oneshot that stays active starts nothing. It joins route netlink's group of links before it first
> asks the kernel's links, judges the bond's membership from each dump of
> them -- anew after each announcement -- and ends once the bond holds a
> card of each socket its binding names, or at `SETTLING`, the one
> deadline, each card still missing said as a fault of the hardware
> (Q-499, REQ-FIREWALL-214); the poll of sysfs every 100 ms is gone. The
> attaching unit keeps no socket of any family -- netlink beside
> `CAP_NET_ADMIN` could reach the firewall, the routes and netlink's way of
> attaching XDP, which outlives the process -- one unit per privilege
> level (Q-497). When the reconciler attaches (roadmap M21.20), the wait
> goes with it.

> **Amended 2026-12-28** (the archreview-r78 addendum; the coordinator's
> ruling Q1 (a) on the brief trialnetwork): **a version's own networks
> are a check of the boot, and a card away stays the hardware's.**
> `atomos-update-networks.service` asks NetworkManager, at every start and
> before `boot-complete.target`, of each administration and update network
> the machine binds to a card: its profile loaded, its device brought up
> or coming up, never failed for a reason of the configuration's
> (`NMDeviceStateReason` 4, 9, 12, 15, 50, 65, 66, 68) -- a version on
> trial whose network configuration is broken falls back. A network that
> never answers, a cable out and a WLAN with no access point fail nothing;
> a card NetworkManager knows no device of is the hardware's, as above:
> said at the journal's critical level, never failing the version. It waits
> on NetworkManager's signals alone, bounded by 20 s from its start, above
> NetworkManager's own six seconds for a card's link and the 1.6 to 2.0 s
> a virtual card took from NetworkManager's start to activated (measured
> 2026-12-28 in QEMU); what the bound ends is
> judged by NetworkManager's word then (REQ-UPDATE-247; `docs/modules/updates.md`).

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
  the loader atomos's own over `atomos-syscall`'s `bpf` calls (aya, pure
  Rust on stable, until 2026-12-25; no libbpf, no external command); `CAP_BPF` held by the short-lived units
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
  other runs while udev still handles the event and fails `BindsTo=`). A
  udev rule reloads the unit when a card it arrives on appears
  (`ATTR{address}==`, or `KERNELS==` for a PCI slot) while the interface
  is there and is not the card: a bond's card plugged in again is no new
  interface of the bond's, and the reload (`atomos-ingress reattach`,
  2026-12-24, as a unit kept on is refused a restart by hand) attaches the
  network to it in place, its Kea serving on
  (`ingress:bond_card/<network>`, one card of the bond taken off its PCI
  bus and found again, the bond staying). Where the interface itself
  is made again, the network's Kea, bound to the unit, starts
  again after it: an interface made again or a card plugged in is
  attached for, stated and only then served (`ingress:late_port/<network>`,
  a card taken off its PCI bus and found again; `ingress:vlan_remade/
  <network>`, a VLAN NetworkManager takes down and makes again). Both lie
  under `/etc`, which wins over `/run`: a breaker holds them aside rather
  than shadowing them (CONTRIBUTING §7).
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
- **atomos's own loader** loads it (2026-12-25, above): its reader of the
  object, `xdp::object`, and `atomos-syscall`'s `bpf` calls, whose one
  `unsafe` block each is the crate's `raw` module's, under SC-19. aya 0.16
  and aya-obj 0.6 loaded it until then.
- **Native where the driver has XDP, generic otherwise**, on every port
  and every card of a bond's (above). Each link is made by `bpf(BPF_LINK_CREATE)` and
  pinned; the loader has no way to attach over netlink -- an attachment no
  pin governs -- and the units that hold `CAP_NET_ADMIN` open no socket of
  any family; the wait for a bond's cards, which needs netlink, is a unit
  of its own that holds no capability.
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
  *Found 2026-12-28*
  ([measurement 0487](../measurements/0487-what-a-vlan-gets-of-the-port-network-s-dhcp-server.md),
  roadmap M5.270): the same taps hand the Kea of a network served
  untagged on a port every VLAN's frame of that port, its tag in the
  metadata, which Kea's filter does not read -- so "one Kea for each
  network, on the network's interface alone" does not hold there: a host
  on a VLAN takes the port network's addresses, its whole pool, and
  releases or declines another's lease. The program judges such a frame
  as the VLAN's and cannot keep it from the port's taps; how it ends is
  open (M5.270).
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
  **Amended 2026-12-24** (netcodestandard, archreview-r46 R46-12): the
  compiler and the object's digest stand in one record,
  `xdp::layout::COMPILER` -- the package, its path, its release and the
  SHA-256 of the object it makes -- which the build's step, the oracle and
  the claim read alike. The build holds the environment's package to the
  record's release before it compiles, and the oracle holds the machine's
  compiler to it, so that a moved compiler is said as one, never as a
  digest that differs; a move of the compiler (D-20261224-0014) is a
  change of the record, its digest reviewed against the sources, and of
  the two cells of `ci/oracles.tsv` that name the oracle groups' program,
  which a test holds to the record's path, in one commit. The host's
  package of the compiler, `ci/tools.tsv`'s `clang-19` row (installed for
  `deps` alone, so a host set up for the mechanism stage alone skips both
  XDP groups by name), is 04-basesdk's to replace.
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
  bound to the network's unit, read (`ingress:dhcp_held_back/<n>`, once a
  machine) -- the hold itself, the Kea stopped and holding no socket while
  its unit is held in its start, every other network's running on, and
  its own back once the unit attaches, takes the program off the network
  and is asked by the QEMU test of the gateway alone (below, "Claims");
  a card taken off its bus
  and found again, the Kea of each network on it stopping with it and
  serving the new port only after the program is on it, every other
  network's running on (`ingress:late_port/<n>`, once a machine, on the
  first network on a card); a VLAN taken down and made again by
  NetworkManager, its Kea back only after the program
  (`ingress:vlan_remade/<n>`, once a machine); a card of a bond taken off
  and found again, the program linked on it by the network's unit
  reloaded, not started again, and every network's Kea serving on
  (`ingress:bond_card/<n>`, once a machine, on the first network on a bond
  of two cards); no process of atomos's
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
  <n>`); each device's upholding drop-in and the image's udev rule held
  aside, so that nothing starts a network's unit as its interface appears
  nor reloads it as a card of its bond comes back (`ingress:late_port/<n>`,
  `ingress:vlan_remade/<n>`, `ingress:bond_card/<n>`); a unit of atomos's
  name started holding `CAP_BPF` (`ingress:privilege_unheld`); and for
  each flood, the limit lifted on its network -- its unit started again
  with an attachment limiting no DHCP, still protecting it, so that its
  Kea serves it.
- **Each Kea on its own interface alone, across a restart (amended
  2026-12-24, keavlan).** "One Kea for each network, on the network's
  interface alone" did not hold over time: Kea 2.6.3, trying its sockets
  again (`service-sockets-max-retries`, set so that an interface whose
  address came after Kea started was served), looks for interfaces anew
  at every try and opens one made since it started as its own
  (`CfgIface::openSocketsForFamily`; fixed by ISC in 3.0.3 and 3.1.5,
  Debian's is 2.6.3). On the gateway the Kea of `private`, started before
  its address, took the `voice` VLAN made after it, failed on its port
  while `voice`'s Kea held it, tried again every five seconds -- and once
  `voice`'s Kea stopped, held its port, so that `voice`'s Kea failed
  "failed to bind fallback socket to address 10.30.0.1, port 67" and the
  VLAN went unserved until both were started again. Now each Kea opens
  its sockets once, as it starts, all of them or it ends
  (`service-sockets-require-all`, no retries), and its unit's recovery
  starts it again; claimed by `ingress:dhcp_restarted/<n>`, which makes
  the gateway's state itself (the Kea beside kept trying its sockets, its
  port held by `atomos-testd`, the VLAN taken down and brought up again
  once the Kea beside has looked for its interfaces, the VLAN's
  Kea stopped longer than a Kea waits between tries, no other taking its
  interface meanwhile, both put back after) and fails on the
  configuration before; broken by the Kea beside told to serve the
  interface and to try again every half second; the retry's own path is
  shown by the oracle as well,
  `each_network_s_kea_holds_its_own_interface_s_port_and_no_other_s`
  (measurement 0352). The unit's recovery waits at most five seconds,
  Kea's own wait between tries before. That the unit's restart stands in
  for the address's arrival is a wait by retry where an event exists, as
  Kea's own retry was: `wait-online@<network>` (roadmap M21.20) starts
  Kea on the event, and atomos's own DHCPv4 server that replaces Kea (the
  owner's answer 11.4 of 2026-12-22) starts on it and binds the one
  interface by a privileged opener; either ends it.

## Kept on while the machine runs (2026-12-24)

**Amended 2026-12-24** (D-20261224-1421; the owner, voice, passed on into
the chat: changing a running machine's state, stopping things to look for a
fault, "that will never happen" -- an infrastructure is tested first, then
rolled out, and then it runs; nobody may put a machine into an insecure
state on purpose, "and that is prevented"; roadmap M5.196). The rule
holds for every protection, the XDP program first:

- **Which units.** A unit holds a protection where its stop takes the
  protection away from the running machine. `atomos_config::protection::held`
  derives them from the configuration, by the modules that run them, and
  nobody lists them: the firewall's `nftables.service` on every machine,
  whose stop empties the ruleset; and where the program is attached,
  `atomos-ingress.service`, whose stop unpins all of it, the file system it
  is pinned in, whose unmount takes every pin, and each network's
  `atomos-ingress@<interface>.service`, whose stop takes its entries and
  links away. The clients' teller and the boot's assessment are not among
  them: the teller's stop leaves the program and every budget in place, and
  the assessment holds nothing on a running machine. `held` grows with
  each protective module: device admission and the audit have no module
  yet (M4.x), and their units join it, by the same rule, as they are
  built.
- **How.** One drop-in, `10-atomos-kept-on.conf`, written by the module
  that runs the unit beside the unit as its package or this project wrote
  it: `RefuseManualStop=yes` -- systemd refuses a stop asked for by hand,
  root's `systemctl stop` among it, in its own words, "may be requested by
  dependency only" -- and `IgnoreOnIsolate=yes`: `systemctl rescue` and
  `systemctl emergency` leave the unit running. The drop-in's header says
  where a protection is changed: in the project, tested, then rolled out as
  a new version; its `Documentation=` names the drop-in itself, which
  `systemctl status` shows as `Docs:`, and the header names the Manual's
  section "A protection stays on while the machine runs", since a machine
  carries no Manual and knows no address of one. There is no flag, no mode
  and no confirmation that lets a stop through. The refusal is systemd's;
  the kernel's own locks are not built yet (below).
- **What still stops them.** What the machine orders itself, as a
  dependency: its shutdown and reboot, which every unit conflicts with --
  an update's restart among them -- and the stop of what a unit is bound
  to: a network's unit when its interface goes. A restart by hand is
  refused as a stop is -- systemd's restart stops first. The udev rule
  that answers a bond's card plugged in again (until M21.20 removes it)
  asks a network's unit to reload instead, which attaches the network
  again in place: no moment in which the port goes unprotected, where a
  restart had one. A test that must start a unit again lifts the refusal
  for that one restart, by a drop-in of its own under `/run`; nothing on
  the machine does.
- **What root can still do**, said openly: lift the drop-in -- one of its
  own under `/run`, or the image's edited in the writable layer -- or mask
  the unit, `systemctl mask --runtime` among it, ask systemd to read its
  units again (`systemctl daemon-reload`), which then reads no drop-in of
  it, and stop it; start a unit
  that conflicts with it (`systemd-run -p Conflicts=...`), whose start
  stops it as a dependency, which is not refused; empty the ruleset with
  `nft` or load another; unpin the program's links, or
  unmount their file system, beside systemd; kill the clients' teller,
  which systemd starts again, saying the failure. `systemctl disable`
  takes nothing away while the machine runs: it changes the writable
  layer, in memory, which the next start replaces. Each of these is a
  departure from the plan. atomos never mends one by itself
  (D-20261223-0423-2); the machine's next start brings the plan back, as
  the writable layer is in memory. **Seen** where the state is next read,
  not at once: no watch runs on the machine between two looks (the study
  protectionwatch, D-20261223-0659-5). The claims below are what the
  image's claims runner (the brief claimsrunner) asks of a shipped
  machine, and what `atomos status` reads once its security and network
  items are built (M17.50, M17.49). A lifted protection is said when the
  state is next read; reported at once, as the owner's words ask, it is
  not yet, since nothing on the machine sees one as it is made -- a gap
  the coordinator puts to the owner with protectionwatch's outcome. Where
  the kernel can lock, it will refuse instead: A-9's tables refuse every
  other process's change, root's `nft` among them, while `atomos-firewall`
  lives (M21.19), so that taking the ruleset away means killing its owner,
  a failure systemd says at once; and the program's links, held by the
  network manager as pinned links that netlink cannot take away (M21.20),
  whose departure it says once at `warning`.
- **Claims.** atomos never takes a protection away to see whether it may
  (the coordinator, 2026-12-25): a claim an image carries reads the state
  and stops, restarts or flushes nothing. `<area>:kept_on/<unit>` -- the
  mount's named by its path, `ingress:kept_on/run/atomos-ingress/bpf`,
  since a claim's id carries no backslash -- reads that systemd refuses
  the unit a stop by hand (`systemctl show --property=CanStop`, `no`);
  broken by the refusal lifted by a drop-in under `/run`, mended by that
  drop-in taken away. `<area>:kept_through_isolation/<unit>`: systemd
  says the unit stays through an isolation; broken by a drop-in that says
  otherwise. The real stop is asked once, by the QEMU test that boots a
  router (`a_router_s_protections_refuse_a_stop_by_hand_hold_through_it_and_stop_at_its_reboot`):
  its machine file's own tests ask `systemctl stop` of each unit `held`
  derives and read systemd's refusal and the drop-in named as the unit's
  documentation, before the prober sends what the protections drop, so
  that every claim of the layers the prober answers after it is the
  protection still holding. A test of the configuration's claims
  (`no_claim_an_image_carries_stops_restarts_or_flushes_anything`) holds
  every claim of every example to it, without an exception (the
  coordinator, 2026-12-25). So too a network's Kea held back where the
  program does not protect: the image's claim `ingress:dhcp_held_back/<n>`
  reads that the Kea's unit is bound to the network's unit, the program on
  every card is `ingress:attached/<n>`'s and the refusal of a stop is
  `ingress:kept_on/<unit>`'s; the hold that takes the program off the
  network to see the Kea fall silent is the test daemon's `held-back`,
  which the same QEMU test asks by a test of the machine's own, on a
  machine nobody uses. That a Kea falls silent while its program is held
  back is shown there alone.
- **What the refusal says.** systemd's own words, which no drop-in
  changes: the unit "may be requested by dependency only", and "See system
  logs and 'systemctl status <unit>' for details". `systemctl status`
  names the drop-in `10-atomos-kept-on.conf` among the unit's files and as
  its `Docs:`, and `systemctl cat` shows its header, which says why, where
  a protection is changed, and the Manual's section that explains it.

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
- **aya and aya-obj, kept** (2026-12-25): some 33,000 compiled lines and
  710 `unsafe` tokens, a parser of BTF and every relocation besides, for
  one object whose maps are its only relocations; atomos's own loader is
  eight calls and a reader of that one form, fuzzed.
- **A poll of the bond's cards** (until 2026-12-25): sysfs every 100 ms; the
  kernel announces each card a bond takes on route netlink, and an event
  waited for with a deadline is what atomos uses where one exists.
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
- A network's unit started again -- its interface made again, a card
  plugged in -- starts that network's Kea again and no other's: a few
  seconds in which its new clients wait. A bond's card plugged in again
  only reloads the bond's networks' units; their Kea serves on. One
  process for each network costs a few MiB of memory each.
- A card without native XDP gains little: generic XDP costs about what
  nftables costs, which the documentation says per driver.
- No setting on a router stops a volumetric attack above its line rate;
  only the provider can, and the documentation says so openly.
