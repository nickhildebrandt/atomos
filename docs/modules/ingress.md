# ingress

## Summary

The XDP program in front of the network stack
([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md)), attached
only where it guards what the ruleset cannot (decision 0086 as amended
2027-01-01): on a network the machine serves, where DHCP is held to
budgets per client, per port and in total before Kea's packet socket sees
a frame, and broadcast and multicast to budgets per source, per port and
in total; on a network its DHCP client listens on untagged, where a DHCP
message tagged for a VLAN the machine does not carry is dropped before the
client's packet socket reads it; and on a VLAN of a port it runs on for
either. Where it runs, what the ruleset drops anyway is dropped as the
frame arrives. Every frame it passes still meets the
[`firewall`](firewall.md), which holds every rule whether the program runs
or not: it is an accelerator and the one limit before a packet socket,
never the only guard. The manual explains it:
[XDP before the network stack](../../manual/src/concepts/xdp-before-the-stack.md).

What the build writes:

- **The object**, `/usr/lib/atomos/xdp/ingress.o`: the program's C sources,
  which `atomos-ingress-definition` carries (`crates/atomos-ingress-definition/data/xdp`), compiled by
  the compiler its one record names (`layout::COMPILER`: the package,
  its path, its release, and the SHA-256 of the object it makes) in the
  build facility
  ([decision 0056](../decisions/0056-the-build-sandbox-a-central-facility.md))
  with `-target bpf -mcpu=v3 -O2 -nostdinc -Wall -Wextra -Werror
  -mllvm -no-stack-slot-sharing` -- no spilled register's stack slot
  shared, which the kernel's verifier refuses a loader without
  `CAP_PERFMON` -- in an
  environment of its own that never becomes the image. The result is kept
  under the hash of this module's code, the sources, the arguments and
  every package of the environment by version and checksum: the same
  inputs give the same bytes, and a second build compiles nothing. The
  environment's compiler is held to the record's release before it
  compiles, and the object to the record's digest before it is kept or
  laid; a move of the compiler is a change of the record and of the two
  cells of `ci/oracles.tsv` its test holds to the record's path, in one
  commit (the host's `clang-19` of `ci/tools.tsv` is 04-basesdk's to
  replace).
- **The account** `atomos-ingress` and **its BPF file system**,
  `run-atomos\x2dingress-bpf.mount` at `/run/atomos-ingress/bpf`
  (`nodev,nosuid,noexec`, mode 0750, owned by the account): the program,
  its tables and each port's link are pinned there and outlive the runs
  that made them. Every pin is the account's alone but the clients' table,
  which its group may write.
- **The units**, one job each, which the diagram in
  [decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md#placement-and-privileges-2026-12-16)
  draws, each starting the program with one of its commands (`load`,
  `unload`, `attach`, `detach`, `attach-card`, `detach-card`, `assess`,
  `clients`; it answers `--help` and `--version` as every program does, and
  refuses an attachment that does not read before it does anything). The
  loader, each network's unit, each card's and the assessment start early
  and are still waited for (the unit builder's `Ordering::EarlyWaited`; the
  routerfirst block, roadmap M5.284): without systemd's default
  dependencies, which would order them after `sysinit.target` and so
  after every pool's mounts, ordered after what they read alone -- the
  pins' file system, the loader, the interface; the loader also after
  `systemd-sysctl.service`, since it compiles the program and
  `net.core.bpf_jit_harden=2` ([`hardening`](hardening.md)) must hold
  by then, which the units after it inherit, and so after
  `systemd-modules-load.service`, which the settings wait for, ZFS's
  module among what it loads -- and before the target
  that wants them, so that the program stands in front of the network
  stack before any address is given, whatever a pool does (decision
  0152 §1, Q-499). The assessment still follows the Kea of each network
  served DHCP, whose packet socket it judges. The clients' teller keeps
  the defaults: it reads Kea's leases.
  - `atomos-ingress.service`, `/usr/lib/atomos/atomos-ingress load`: a
    oneshot that stays active once it has exited. It loads the object --
    the kernel's verifier its first judge -- writes the budgets, pins the
    program and its tables, and exits. Its stop, `atomos-ingress unload`,
    takes every pin away, and with the links' pins the program off every
    port. It wants every unit below but the assessment, and is a check of
    the boot, judged on its first start and ordered after nothing more --
    it reaches no interface: a version on trial whose program does not
    load falls back.
  - `atomos-ingress@<interface>.service`, one for each network,
    `atomos-ingress attach <number>:<interface>[/<vlan>][+<socket>...]=<protection>,...[@<subnet>] [carded]`:
    a oneshot as well. It enters the network into the program's table at
    (an interface's index, the VLAN's number) for every interface the
    network's frames are judged on -- the port, the network's interface
    itself or for a VLAN the one the kernel links it to
    (`/sys/class/net/<name>/iflink`), never the kernel's own list of VLANs,
    which is root's alone; and on a bond each of its cards, the bond's
    `lower_*` entries and the sockets the attachment names -- links the
    program to each where it does not run there yet, natively where the
    driver has XDP and generically where it has not, pins the links, and
    states the port in `/run/atomos-ingress/protected/<interface>/port`,
    its runtime directory, which systemd takes away with the unit. It is
    bound to the interface's device (`BindsTo=`): started once it is there
    -- systemd waits for a device as long as for any -- and stopped
    whenever it goes; and the device upholds it (`Upholds=`, in
    `/etc/systemd/system/<device>.d/10-atomos-upholds.conf`): while the
    interface is there, systemd starts the unit whenever it finds it
    stopped -- a start wanted by the device was dropped against the stop
    its going had queued, when NetworkManager made a VLAN again within
    30 ms, and a `systemctl restart` run from a udev rule ran before
    systemd had the device and failed the binding (the router's boot). On
    a bond it is ordered after the units of the bond's cards, below:
    `After=` orders the starts that are queued together -- at boot among
    them -- so that it states the network, and its Kea starts, once each
    card's start has ended. That is all it promises: a card's start that
    failed ends it too, and the network's unit waits for no start of the
    card's that is still to come, nor for a card whose unit starts later,
    on its own. A card there at boot is judged all the same: the network's
    unit enters each card of its bond that is there itself. Told
    `carded` -- its bond's cards have units of their own --, it leaves
    every entry of its network on a card there -- an interface with a
    device beneath it -- to those units, which made them and take them
    away as the cards go: it never asks which card is the bond's or which
    is a socket, since a bond taking a card moves both in steps and a run
    reads sysfs one file at a time ([measurement
    0532](../measurements/0532-a-bond-s-taking-of-a-card-as-sysfs-shows-it.md);
    REQ-FIREWALL-222; the router's red of 2026-12-29: a
    start that read the card's taking half-done took the card's entry
    away, and the card's frames for the network passed unjudged for as
    long as the machine ran). It has no
    reload. Its stop, `atomos-ingress detach`, takes the
    statement, the network's entries but those, and a link no other
    network needs away. The number is the network's
    place among the machine's, its key in the program's tables; a socket
    is a card the machine's binding names -- its hardware address, or its
    PCI slot as udev writes it -- by which the assessment tells a card
    missing from a network not made; the subnet the one Kea serves on it,
    by its first address -- Kea's number for it -- and only where DHCP is
    limited.
  - `atomos-ingress-card@<network>-<number>.service`, one for each card
    of a bond the machine's binding names, named by the first network on
    the bond and the card's number among its sockets, as the configuration
    knows them -- no escape in the unit's name or its claims' ids --
    `atomos-ingress attach-card <network>-<number> <attachment>...` with
    the attachment of every network on the bond, among which the program
    looks the card's socket up: a oneshot with the network unit's account,
    capabilities and confinement. It enters each network
    into the program's table at (the card's index, the network's VLAN),
    links the program to the card where it does not run there yet, and
    takes away what the card left as it went -- the networks' entries at
    an index no interface has any more, and a link's pin no entry needs --
    whether or not the bond holds the card yet, so that the card is judged
    before NetworkManager makes it the bond's, as it appears. It states no
    protection -- the networks' units state theirs -- only a refusal
    (below). It is bound to the card's
    device by a name udev gives it (`/etc/udev/rules.d/90-atomos-ingress.rules`,
    `SYSTEMD_ALIAS=/sys/subsystem/net/atomos-cards/<network>-<number>`),
    finding it by its PCI slot, or by the hardware address it came with -- its own while no bond
    holds it, the one the bond keeps of it (`bonding_slave/perm_hwaddr`)
    once one does, since a bond gives each card it holds the bond's. The
    rule names; it runs nothing. The device upholds the unit as a
    network's does: a card plugged in again is judged by its own unit
    while the bond, its networks' units and their Kea run on -- nothing of
    the bond's is started again. Its stop,
    `atomos-ingress detach-card <network>-<number> <attachment>...`, takes the
    networks' entries for the card -- or, the card gone, at the index that
    went -- and a link no network needs away. A run that finds no card by
    its socket ends with a status of its own, 75, and that alone starts
    the unit again, after 200 ms, the waits growing to 30 s in five steps
    (`Restart=no`, `RestartForceExitStatus=75`), within systemd's five
    starts in ten seconds and so never given up: a bond taking a card
    gives it the bond's address and opens it -- tens to hundreds of
    milliseconds on a real card -- before it keeps the card's own, and a
    run in that window finds no card by its socket. This restart is a debt
    until the network manager attaches the program to a card before it
    brings the link up (roadmap M21.20), which retires these units and the
    naming rule. A run the kernel refuses is said once, at the journal's
    error level, and ends with a status of its own, 3, which systemd counts
    as done (`SuccessExitStatus=3`): the unit stays active and is not run
    again until the card goes and comes back -- the device's upholding
    starts a failed unit again at once, at every turn, and so a refusal
    that failed its unit would be run and said again and again (decision
    0086, measured on systemd 257). It states the refusal for as long as
    it is active, in a runtime directory of its own
    (`/run/atomos-ingress/cards/<network>-<number>/refused`: the card's index, a
    tab, the kernel's reason), and the claim `ingress:attached/<network>`
    reads it and fails, naming the card and the reason, while the bond's
    networks are served on its other cards. It holds no socket of any family, as a
    network's unit holds none: it finds its card in sysfs, which shows the
    address a card came with only once the bond keeps it, and netlink
    beside `CAP_NET_ADMIN` would reach the firewall, the routes and the
    links. Nothing waits for a card: one that is not there is said by the
    assessment, below.
  - `atomos-ingress-assessment.service`,
    `atomos-ingress assess <attachment>...`: a oneshot as the account with
    no capability, once every network's unit and Kea had their start, and
    every card's start queued with it -- ordered after them, wanting none,
    which their devices uphold --, and
    a check of the boot, judged on its first start and ordered by its own
    unit alone. It wants each network's unit, so that it waits
    for one udev has not started yet -- ordered after it alone, it judged
    networks before their units ran -- and, where a card is missing, for
    systemd's wait for the device (90 s) to end. **A card that comes
    late can fail it at a healthy boot:** a card of a bond that appears
    after its networks' units ran, and that NetworkManager takes into the
    bond while its own unit's first run looks for it, is not found by
    that run (status 75), and its frames for the bond's networks pass
    unjudged by the program -- the ruleset holding every rule -- until the
    run started again 200 ms later. The assessment is ordered after that
    first start alone: run inside the 200 ms, it finds the card the bond's
    and the table not naming it there, and fails -- and with it the boot's
    check, so that a version on trial falls back over it. Its end is the
    attach before the link goes up (roadmap M21.20). It classes each network by what the kernel runs
    ([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md)):
    protected; absent -- neither its interface nor a card of it there, a
    fault of the hardware, said at the journal's critical level and no
    fallback; a card of a bond missing -- the bond there, a card the
    machine's binding gives it not -- a fault of the hardware as well, said
    once for each card, critically, whatever number of networks the bond
    carries, and no fallback: the bond's networks are served on its other
    cards; unmade -- a card of it there and the network not, a VLAN or
    a bond NetworkManager did not make; unprotected -- there, and the
    program does not protect it; unserved -- protected, and its Kea holds
    no socket on it within a minute. The last three are faults of the
    version: the assessment fails, and a version on trial falls back. A
    network the rule attaches no program for is none of these: the
    assessment is handed the attachments alone, so it never judges such a
    network, and none is classed unprotected for it.
    That minute is a wait inside the check today -- Kea started is not
    Kea serving -- which atomos's own DHCP server in place of Kea ends
    (roadmap M21.41).
  - `atomos-ingress-clients.service`, where DHCP is limited,
    `atomos-ingress clients <attachment>...`: the one process of the
    program's that keeps running. It reads each network's Kea's lease file
    whenever a Kea writes their directory (inotify) -- watching the
    directory's parent until the first Kea makes it -- and at the latest
    when the first lease it knows ends, and writes the clients that hold a
    lease, per network, into the program's table of known clients. It
    tells systemd it is ready once it wrote the table the first time
    (`Type=notify`) and that it is alive at every turn after, at least
    every half of its watchdog's minute while it works; at rest -- a
    wait that ran that half out with nothing written and no lease's end
    within a fresh half -- it says so once and is not woken for the
    watchdog, and the next wake has systemd watch it again before any work
    (REQ-OBSERVE-392); hung or failed, it is started
    again after a wait growing from a second to a minute, with no start
    limit. Kea's configuration and runtime are hidden from it.

  **Each network's Kea serves only what the program protects**:
  `atomos-kea@<network>.service` is bound to the network's unit and wanted
  by it ([`kea`](kea.md)), so it runs exactly while the program protects
  the network, and one network's going stops no other's DHCP.
- **The VLAN offload off**, `atomos-ingress.conf` in
  `/etc/systemd/network/73-usb-net-by-mac.link.d/` and
  `/etc/systemd/network/99-default.link.d/`
  (`ReceiveVLANCTAGHardwareAcceleration=false`): a card that takes a VLAN
  tag off in hardware hides it from the program, and the kernel's way to
  read it beside the frame needs a program bound to one device, which igb,
  e1000e and virtio-net do not offer. udev applies the first link file
  that matches a card and no other, and a USB card matches its own
  (`73-usb-net-by-mac.link`) before the default: each of the two link
  files Debian's udev ships for cards has the drop-in, and an oracle holds
  the two to every link file there that asks no virtual kind. A socket the
  machine's binding names matches atomos's own link file before either,
  `10-atomos-<name>.link`, which says the same itself
  ([networks](networks.md)): until 2026-12-29 it did not, and a bound
  socket's card kept the offload its driver starts with (block dhcpvlan).

The program itself is not written here: it is one of the programs atomos
ships for the target, which the build puts into the image.

## Parameters

None. Whether a network gets an attachment, by its interface's name, and
what the program does there are derived from the network --
`ingress` among the decisions (§6a), which names the networks it leaves
out as well -- by one rule (`atomos_config::ingress::rule`), the same on
routers, laptops, desktops, servers and cluster members:

| The network | Attached | Protections |
| --- | --- | --- |
| one the machine provides | yes | `early`, and `storm`: broadcast and multicast budgets |
| one the machine provides, with a `dhcp` range | yes | and `dhcp`: the DHCP budgets |
| one the machine's DHCP client listens on that arrives untagged -- or may, on a machine not bound yet --, wired or wireless | yes, until the machine's own DHCP client refuses a tagged frame on its socket (46-dhcpengine) | `early`: martian and unspecified sources, and TCP flags no stack sends, as the ruleset's early chain drops them; and on its port a DHCP message or an LLDP announcement tagged for a VLAN the port does not carry (`ingress:uncarried/<network>`) |
| a VLAN on a port the program runs on for one of the above | yes, so that the port is known to carry it | `early` |
| any other network of Ethernet's frames: a written address that serves nothing, a VLAN on a card of its own, an uplink at a fixed address | no: the ruleset's early chain drops the same for every packet, and an LLDP receiver's socket refuses a frame of a VLAN its card does not carry itself ([measurement 0593](../measurements/0593-which-field-marks-a-frame-of-a-vlan-the-card-does-not-carry.md)) | -- |
| a PPPoE session's, a WireGuard tunnel's | no | -- |

A network left out may still share its card with one the program runs on
-- an uplink at a fixed address untagged on the card a served VLAN is
tagged on, a router on a stick. That card keeps the program, and with it
the cost below: its receive offloads are off for every frame it takes,
the uplink's too, while the uplink's own frames, entered nowhere, pass the
program unjudged for the ruleset's early chain to judge. A served network's
card pays the cost wherever the router is a virtual machine.

A PPPoE session's frames are PPP, which the program does not read, and a
tunnel's are decrypted after XDP has run. On a machine whose every network
is left out, no unit of the program's is written, no claim of it made,
and no memory counted for it. The budgets:

| Class | Per source | Per port | In total | New records per port |
| --- | --- | --- | --- | --- |
| DHCP, a client with a lease | 60 a minute, 5 at once -- the ruleset's own | 64 a second, 256 at once | 256 a second, 1,024 at once | none: the loader's |
| DHCP, a newcomer | 30 a minute, 4 at once | 4 a second, 16 at once | 16 a second, 64 at once | none: made only for a message let through |
| Broadcast | 100 a second, 200 at once | 1,000 a second, 2,000 at once | 4,000 a second, 8,000 at once | 256 a second, 1,024 at once |
| Multicast | 200 a second, 400 at once | 2,000 a second, 4,000 at once | 8,000 a second, 16,000 at once | 512 a second, 2,048 at once |

A client is known when Kea's lease file says it holds a lease in the
subnet Kea serves on the port and its message asks for itself -- its
`chaddr`, which Kea keys the lease by, an Ethernet address equal to the
frame's source; every other message is a newcomer's, keyed by its source,
however often it is seen. A lease takes two messages, so a starvation
takes at most eight leases at once and two a second per port after, and a
client with a lease keeps its own share whatever the flood sends. A
source's record is made only once a frame of it is let through, each class
in a table of its own, so a flood neither fills a table faster than its
budgets nor evicts a client with a lease. The program runs on ports
alone: a frame's tags are read as the kernel strips them, up to two; one
for a VLAN of the machine's on that port carries the judging to that
VLAN's network -- the port's packet taps, Kea's socket among them, see it
before the VLAN's interface does -- a priority tag (VLAN 0) is read
through, and one for no VLAN of the machine's leaves the frame the port's
own network's -- a PPPoE session's VLAN, which has no entry, among them,
and a first tag of 802.1ad's (0x88a8) whatever its number, since the
kernel finds no VLAN device for it: atomos makes 802.1Q's alone -- but a
DHCP message, to a server or to a client (UDP to port 67 or 68), or an
LLDP announcement tagged for a VLAN the port does not carry, or behind
such a service tag, is dropped, whether or not the port carries a network
untagged, since every packet socket of the port network's -- through the
port's taps or the link above the port -- would read it as its own
network's: its server answer it, its client take the address, the gateway
and the resolvers it offers, its LLDP reader count the sender a neighbour
(measurement 0487). A tag within the one that named the network is read
through; a third tag is dropped. A bond's networks are judged on
the bond's cards, where the tag is still in the frame: the kernel runs an
interface's program before it takes a VLAN tag off and hands the frame to
the bond. A message to a DHCP
server is read at least as widely as Kea's packet filter reads one -- UDP
to port 67, from any port and of any length its IPv4 header claims -- so
no message Kea answers goes past the budgets; an IPv4 header the stack
refuses (version not 4, under 20 bytes) is dropped on every protected
interface. A client's DHCP message from 0.0.0.0 is not dropped for its
source. The program reads IPv4 alone: IPv6, DHCPv6 and router
advertisements are the ruleset's.

## Prerequisites

[`apt`](apt.md) lays the facility's environment and installs the
compiler's package the record names into it as it installs an image's
packages, every one from the verified indexes;
[`systemd-unit`](systemd-unit.md) writes the unit under its baseline,
and [`account`](account.md) the system account. `atomos-ingress` is put
into the image by the build, as every program atomos ships is.

## Declared ports

None. The program reads frames; it opens nothing.

## Hardening

**What each of its programs may do** is written from the program's
manifest, as its unit is, and laid beside the unit at
`/usr/share/doc/atomos/rights/<program>.md` ([decision
0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)):
[`atomos-ingress`](../rights/atomos-ingress.md),
[`atomos-ingress-assessment`](../rights/atomos-ingress-assessment.md),
[`atomos-ingress-clients`](../rights/atomos-ingress-clients.md),
[`atomos-ingress@admin`](../rights/atomos-ingress@admin.md),
[`atomos-ingress@berlin-line`](../rights/atomos-ingress@berlin-line.md),
[`atomos-ingress@berlin-office`](../rights/atomos-ingress@berlin-office.md),
[`atomos-ingress@guests`](../rights/atomos-ingress@guests.md),
[`atomos-ingress@home`](../rights/atomos-ingress@home.md),
[`atomos-ingress@lab`](../rights/atomos-ingress@lab.md),
[`atomos-ingress@office`](../rights/atomos-ingress@office.md),
[`atomos-ingress@private`](../rights/atomos-ingress@private.md),
[`atomos-ingress@servers`](../rights/atomos-ingress@servers.md),
[`atomos-ingress@staff`](../rights/atomos-ingress@staff.md),
[`atomos-ingress@vienna-line`](../rights/atomos-ingress@vienna-line.md),
[`atomos-ingress@vienna-office`](../rights/atomos-ingress@vienna-office.md),
[`atomos-ingress@zurich-line`](../rights/atomos-ingress@zurich-line.md),
[`atomos-ingress@zurich-office`](../rights/atomos-ingress@zurich-office.md).

No process holds `CAP_BPF` once the machine has started. The loader,
each network's unit and each unit of a bond's card run as `atomos-ingress` holding `CAP_BPF` and
`CAP_NET_ADMIN` and nothing else ([`Capability::LoadPrograms`,
`Capability::ManageNetwork`](systemd-unit.md)) -- XDP is a program type of
network administration, so loading it takes both -- and exit: the
loader in a network namespace of its own, since loading reaches no
interface; a network's unit and a card's in the machine's own with **no
address family at all** (`Network::Interfaces`), so the program is linked by
`bpf(BPF_LINK_CREATE)`, and netlink's way, an attachment no pin governs,
is closed. Their one call beyond `@system-service` is `bpf`, the named
exception `Exception::PacketFilter`. The process that parses what clients
sent -- Kea's lease file holds their hostnames and identifiers -- holds no
capability at all: `atomos-ingress-clients` is a user of the moment with no
network, in Kea's group to read the leases and in `atomos-ingress`'s to
open the one pin its mode lets the group write; Linux 6.5 and later govern
opening a pin by its mode alone, and `kernel.unprivileged_bpf_disabled`
refuses only loading a program and making a table. Its `bpf` call is
`Exception::PacketFilterTable`, a case of its own. `systemd-analyze
security` scores the loader 1.2, a network's unit and a card's 1.6 and the
clients' unit 1.0, each held under the ceiling its unit says
(`X-AtomosExposure=`, `hardening:confined/...`). The
machine keeps `kernel.unprivileged_bpf_disabled=1` and
`net.core.bpf_jit_harden=2` ([`hardening`](hardening.md)): no other
process loads a program, and `ingress:privilege_unheld` holds every
process of the machine's units to holding no `CAP_BPF`. Linux 6.12 checks
no signature on a BPF program; its integrity is the verified image's,
where dm-verity holds the object as it holds the loader.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `ingress::tests` (unit) | L1 | The object compiled once in the facility and kept, or laid from the store without a compile; the environment's compiler of another release than the record's, one the environment does not hold, and a version Debian's rule does not read refused before anything is compiled, each naming what it found; a compile whose SHA-256 is not the record's refused, naming both, and never kept; every refusal says what it was doing; the key moves with every package, with the module's code and with the pin; the one compile command |
| `tests/ingress.rs` and `ingress::tests` | L1 | The units a router and a client get: the loader, one per network, the assessment, the clients' unit where DHCP is limited; the commands, the account and the two capabilities, no address family, the device each is bound to, the clients' notify, watchdog, restarts and hidden paths, the loader and the assessment checks of the boot, the BPF file system's mount; each card's unit of a bond -- a card by its address and one by its slot -- named by the bond's first network and the card's number there, bound to the device udev finds by the card's socket and names by that name, upheld by it and kept on, a run that failed started again after 200 ms and never given up, each network on the bond, and the boot's assessment, after its cards' units, the three rules that name the cards word for word -- by slot, by the address a card has while no bond holds it and the one the bond keeps of it once one does -- each giving the card's device its alias and running nothing, none written where no card is a bond's; a step whose cards are unsaid or arrive nowhere refused; a machine on no network gets nothing |
| `clang_compiles_the_program_the_module_builds_to_the_same_bytes_twice` (oracle) | L2 | The record's compiler compiles the sources by the module's own command to an ELF object for BPF, the same bytes in two directories, naming neither |
| `udev_reads_the_rules_that_name_a_bond_s_cards_whole` (oracle) | L2 | Debian's `udevadm verify` reads those rules whole |
| `every_link_file_a_card_matches_has_the_vlan_offload_s_drop_in` (oracle) | L2 | Every link file Debian's udev and systemd ship that asks no virtual kind -- the default, and USB cards' own -- is one the build drops the VLAN offload's drop-in beside |
| `atomos-ingress` `tests/object.rs` (oracle) | L2 | The record's compiler on the machine is the record's release; the object defines the maps and the program the loader asks for, as the loader's own reader reads it, held to GNU readelf's symbols and relocations of the same bytes (differential), and its digest is the one the record holds; and the oracle groups that compile it need the record's compiler (unit) |
| `atomos-ingress` `xdp::object` (unit, property) and `read_xdp_object` (fuzz) | L1 | The loader's reader of the object: an ELF-64 relocatable file of little-endian BPF, every section within the file and of a kind it knows, each program one function whose instructions are whole, each map definition of five words, each relocation a map's at a load of 64 bits, the licence a string; each refusal by what it is; a reference made the map's descriptor |
| `atomos-network-manager` `tests/engine.rs` (oracle) | L2 | A link's LLDP socket, as the machine makes it, in a network namespace of the test's own with a VLAN the card carries: an untagged, a priority-tagged and a carried VLAN's announcement read, none tagged for a VLAN the card does not carry or behind a service tag, the kernel the oracle ([measurement 0593](../measurements/0593-which-field-marks-a-frame-of-a-vlan-the-card-does-not-carry.md)); the same filter without its refusal reading them all (the breaker); and an engine the reconciler hosts telling no such neighbour -- what keeps the program off a network an LLDP receiver listens on |
| `atomos-syscall` `net::filter` (unit, property) | L1 | The load of a packet's type, the one ancillary load a socket's filter makes, the kernel's code and offset; a datagram kept by the type the kernel gave it and dropped by every other |
| `atomos-config` `requirements` (unit) | L1 | The program's memory counted only where the rule attaches it: none for a server at a written address, one attachment for a DHCP client, two with a VLAN beside it on its card |
| `atomos-syscall` `bpf` (unit, oracle) | L1, L2 | The `bpf(2)` attributes laid out as `<linux/bpf.h>` lays them out, held by clang-19 to the header; a map's buffers held to its own sizes and a per-processor map refused before the call; what is no pin refused as such; a map and a program made only by a process with the right to |
| `atomos-ingress` `tests/bond.rs` (oracle) | L2 | A card's unit's run against the kernel the tests run on, in a user, network and mount namespace of the test's own with sysfs mounted for it: a bond taking its cards one after the other, a card not the bond's yet judged by the address it came with, a card with the bond's address and no address of its own kept yet -- a bond's taking of it -- found nowhere and its run failed, never taken for the card whose address it carries, and once the bond holds it, judged by the address the bond keeps of it; the bond's network started and stopped while the card is found nowhere -- as the router's started on 2026-12-29 -- leaving the card's entry and link; `ip` the oracle of what the kernel holds |
| `atomos-ingress` `program`, `assessment`, `xdp::ports` (unit, property) | L1 | Against a stand-in kernel that refuses as Linux does: a network entered at (interface, VID) and taken from any other; a network on a link above a port of VLANs entered and linked on the port, its VLAN sharing the link; a port linked once, whatever networks share it, natively or generically; a bond's networks and a VLAN on it judged on its cards, found by `lower_*` and by the identity the binding names, a card by what it came with before one that has its address now; a card of a bond judged by its own unit for every network on the bond whether or not the bond holds it, a run inside the bond's taking of it ended with the status that alone starts it again until the bond keeps its own address, what a card that went left taken away with it, and a card's entries left to the card's unit by a network's start and stop at every step of a bond's taking of the card, as measured, and in the picture the router's red read (every card there the cards' units', whichever bond holds it); each refusal of a card's said once, stated with the card's index and the kernel's reason, and its run done with its own status; each word asked wrongly refused; a link the kernel no longer runs linked again; each class of the assessment, a card of a bond the binding names and the machine has not said once, critically, as a fault of the hardware, and the boot's check failed for the version's alone; the last network's detach unlinking its port and no other; the statement written after the program protects, withdrawn first; the loader's unload taking every pin |
| `atomos-ingress-definition` `protected` (unit, property) and `read_protection` (fuzz) | L1 | A statement read back as written, and every other text refused; written whole and readable by everybody, and withdrawn; a card's refusal -- its index, a tab, the kernel's reason on one line -- read back as written, any input read without a panic |
| `atomos-ingress` `clients`, `atomos-ingress-definition` `leases` (unit, property) and `read_kea_leases` (fuzz) | L1 | Each network's Kea's lease file read as Kea reads it, the last line of an address its lease, each lease whole -- its card, the name its client asked for, its subnet, when it was given and when it ends -- for `atomos-lease-names` too (decision 0076), and who holds one read off the same leases; the clients told per network, the table holding those and no other; the next round at a Kea's next write, the first lease's end or half the watchdog; ready told after the first round written, alive after each; the directory watched from above until it is made |
| `atomos-ingress-definition` `attachment` (unit, property) and `read_xdp_attachment` (fuzz) | L1 | An attachment read back as written, its number, VLAN, sockets, protections and subnet; every other word refused |
| `atomos-ingress` `xdp::runs` (unit) | L1 | Against a stand-in kernel: a run cut short (`EINTR`) made again and how often said, for every number of times up to three times the limit; cut short at every one of the five attempts, said so and never as refused; a run the kernel refuses (`EINVAL`, `EPERM`, `ENOTSUPP`) not made again, its error said as the cause; a program not loaded no refusal of a run; a frame's context, the frame whole on its interface |
| `atomos-testd` `tests/starvation.rs` (oracle) | L2 | The prober's starvation in two namespaces, in each of its three manners -- from the made-up addresses, from a borrowed source, with a priority tag within -- each made-up address asking twice and taking its offer, against a server nothing stands in front of, takes far more leases than the newcomers' budgets let |
| `atomos-testd` `probe::alone` (unit) | L1 | `dhcp-alone` asked from the card that carries the network untagged and the VLAN tagged, in the network's namespace, for the last address of its range at the server its lease named, or the machine's address there; not asked where no card carries both, a side is not stood on or the server is not known; on the loopback, each round a discovery untagged and a discovery and a request tagged with the VLAN's id, from the prober's own host, each round's transactions its own, a round in which the network's server answered its own discovery the last, three rounds while it answers not; held where the network's server answered its own discovery and nothing tagged and the VLAN's server the tagged ones, failed by any answer of the network's server to a tagged message, by its silence to its own and by the VLAN's silence; the subcommand's arguments refused but a VLAN id, a server and an address |
| `atomos-config` `tests/expectations/ingress.rs` | L1 | Where the program is attached, by the ruling's decision table -- how the machine is on a network (provides it, its DHCP client listens, a written address, a session) x tagged or not x a network beside it on the same card or another x an LLDP receiver listening or none -- each attachment and its claim following the rule; a wireless network by DHCP; a server at a written address carrying no unit or claim of the program's, and the decision naming the networks left out; the reference machines of every class -- a router, laptops by DHCP, file servers and cluster members at written addresses -- each by the one rule; and what the program does there; a claim of the program on every interface a network is judged on, asked again while the machine settles (level three), broken on a bond on each card; a tagged network judged as its own; a claim that each network's Kea serves it; a Kea's binding to its network's unit read once a machine, on the network Kea serves that arrives tagged, or else the first, the hold itself no claim's; the scripts that hold the program back and release it; a Kea stopped and started again once a machine where Kea serves more than one network, on the same network, broken on the first other; a late port claimed once a machine, on the first served network whose port is a card, never a bond, naming every served network on the card; a VLAN made again; a bond's card plugged in again claimed by no image, the test daemon's `card-returned` handed the first served network on a bond of two cards or more, its number and VLAN and the bond's first card, and nothing on a bond of one; each card of a bond by its socket, under the ceiling its unit says; no `CAP_BPF` held; a network untagged on a port claimed to hear nothing of each VLAN Kea serves on the same port, and no other pair; each breaker's exact commands |
| `atomos-testd` `ingress::stopped` (unit) | L1 | Against stand-in runs and a stand-in process: what the stopped runs' process says read back as written and every other line refused; its frame told in hexadecimal; each command answered by its runs -- one run of 1,000,000, runs of one for their round -- a refused run said as failed and the process going on, a pipe it cannot read or write ending it; the daemon stopping runs of many until a stop falls into one, then rounds of runs of one until ten stops fell into them, counting only a stop `/proc/<pid>/syscall` shows in `bpf(BPF_PROG_TEST_RUN)` -- not one stopped reading, from its own code, or in another `bpf` command; a process waited for while running or traced; one that ends -- with what it complained of -- is unreadable, is not sent a signal, is not stopped in time, cannot be told and said why before, fails or says a line out of turn, said so; every deadline that ends a wait said by which; a process's state read past a name with parentheses; held where the kernel did what the retry relies on, and failed naming each thing it did not |
| `atomos-testd` `ingress` (unit) | L1 | The verdicts the claim asks for -- a tag within a VLAN's tag in every reading, a third tag, a tag cut short, a VLAN's frame on its port, a DHCP message tagged for a VLAN the port does not carry dropped -- to a server from any port, behind a priority tag or with the VLAN's tag within, and a server's answer to a client -- and an LLDP announcement tagged so, on a port with a network untagged and on one without, the port's own network's budgets untouched by them, and every other frame tagged so -- a segment, a martian's, a datagram to another port, a broadcast -- judged as an untagged one; the same behind a service tag of 802.1ad's numbered as a VLAN the port carries, judged as the port's, a known client's source borrowed, messages to the server's port from any port and of any claimed length, IPv4 headers the stack refuses -- every frame run as arriving on the loopback, entered there as the port and for the VLAN, or for the VLAN alone, since the kernel refuses a run on an index no interface has; the measured answer saying how often the kernel cut a run short and it was made again; a borrowed address's owner, a newcomer's and a client's whose hardware address is borrowed too, held after the flood to the verdicts its budget's generic cell rate algorithm gives at each moment it asks -- a frame let through too soon, or dropped when due, failing it, naming the frame -- and said let through again one interval after the flood and a second time two after, an owner not let through twice failing it; the tag and digest it compares on a network's port |
| `atomos-testd` `ingress::served`, `held`, `restarted`, `late`, `remade`, `judged`, `unheld` (unit) | L1 | Against a stand-in machine: `xdp-served` held where the network's Kea holds a packet socket on the interface, or the interface is missing, its Kea does not run and the assessment said so at critical; the daemon's command `held-back` (no claim's) held where the network's Kea stops and holds no socket while its unit is held, every other network's runs on, and it holds one again once released; `dhcp-restarted` held where every Kea holds sockets on its own interface alone, the Kea beside kept trying with its port held, the VLAN taken down, gone, brought up after the Kea beside said it tried, and back with its Kea on it, no other takes the stopped one's interface, and both put back on their own interfaces in starts of their own, every other undisturbed -- the port let go, the VLAN brought up where it was left down and both put back whatever failed, both failures said; a journal unread or a Kea beside that never tried fails; `xdp-late-port` held where the card is found again and each network's Kea on it started after its unit and serves the port, every other's undisturbed; `xdp-vlan-remade` the same for a VLAN made again; `xdp-judged` held where a tagged frame run on each card leaves a record under the network's number; `bpf-unheld` failed by any process holding `CAP_BPF` or `CAP_SYS_ADMIN` or left in the program's units; each failure said and each hold released |
| `atomos-testd` `ingress::served`, `held`, `late`, `returned`, `remade`, `judged`, `unheld` (unit) | L1 | Against a stand-in machine: `xdp-served` held where the network's Kea holds a packet socket on the interface, or the interface is missing, its Kea does not run and the assessment said so at critical; the daemon's command `held-back` (no claim's) held where the network's Kea stops and holds no socket while its unit is held, every other network's runs on, and it holds one again once released; `xdp-late-port` held where the card is found again and each network's Kea on it started after its unit and serves the port, every other's undisturbed; the daemon's command `card-returned` (no claim's) held where a bond's card -- of a bond of two cards or more, the network's unit active -- is found again at a new index and back in the bond, the program runs on it and on every card of the bond and judges a frame on it as the network's, the network's unit is in its start and every Kea -- the bond's networks' among them -- ran on in its start throughout, failed by a bond of one card, a unit not active or started again, a card not back in the bond or the program missing on another card of it, by a Kea started again or stopped, by a card that stays, never goes or is not there, and by a card back and not judged or judged as another network's; before it, held where the card's unit's run the kernel refuses is done with its own status, the card named unjudged with the kernel's reason, the unit's run the same once the refusal is taken away and the refusal said in it once, failed by a run that ended otherwise or never, a card judged all the same or not named so, a unit that never stopped, a run started again and a refusal said twice, the refusal taken away whatever came of it; `xdp-attached` naming a card's refusal with the kernel's reason; `xdp-vlan-remade` the same for a VLAN made again; `xdp-judged` held where a tagged frame run on each card leaves a record under the network's number; `bpf-unheld` failed by any process holding `CAP_BPF` or `CAP_SYS_ADMIN` or left in the program's units; each failure said and each hold released |
| `atomos-testd` `ingress::served`, `held`, `restarted`, `late`, `remade`, `judged`, `unheld` (unit) | L1 | Against a stand-in machine: `xdp-served` held where the network's Kea holds a packet socket on the interface, or the interface is missing, its Kea does not run and the assessment said so at critical; `dhcp-held-back` held where the network's Kea stops and holds no socket while its unit is held, every other network's runs on, and it holds one again once released; `dhcp-restarted` held where every Kea holds sockets on its own interface alone, the Kea beside kept trying with its port held, the VLAN taken down, gone, brought up after the Kea beside said it tried, and back with its Kea on it, no other takes the stopped one's interface, and both put back on their own interfaces in starts of their own, every other undisturbed -- the port let go, the VLAN brought up where it was left down and both put back whatever failed, both failures said; a journal unread or a Kea beside that never tried fails; `xdp-late-port` held where the card is found again and each network's Kea on it started after its unit and serves the port, every other's undisturbed; `xdp-vlan-remade` the same for a VLAN made again; `xdp-judged` held where a tagged frame run on each card leaves a record under the network's number; `bpf-unheld` failed by any process holding `CAP_BPF` or `CAP_SYS_ADMIN` or left in the program's units; each failure said and each hold released |
| `atomos-testd` `ingress::uncarried` (unit) | L1 | Against a stand-in program and table: `xdp-uncarried` held where an offer to a client and a discovery tagged for the VLAN are dropped and the offer untagged let through on every card of a bond, failed naming the card where a tagged one is let through -- as once the breaker made the VLAN's entry on every card -- or the untagged one dropped, and held again once the entries are taken away; not asked where the interface, the program or the randomness is not there; `xdp-carry` and `xdp-uncarry` making the entry, named as the untagged entry names its network, and taking it away, refused where no network arrives untagged and where called amiss; the pinned table's refusals said, its lock taken, where nothing is pinned |
| `a_prober_asks_a_gateway_what_only_its_networks_can_answer` (QEMU) | L4 | On the gateway the kernel's verdicts on frames the daemon makes, with what a frame costs; the kernel's own behaviour that the retry of `xdp::runs` relies on, in a process of the daemon's that it stops and continues -- a run of many cut short with `EINTR` and made again to its verdict, runs of one never cut short; the attached program's tag on every network's port, VLANs' and bonds' among them; Kea serving each network; a card taken off its bus and found again; no `CAP_BPF` held; from the prober's wire floods of discoveries -- from made-up addresses, from the known client's borrowed source, and double-tagged on a tagged network -- held to the newcomers' budgets while a client gets its lease; on the image's program, what a flood that borrows a neighbour's address costs the neighbour once it ends, measured (`ingress:verdicts`); a discovery and a request naming the private network's server sent tagged from the voice VLAN on the same port, never answered by the private network's server, which answers a discovery sent untagged from the same card, and answered by the voice network's |
| `a_router_s_protections_refuse_a_stop_by_hand_hold_through_it_and_stop_at_its_reboot` (QEMU) | L4 | On the gateway, tests of the machine's own that no claim an image carries asks, since each would take a protection away: root's `systemctl stop` of each unit that holds one, refused in systemd's words, with the drop-in named as the unit's documentation; and `atomos-testd held-back`, the program held back from a network, its Kea falling silent and serving again once released, every other network's serving on -- this effect is shown on a QEMU machine alone, an image's claim reading the binding that holds the Kea back. Then every claim of the firewall's and the rate limits' layers holding, the kept units' claims broken and mended, and a clean reboot |
| `a_router_serves_its_network_to_a_machine_on_it` (QEMU) | L4 | On the router, whose served networks are on a bond of two cards, a test of the machine's own that no claim an image carries asks, since its first part takes the program off a card -- `atomos-testd card-returned`: a card of the bond taken off its PCI bus and found again while the kernel refuses its unit's run -- the run done with its own status, said once, not run again, the card named unjudged with the kernel's reason -- and then again -- every network's Kea, the bond's among them, running on in its start while the card is gone and after, the network's unit not started again, and the card, back at a new index and in the bond, judged by its own unit: the image's program on it and on every card of the bond, and a frame of the network arriving on it judged as the network's |

Breakers: the object hidden (`ingress:verdicts`); for
`ingress:attached/<n>`, the links' pins taken away -- each card's, on a
bond -- which detaches them: the claim asks the kernel, not the unit;
mended by the network's unit started again; for `ingress:judged/<n>`, the
network's unit started again attaching the next VLAN; for
`ingress:uncarried/<n>`, an entry for the VLAN the claim asks of made in
the live table of interfaces on each interface the network is judged on,
naming the network -- `atomos-testd xdp-carry`, under the pins' lock --
which lets the VLAN's offer through as the network's; mended by each
taken away again, `atomos-testd xdp-uncarry`; for
`ingress:served/<n>`, the network's Kea told to serve no interface -- its
configuration kept under `/run`, the edit held to the line it makes --
and started again where the interface is there; where it is not, which
the claim holds by too, an interface of its name made, a dummy, so that
the network is there and its Kea, started by the network's unit as it
appears, serves it not -- a Kea started for an interface that is not there
would wait for a device that never comes; mended by the configuration put
back and the Kea started again, or the dummy taken away, which stops the
network's unit and its Kea; for
`ingress:dhcp_held_back/<n>`, the Kea's binding to the network's unit
(`BindsTo=`, `After=`) taken out of its unit file, which no drop-in can
do; for `ingress:dhcp_restarted/<n>`, the Kea beside, which the claim
keeps trying its sockets, told to serve the interface beside its own and
to try its sockets again every half second, its configuration kept under
`/run` and the Kea started again -- started beside the network's own
Kea, it holds a packet socket on the interface and tries its port, as
Kea 2.6.3's retry opened an interface it was never told to serve, and
the claim finds a Kea on another's interface before it makes anything
(keavlan; measurement 0352 shows the claim failing so, and on Kea's
configuration before keavlan) -- mended by the
configuration put back and both Keas started again; for
`ingress:late_port/<n>` and `ingress:vlan_remade/<n>`, each
network's device's upholding drop-in moved aside -- a file of the same
name under `/run` is overridden by the image's under `/etc`, and broke
nothing in the first build -- mended by each put back and every network's
unit started again; for `ingress:privilege_unheld`, a unit of
the machine's started holding `CAP_BPF`, mended by its stop; for
`ingress:dhcp_flood/<n>`, `ingress:dhcp_flood_spoofed_source/<n>` and
`ingress:dhcp_flood_double_tagged/<n>`, the limit lifted on the network --
its unit started again by a runtime drop-in with an attachment limiting no
DHCP, so that the program still protects it and its Kea serves it --
mended by that Kea's leases put back as they were before the break -- kept
under `/run` while Kea was stopped, and put in place while it is stopped
again -- so that the unlimited flood's leases go and every lease a client
held before the break is held again, and both started again. Forgetting
them all would hand an address its holder still uses to the next client
that asks, and a starvation's own new client declines it, finding it
answering (beside's desk on 2026-12-31, roadmap M0.768). For
`ingress:dhcp_alone/<n>/<vlan>`, the VLAN's DHCP messages heard on the
port untagged as well: at the port's
`tc` ingress, which the kernel runs after the port's packet taps and
before the VLAN's interface or a link above the port, each has its tag
taken off, a copy handed to the port again as an untagged frame, and the
tag put back (flower; `vlan pop`, `mirred ingress mirror` to the port,
`vlan push`), so that the VLAN's own server still answers -- the port
found as the VLAN's interface's lower one; mended by the ingress queueing
discipline taken away. Measured in namespaces with the port's network on
a `passthru` link: broken, that network's Kea offered its address to a
discovery sent on the VLAN beside the VLAN's own; mended, the VLAN's
alone -- the topology atomos builds for such a port. What tells the two last floods apart from the first --
the borrowed source a newcomer, the tag within judged -- the program shows
frame by frame in `ingress:verdicts`.

## Pitfalls

- **A program on a virtual card costs it its receive offloads.** Any XDP
  program attached natively to a virtio card, whatever it does, turns the
  guest's receive offloads off: Linux 6.12.123's virtio driver clears them
  at the first attach of any program, one declaring fragments support too,
  and gives them back only when the last is taken away. The host then
  hands the guest each segment of 1,500 bytes, not coalesced ones of up to
  64 KB. A virtual router forwards TCP at an eighth to a fifth of what the
  card gives without a program -- Debian 13's router in the same guest,
  with a program that drops nothing, fell from 28 Gbit/s to about 4
  (speed-r5); atomos's own router, with the program off its uplink alone,
  took downloads at 28.3 Gbit/s without the program and 4.6 with it, with
  2 retransmissions a session against 645, while its uploads, received on
  the served network that keeps the program, and saturated UDP stayed
  within the lab's spread ([measurement
  0599](../measurements/0599-what-a-virtual-router-s-xdp-attach-costs-on-its-uplink.md))
  -- and spends more of its processors in softirq for it. That is why the
  program runs only where it guards what the ruleset cannot: a served
  network of a virtual router keeps it, and this cost, since no limit is
  not a state atomos ships (CONTRIBUTING §12); an uplink by DHCP keeps it
  for its client's socket; a network at a written address that serves
  nothing does not. **Generic XDP is no way out**: it cost TCP forwarding
  more still (1.0 Gbit/s against 44.8, every large frame made linear), and
  the kernel left the receive offloads off after a generic program was
  taken away. What each hardware driver costs is stage 3's measurement on
  the router hardware.
- **A card whose VLAN offload a link file of another's turns on** -- one
  that matches before udev's own, which no image atomos builds has, and
  which the oracle would name were Debian to ship one -- hands the program
  untagged frames on the port, which it then judges with the port's own
  network's protections and budgets.
- **A missing card leaves its network unserved, and the boot good.** Its
  unit and Kea wait for the device as long as systemd waits for any, a
  minute and a half, and are then not started -- not failed; the boot's
  assessment says the network missing at the journal's critical level and
  passes, and nothing rolls back. A card plugged in later is attached for
  and served by itself. A card there whose VLAN or bond NetworkManager did
  not make fails the assessment: that is the version's fault.
- **A network's unit started again starts its Kea again, and no other.**
- **A borrowed address costs its owner its own budget's refill.** A sender
  on the same network that borrows a neighbour's hardware address spends
  the budget the neighbour is held to, since nothing at layer 2 tells the
  two apart: where the neighbour holds no lease and the sender asks for
  other addresses under it, the newcomer's 30 a minute and four at once;
  where it borrows the neighbour's hardware address in the message too, the
  neighbour's own 60 a minute and five at once. The neighbour is refused
  while the flood lasts, and after it is let through again within one of
  that budget's intervals and a second time within two -- a whole
  exchange, a discovery and a request (RFC 2131, 3.1) -- 2 s and 4 s for a
  newcomer, 1 s and 2 s for a client with a lease (`ingress:verdicts`
  measures it on the image's program, [measurement 0478](../measurements/0478-what-a-borrowed-address-costs-its-owner.md)).
  RFC 2131 (4.1) has a client send its first retransmission about 4 s
  after a message, randomised by a second either way, then 8 s, doubling up
  to 64: a client whose first message after the flood comes too soon has
  it, or its request, through at its next retransmission, a second try,
  and at the latest its third. A client with a lease whose address alone
  is borrowed loses nothing: its own messages are its, the sender's a
  newcomer's under its address. Refusing a sender that borrows an address
  takes the switch's own guard -- port security, which holds each port to
  the addresses it learnt, or IEEE 802.1X
  ([decision 0085](../decisions/0085-atomos-as-a-switch.md)).
- **Open: the port's Kea answers a VLAN's clients.** The kernel takes a
  VLAN's tag off before it hands a frame to the port's packet sockets, so
  the Kea of the port's untagged network hears the discoveries of every
  VLAN on the port and offers them its own pool; a request sent on a VLAN
  naming that server would lease from it across the separation of networks
  (roadmap M0.389, [measurement 0478](../measurements/0478-what-a-borrowed-address-costs-its-owner.md),
  "A second finding").
  An interface made again -- a VLAN, or a card a network has to itself --
  starts its unit again, and that network's Kea after it: a few seconds
  in which its new clients wait. A card of a bond plugged in again
  restarts nothing: its own unit judges it, and the bond's networks are
  served throughout.
- **Budgets bound a starvation; they do not end it.** A port that floods
  with made-up addresses takes two leases a second for as long as it
  floods, and a new client competes with it for the newcomers' share;
  ending it takes port security or IEEE 802.1X on the switch
  ([decision 0085](../decisions/0085-atomos-as-a-switch.md)). Clients that
  hold a lease are never limited by it.
- **On a port that carries VLANs, the untagged network is a link above
  it** (roadmap M5.270, [measurement
  0487](../measurements/0487-what-a-vlan-gets-of-the-port-network-s-dhcp-server.md)).
  The kernel takes a VLAN's tag into the socket buffer's metadata and
  hands the frame to the port's packet taps before the VLAN's interface,
  and Kea's filter reads it as untagged: with the network's Kea on the
  port itself, a host on a VLAN of the port was offered the port network's
  addresses, took them by a request that names its server, took its whole
  pool, and released or declined a client's lease of it where it knew that
  client's hardware address. The program cannot keep such a frame from the
  port's taps: the VLAN's own Kea needs it, and a filter at `tc` or in
  nftables' `netdev` family runs after the taps (measured: Kea still
  answered, and the VLAN's own Kea lost the frame). So the network is a
  `passthru` macvlan link of its own name above the port, the port named
  `<network>_port` ([networks](networks.md)): the kernel hands that link a
  frame from the port's receive handler, which it runs after each VLAN's
  interface took its own. The program runs on the port beneath the link,
  and judges what arrives untagged there as the network's. A DHCP message,
  to a server or to a client, tagged for a VLAN the port carries for no
  network of the machine's or behind a service tag of 802.1ad's -- which
  the kernel hands no VLAN's interface, so the port's receive handler
  gives it to the link with its tag in the metadata: Kea answered a
  discovery tagged 99, and a packet socket of IPv4's on the link, a DHCP
  client's, heard an answer to port 68 tagged 99 and one behind an 802.1ad
  tag numbered 30 -- is dropped by the program (`DROPPED_TAGGED`), and so
  is an LLDP announcement tagged so, which the reader of neighbours on the
  port heard; any other frame tagged so stays the port's own network's, as
  a tagged PPPoE session's on a port without its entry. This holds on
  every port the program runs on, beside VLANs or not: an untagged
  uplink's DHCP client is offered nothing by a host on a VLAN the switch
  trunks to its port. The rule fails closed: a VLAN the port carries whose
  entry is absent for a moment -- its device made again, or the program
  attached before the entries are written -- has its DHCP messages dropped
  and counted in that moment too, and its clients ask again, as a client
  whose message was lost does (RFC 2131 section 4.1). The claim
  `ingress:dhcp_alone/<network>/<vlan>` asks the link from the wire of
  every pair whose VLAN Kea serves; a VLAN without a server of its own is
  as safe, and unclaimed by the wire: nothing on it answers to show that
  what was sent there reached the machine. The claim
  `ingress:uncarried/<network>` asks the drop of the live program on every
  untagged network it is attached for. No DHCPv6 message and no router
  advertisement reaches a reader so: IPv6 is off as a stack on every
  machine, so nothing reads either. A VLAN-aware bridge, the port network
  a VLAN of its own on it, was measured too and not taken: a
  priority-tagged frame around a VLAN's tag reached the network's Kea
  through it.
- **Nobody takes the program off a port while the machine runs**
  ([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md#kept-on-while-the-machine-runs-2026-12-24),
  D-20261224-1421). A stop by hand of `atomos-ingress.service`, of the
  file system it is pinned in (`run-atomos\x2dingress-bpf.mount`), of a
  network's `atomos-ingress@<interface>.service` or of a bond's card's
  `atomos-ingress-card@<network>-<number>.service` is refused, root's too,
  and `systemctl rescue` leaves them running: each has the drop-in
  `10-atomos-kept-on.conf`, its `Docs:` in `systemctl status`, which says
  why. A restart by hand is refused with the stop; a card of a bond
  plugged in again is judged by its own unit, nothing of the bond started
  again. The clients' teller can be stopped: its
  stop leaves the program and every budget in place. Unpinning a link,
  unmounting the file system beside systemd, or masking a unit for the
  run (`systemctl mask --runtime` and `systemctl daemon-reload`) and
  stopping it is root's still, a departure the claims
  `ingress:attached/<network>` and `ingress:kept_on/<unit>` find when the
  state is next read, not at once; the machine's next start brings the
  plan back.

## Example

Nothing to write: a router serving a network by DHCP gets every
protection on it, and a machine whose DHCP client listens on a wired or
wireless network the early drops and the drop of a DHCP message tagged for
a VLAN it does not carry there; a network at a written address that serves
nothing gets no program.

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
    socket: pci-0000:00:10.0
    tagged: false
```

Realistic: [the office's gateway](../../examples/office/gw01.atomos.yaml).

## See also

[`firewall`](firewall.md), [`kea`](kea.md), [`hardening`](hardening.md),
[`systemd-unit`](systemd-unit.md), [the testing daemon's kinds](../boot/testd.md),
[decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md).
