# ingress

## Summary

The XDP program in front of the network stack
([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md)): on every
interface of the machine's networks, what the ruleset drops anyway is
dropped as the frame arrives, and on a network the machine serves, DHCP is
held to budgets per client, per port and in total, and broadcast and
multicast to budgets per source, per port and in total. Every frame it
passes still meets the [`firewall`](firewall.md), which holds every rule
whether the program runs or not: it is an accelerator and the one limit
before Kea's packet socket, never the only guard. The manual explains it:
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
  draws:
  - `atomos-ingress.service`, `/usr/lib/atomos/atomos-ingress load`: a
    oneshot that stays active once it has exited. It loads the object --
    the kernel's verifier its first judge -- writes the budgets, pins the
    program and its tables, and exits. Its stop, `atomos-ingress unload`,
    takes every pin away, and with the links' pins the program off every
    port. It wants every unit below but the assessment, and is a check of
    the boot: a version on trial whose program does not load falls back.
  - `atomos-ingress@<interface>.service`, one for each network,
    `atomos-ingress attach <number>:<interface>[/<vlan>][+<socket>...]=<protection>,...[@<subnet>]`:
    a oneshot as well. Where the machine's binding gives the network a
    card, it wants and comes after
    `atomos-ingress-cards@<interface>.service`,
    `atomos-ingress join <attachment>`: a oneshot as the account with no
    capability, netlink its one address family, part of the network's unit
    (`PartOf=`) so that each restart of it -- a card plugged in again, a
    claim's breaker -- waits again, which on a bond waits for
    the bond to hold a card of each socket the binding names, hearing the
    kernel's announcements of its links on route netlink -- joined before
    the first look, the links dumped again after each, never polled --
    until `SETTLING`, 30 seconds, and names each card still missing as a
    fault of the hardware, critical; the network is attached for on the
    cards there all the same. The attaching unit enters the network into the program's table at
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
    systemd had the device and failed the binding (the router's boot). A
    card it arrives on, appearing while the interface is there and is not
    the card itself, as a bond's card does, reloads it
    (`/etc/udev/rules.d/90-atomos-ingress.rules`): `atomos-ingress
    reattach` attaches the network to its cards anew in place, as a unit
    kept on is refused a restart by hand. Its stop,
    `atomos-ingress detach`, takes the statement, the network's entries
    and a link no other network needs away. The number is the network's
    place among the machine's, its key in the program's tables; a socket
    is a card the machine's binding names -- its hardware address, or its
    PCI slot as udev writes it -- by which the assessment tells a card
    missing from a network not made; the subnet the one Kea serves on it,
    by its first address -- Kea's number for it -- and only where DHCP is
    limited.
  - `atomos-ingress-assessment.service`,
    `atomos-ingress assess <attachment>...`: a oneshot as the account with
    no capability, once every network's unit and Kea had their start, and
    a check of the boot. It wants each network's unit, so that it waits
    for one udev has not started yet -- ordered after it alone, it judged
    networks before their units ran -- and, where a card is missing, for
    systemd's wait for the device (90 s) to end. It classes each network by what the kernel runs
    ([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md)):
    protected; absent -- neither its interface nor a card of it there, a
    fault of the hardware, said at the journal's critical level and no
    fallback; unmade -- a card of it there and the network not, a VLAN or
    a bond NetworkManager did not make; unprotected -- there, and the
    program does not protect it; unserved -- protected, and its Kea holds
    no socket on it within a minute. The last three are faults of the
    version: the assessment fails, and a version on trial falls back.
  - `atomos-ingress-clients.service`, where DHCP is limited,
    `atomos-ingress clients <attachment>...`: the one process of the
    program's that keeps running. It reads each network's Kea's lease file
    whenever a Kea writes their directory (inotify) -- watching the
    directory's parent until the first Kea makes it -- and at the latest
    when the first lease it knows ends, and writes the clients that hold a
    lease, per network, into the program's table of known clients. It
    tells systemd it is ready once it wrote the table the first time
    (`Type=notify`) and that it is alive at every turn after, at least
    every half of its watchdog's minute; hung or failed, it is started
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
  the two to every link file there that asks no virtual kind.

The program itself is not written here: it is one of the programs atomos
ships for the target, which the build puts into the image.

## Parameters

None. Each network the machine is on gets an attachment, by its interface's
name, and what the program does there is derived from the network's role --
`ingress` among the decisions (§6a):

| The network | Protections |
| --- | --- |
| any, but a PPPoE session's and a WireGuard tunnel's | `early`: martian and unspecified sources, and TCP flags no stack sends, as the ruleset's early chain drops them |
| one the machine provides | and `storm`: broadcast and multicast budgets |
| one the machine provides, with a `dhcp` range | and `dhcp`: the DHCP budgets |

A PPPoE session's frames are PPP, which the program does not read, and a
tunnel's are decrypted after XDP has run. The budgets:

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
own network's; a third tag is dropped. A bond's networks are judged on the
bond's cards, where the tag is still in the frame: the kernel runs an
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

No process holds `CAP_BPF` once the machine has started. The loader and
each network's unit run as `atomos-ingress` holding `CAP_BPF` and
`CAP_NET_ADMIN` and nothing else ([`Capability::LoadPrograms`,
`Capability::ManageNetwork`](systemd-unit.md)) -- XDP is a program type of
network administration, so loading it takes both -- and exit: the
loader in a network namespace of its own, since loading reaches no
interface; a network's unit in the machine's own with **no address family
at all** (`Network::Interfaces`), so the program is linked by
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
security` scores the loader 1.2, a network's unit 1.6 and the clients'
unit 1.0, held under 1.5, 1.9 and 1.3 (`hardening:confined/...`). The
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
| `tests/ingress.rs` and `ingress::tests` | L1 | The units a router and a client get: the loader, one per network, the assessment, the clients' unit where DHCP is limited; the commands, the account and the two capabilities, no address family, the wait for a bond's cards with no capability and netlink alone where the machine's binding gives the network a card, the device each is bound to, the clients' notify, watchdog, restarts and hidden paths, the loader and the assessment checks of the boot, the udev rule by name and by card, the BPF file system's mount; a machine on no network gets nothing |
| `clang_compiles_the_program_the_module_builds_to_the_same_bytes_twice` (oracle) | L2 | The record's compiler compiles the sources by the module's own command to an ELF object for BPF, the same bytes in two directories, naming neither |
| `systemd_analyze_scores_the_packet_filter_s_units_under_their_ceilings` (oracle) | L2 | The four units as the build writes them -- the loader, a network's attaching unit, its wait for its bond's cards, and the clients' teller -- score under their ceilings |
| `every_link_file_a_card_matches_has_the_vlan_offload_s_drop_in` (oracle) | L2 | Every link file Debian's udev and systemd ship that asks no virtual kind -- the default, and USB cards' own -- is one the build drops the VLAN offload's drop-in beside |
| `atomos-ingress` `tests/object.rs` (oracle) | L2 | The record's compiler on the machine is the record's release; the object defines the maps and the program the loader asks for, as the loader's own reader reads it, held to GNU readelf's symbols and relocations of the same bytes (differential), and its digest is the one the record holds; and the oracle groups that compile it need the record's compiler (unit) |
| `atomos-ingress` `xdp::object` (unit, property) and `read_xdp_object` (fuzz) | L1 | The loader's reader of the object: an ELF-64 relocatable file of little-endian BPF, every section within the file and of a kind it knows, each program one function whose instructions are whole, each map definition of five words, each relocation a map's at a load of 64 bits, the licence a string; each refusal by what it is; a reference made the map's descriptor |
| `atomos-syscall` `bpf` (unit, oracle) | L1, L2 | The `bpf(2)` attributes laid out as `<linux/bpf.h>` lays them out, held by clang-19 to the header; a map's buffers held to its own sizes and a per-processor map refused before the call; what is no pin refused as such; a map and a program made only by a process with the right to |
| `atomos-ingress` `joined` (unit) and `tests/bond.rs` (oracle) | L1, L2 | The wait for a bond's cards: a card the bond's by its master and the address it came with, or its PCI slot; the wait ending with the look after the announcement that completes the bond, and a card that never comes named at the deadline; in a user and network namespace of the test's own, a bond whose second card joins while the wait waits ended by that card's announcement, and a card never joined named, `ip` the oracle of what the kernel holds |
| `atomos-ingress` `program`, `assessment`, `xdp::ports` (unit, property) | L1 | Against a stand-in kernel that refuses as Linux does: a network entered at (interface, VID) and taken from any other; a port linked once, whatever networks share it, natively or generically; a bond's networks and a VLAN on it judged on its cards, found by `lower_*` and by the identity the binding names; a link the kernel no longer runs linked again; each class of the assessment, and the boot's check failed for the version's alone; the last network's detach unlinking its port and no other; the statement written after the program protects, withdrawn first; the loader's unload taking every pin; the wait for a bond's cards (`join`), a card missing at its end said critical as a fault of the hardware, links that cannot be heard the wait's failure alone, and no link made by it |
| `atomos-ingress-definition` `protected` (unit, property) and `read_protection` (fuzz) | L1 | A statement read back as written, and every other text refused; written whole and readable by everybody, and withdrawn |
| `atomos-ingress` `clients`, `atomos-ingress-definition` `leases` (unit, property) and `read_kea_leases` (fuzz) | L1 | Each network's Kea's lease file read as Kea reads it, the last line of an address its lease; the clients told per network, the table holding those and no other; the next round at a Kea's next write, the first lease's end or half the watchdog; ready told after the first round written, alive after each; the directory watched from above until it is made |
| `atomos-ingress-definition` `attachment` (unit, property) and `read_xdp_attachment` (fuzz) | L1 | An attachment read back as written, its number, VLAN, sockets, protections and subnet; every other word refused |
| `atomos-ingress` `xdp::runs` (unit) | L1 | Against a stand-in kernel: a run cut short (`EINTR`) made again and how often said, for every number of times up to three times the limit; cut short at every one of the five attempts, said so and never as refused; a run the kernel refuses (`EINVAL`, `EPERM`, `ENOTSUPP`) not made again, its error said as the cause; a program not loaded no refusal of a run; a frame's context, the frame whole on its interface |
| `atomos-testd` `tests/starvation.rs` (oracle) | L2 | The prober's starvation in two namespaces, in each of its three manners -- from the made-up addresses, from a borrowed source, with a priority tag within -- each made-up address asking twice and taking its offer, against a server nothing stands in front of, takes far more leases than the newcomers' budgets let |
| `atomos-config` `tests/expectations/ingress.rs` | L1 | Where the program is attached and what it does there; a claim of the program on every interface a network is judged on, asked again while the machine settles (level three), broken on a bond on each card; a tagged network judged as its own; a claim that each network's Kea serves it; a Kea's binding to its network's unit read once a machine, on the network Kea serves that arrives tagged, or else the first, the hold itself no claim's; the scripts that hold the program back and release it; a Kea stopped and started again once a machine where Kea serves more than one network, on the same network, broken on the first other; a late port claimed once a machine, on the first served network whose port is a card, never a bond, naming every served network on the card; a VLAN made again; a bond's card plugged in again claimed once a machine, on the first served network on a bond of two cards or more, and none on a bond of one; no `CAP_BPF` held; each breaker's exact commands |
| `atomos-testd` `ingress::stopped` (unit) | L1 | Against stand-in runs and a stand-in process: what the stopped runs' process says read back as written and every other line refused; its frame told in hexadecimal; each command answered by its runs -- one run of 1,000,000, runs of one for their round -- a refused run said as failed and the process going on, a pipe it cannot read or write ending it; the daemon stopping runs of many until a stop falls into one, then rounds of runs of one until ten stops fell into them, counting only a stop `/proc/<pid>/syscall` shows in `bpf(BPF_PROG_TEST_RUN)` -- not one stopped reading, from its own code, or in another `bpf` command; a process waited for while running or traced; one that ends -- with what it complained of -- is unreadable, is not sent a signal, is not stopped in time, cannot be told and said why before, fails or says a line out of turn, said so; every deadline that ends a wait said by which; a process's state read past a name with parentheses; held where the kernel did what the retry relies on, and failed naming each thing it did not |
| `atomos-testd` `ingress` (unit) | L1 | The verdicts the claim asks for -- a tag within a VLAN's tag in every reading, a third tag, a tag cut short, a VLAN's frame on its port, a known client's source borrowed, messages to the server's port from any port and of any claimed length, IPv4 headers the stack refuses -- every frame run as arriving on the loopback, entered there as the port and for the VLAN, since the kernel refuses a run on an index no interface has; the measured answer saying how often the kernel cut a run short and it was made again; a borrowed address's owner, a newcomer's and a client's whose hardware address is borrowed too, held after the flood to the verdicts its budget's generic cell rate algorithm gives at each moment it asks -- a frame let through too soon, or dropped when due, failing it, naming the frame -- and said let through again one interval after the flood and a second time two after, an owner not let through twice failing it; the tag and digest it compares on a network's port |
| `atomos-testd` `ingress::served`, `held`, `restarted`, `late`, `remade`, `bonded`, `judged`, `unheld` (unit) | L1 | Against a stand-in machine: `xdp-served` held where the network's Kea holds a packet socket on the interface, or the interface is missing, its Kea does not run and the assessment said so at critical; the daemon's command `held-back` (no claim's) held where the network's Kea stops and holds no socket while its unit is held, every other network's runs on, and it holds one again once released; `dhcp-restarted` held where every Kea holds sockets on its own interface alone, the Kea beside kept trying with its port held, the VLAN taken down, gone, brought up after the Kea beside said it tried, and back with its Kea on it, no other takes the stopped one's interface, and both put back on their own interfaces in starts of their own, every other undisturbed -- the port let go, the VLAN brought up where it was left down and both put back whatever failed, both failures said; a journal unread or a Kea beside that never tried fails; `xdp-late-port` held where the card is found again and each network's Kea on it started after its unit and serves the port, every other's undisturbed; `xdp-vlan-remade` the same for a VLAN made again; `xdp-bond-card` held where a bond's card taken off and found again is back in the bond with the program on every card, the network's unit in its start and every Kea undisturbed, and failed by the program missing on a card, the unit started again, a Kea started again or stopped, or a card that never leaves or never comes back; `xdp-judged` held where a tagged frame run on each card leaves a record under the network's number; `bpf-unheld` failed by any process holding `CAP_BPF` or `CAP_SYS_ADMIN` or left in the program's units; each failure said and each hold released |
| `atomos-testd` `ingress::served`, `held`, `late`, `remade`, `bonded`, `judged`, `unheld` (unit) | L1 | Against a stand-in machine: `xdp-served` held where the network's Kea holds a packet socket on the interface, or the interface is missing, its Kea does not run and the assessment said so at critical; the daemon's command `held-back` (no claim's) held where the network's Kea stops and holds no socket while its unit is held, every other network's runs on, and it holds one again once released; `xdp-late-port` held where the card is found again and each network's Kea on it started after its unit and serves the port, every other's undisturbed; `xdp-vlan-remade` the same for a VLAN made again; `xdp-bond-card` held where a bond's card taken off and found again is back in the bond with the program on every card, the network's unit in its start and every Kea undisturbed, and failed by the program missing on a card, the unit started again, a Kea started again or stopped, or a card that never leaves or never comes back; `xdp-judged` held where a tagged frame run on each card leaves a record under the network's number; `bpf-unheld` failed by any process holding `CAP_BPF` or `CAP_SYS_ADMIN` or left in the program's units; each failure said and each hold released |
| `atomos-testd` `ingress::served`, `held`, `restarted`, `late`, `remade`, `judged`, `unheld` (unit) | L1 | Against a stand-in machine: `xdp-served` held where the network's Kea holds a packet socket on the interface, or the interface is missing, its Kea does not run and the assessment said so at critical; `dhcp-held-back` held where the network's Kea stops and holds no socket while its unit is held, every other network's runs on, and it holds one again once released; `dhcp-restarted` held where every Kea holds sockets on its own interface alone, the Kea beside kept trying with its port held, the VLAN taken down, gone, brought up after the Kea beside said it tried, and back with its Kea on it, no other takes the stopped one's interface, and both put back on their own interfaces in starts of their own, every other undisturbed -- the port let go, the VLAN brought up where it was left down and both put back whatever failed, both failures said; a journal unread or a Kea beside that never tried fails; `xdp-late-port` held where the card is found again and each network's Kea on it started after its unit and serves the port, every other's undisturbed; `xdp-vlan-remade` the same for a VLAN made again; `xdp-judged` held where a tagged frame run on each card leaves a record under the network's number; `bpf-unheld` failed by any process holding `CAP_BPF` or `CAP_SYS_ADMIN` or left in the program's units; each failure said and each hold released |
| `a_prober_asks_a_gateway_what_only_its_networks_can_answer` (QEMU) | L4 | On the gateway the kernel's verdicts on frames the daemon makes, with what a frame costs; the kernel's own behaviour that the retry of `xdp::runs` relies on, in a process of the daemon's that it stops and continues -- a run of many cut short with `EINTR` and made again to its verdict, runs of one never cut short; the attached program's tag on every network's port, VLANs' and bonds' among them; Kea serving each network; a card taken off its bus and found again; no `CAP_BPF` held; from the prober's wire floods of discoveries -- from made-up addresses, from the known client's borrowed source, and double-tagged on a tagged network -- held to the newcomers' budgets while a client gets its lease; on the image's program, what a flood that borrows a neighbour's address costs the neighbour once it ends, measured (`ingress:verdicts`) |
| `a_router_s_protections_refuse_a_stop_by_hand_hold_through_it_and_stop_at_its_reboot` (QEMU) | L4 | On the gateway, tests of the machine's own that no claim an image carries asks, since each would take a protection away: root's `systemctl stop` of each unit that holds one, refused in systemd's words, with the drop-in named as the unit's documentation; and `atomos-testd held-back`, the program held back from a network, its Kea falling silent and serving again once released, every other network's serving on -- this effect is shown on a QEMU machine alone, an image's claim reading the binding that holds the Kea back. Then every claim of the firewall's and the rate limits' layers holding, the kept units' claims broken and mended, and a clean reboot |
| `a_router_serves_its_network_to_a_machine_on_it` (QEMU) | L4 | On the router whose `private` and `guests` arrive on the bond `trunk`, every claim it makes about itself, `ingress:bond_card/private` among them: one card of the bond taken off its bus and found again, the program linked on it by the network's unit reloaded, not started again, and every network's Kea serving on |

Breakers: the object hidden (`ingress:verdicts`); for
`ingress:attached/<n>`, the links' pins taken away -- each card's, on a
bond -- which detaches them: the claim asks the kernel, not the unit;
mended by the network's unit started again; for `ingress:judged/<n>`, the
network's unit started again attaching the next VLAN; for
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
`ingress:late_port/<n>`, `ingress:vlan_remade/<n>` and
`ingress:bond_card/<n>`, each device's upholding drop-in and the image's
udev rule -- which reloads a network's unit as a card of its bond comes
back -- moved aside --
a file of the same name under `/run` is overridden by the image's under
`/etc`, and broke nothing in the first build -- mended by both put back
and every network's unit started again; for `ingress:privilege_unheld`, a unit of
the machine's started holding `CAP_BPF`, mended by its stop; for
`ingress:dhcp_flood/<n>`, `ingress:dhcp_flood_spoofed_source/<n>` and
`ingress:dhcp_flood_double_tagged/<n>`, the limit lifted on the network --
its unit started again by a runtime drop-in with an attachment limiting no
DHCP, so that the program still protects it and its Kea serves it --
mended by that Kea's leases forgotten, which the unlimited flood took, and
both started again. What tells the two last floods apart from the first --
the borrowed source a newcomer, the tag within judged -- the program shows
frame by frame in `ingress:verdicts`.

## Pitfalls

- **Generic XDP costs about what nftables costs.** On a card without native
  XDP the early drops save little; the DHCP budgets still hold, since they
  run before the packet sockets. What each driver costs is stage 3's
  measurement on the router hardware.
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
  An interface made again starts its unit again, and that network's Kea
  after it: a few seconds in which its new clients wait. A bond's card
  plugged in again reloads the bond's networks' units instead, which
  attach the program to the card in place; their Kea keeps serving.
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
- **Budgets bound a starvation; they do not end it.** A port that floods
  with made-up addresses takes two leases a second for as long as it
  floods, and a new client competes with it for the newcomers' share;
  ending it takes port security or IEEE 802.1X on the switch
  ([decision 0085](../decisions/0085-atomos-as-a-switch.md)). Clients that
  hold a lease are never limited by it.
- **The Kea of a network served untagged on a port serves every VLAN of
  that port too -- open, roadmap M5.270.** The kernel takes a VLAN's tag
  into the socket buffer's metadata and hands the frame to the port's
  packet taps before the VLAN's interface, and Kea's filter reads it as
  untagged: a host on a VLAN of the port is offered the port network's
  addresses, takes them by a request that names its server, takes its
  whole pool, and releases or declines a client's lease of it where it
  knows that client's hardware address
  ([measurement 0487](../measurements/0487-what-a-vlan-gets-of-the-port-network-s-dhcp-server.md)).
  The program judges such a frame as the VLAN's, by the VLAN's budgets; it
  cannot keep it from the port's taps, as the VLAN's own Kea needs the
  frame. Nothing crosses from the port network to a VLAN, nor between two
  VLANs. A port that carries VLANs and no served network untagged, or a
  served network on a card of its own, is not affected. What closes it,
  and the claim that asks it from the wire of every such port, are roadmap
  M5.270's; until then no claim says it, and the protection matrix counts
  the ingress cell of such a VLAN's flow to the port's network as the
  program's.
- **Nobody takes the program off a port while the machine runs**
  ([decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md#kept-on-while-the-machine-runs-2026-12-24),
  D-20261224-1421). A stop by hand of `atomos-ingress.service`, of the
  file system it is pinned in (`run-atomos\x2dingress-bpf.mount`) or of a
  network's `atomos-ingress@<interface>.service` is refused, root's too,
  and `systemctl rescue` leaves them running: each has the drop-in
  `10-atomos-kept-on.conf`, its `Docs:` in `systemctl status`, which says
  why. A restart by hand is refused with the stop; the udev rule that
  answers a bond's card plugged in again asks a reload, which attaches the
  network again in place, the port protected throughout
  (`ingress:bond_card/<network>`). The clients' teller can be stopped: its
  stop leaves the program and every budget in place. Unpinning a link,
  unmounting the file system beside systemd, or masking a unit for the
  run (`systemctl mask --runtime` and `systemctl daemon-reload`) and
  stopping it is root's still, a departure the claims
  `ingress:attached/<network>` and `ingress:kept_on/<unit>` find when the
  state is next read, not at once; the machine's next start brings the
  plan back.

## Example

Nothing to write: any machine on a network gets the early drops there, and
a router serving a network by DHCP every protection on it.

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
