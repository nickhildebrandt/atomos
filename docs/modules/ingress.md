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
  which `atomos-node` carries (`crates/atomos-node/data/xdp`), compiled by
  Debian's `clang-19` in the build facility
  ([decision 0056](../decisions/0056-the-build-sandbox-a-central-facility.md))
  with `-target bpf -mcpu=v3 -O2 -nostdinc -Wall -Wextra -Werror`, in an
  environment of its own that never becomes the image. The result is kept
  under the hash of this module's code, the sources, the arguments and
  every package of the environment by version and checksum: the same
  inputs give the same bytes, and a second build compiles nothing.
- **The unit**, `atomos-node.service`, running
  `/usr/lib/atomos/atomos-node xdp <interface>[/<vlan>]=<protection>,...[@<subnet>]`,
  which loads the object, writes the budgets and each interface's
  protections into the program's maps, attaches it -- natively where the
  driver has XDP, generically where it has not -- and, every five seconds,
  attaches it again to an interface that comes or comes back or whose link
  the kernel no longer runs there, and writes the clients that hold a lease
  in Kea's lease file into the program's table of known clients. The
  subnet is the one Kea serves on the interface, by its first address --
  Kea's number for it -- and only where DHCP is limited. The VLAN is the
  one a network arriving tagged declares: the loader tells the program to
  judge that VLAN's frames on the port the kernel links the interface to
  (`/sys/class/net/<name>/iflink`), never asking the kernel's own list of
  VLANs, which is root's alone; the unit is then a
  member of `_kea`, which the lease file is readable by.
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

| Class | Per source | Per port | In total |
| --- | --- | --- | --- |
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
budgets nor evicts a client with a lease. A frame's tags are read as the
kernel strips them, up to two: one for a VLAN of the machine's carries the
judging to that VLAN -- the port's packet taps, Kea's socket among them,
see it before the VLAN's interface does -- a priority tag (VLAN 0) is read
through, and one for no VLAN of the machine's ends the carrying; a third
tag is dropped. The VLAN's own attachment stands aside for what reaches it
untagged and judges what reaches it still tagged. Where the program leaves
an interface, what it was told of the VLANs there leaves first: a VLAN
whose interface it left is judged on its port as the port's, and the VLANs
of a port it left judge for themselves. A port is attached before the
interfaces stacked on it -- Linux refuses a program on an interface whose
upper interface runs one -- and a port attached anew has its VLANs'
interfaces taken off first and attached again after it. A message to a DHCP
server is read at least as widely as Kea's packet filter reads one -- UDP
to port 67, from any port and of any length its IPv4 header claims -- so
no message Kea answers goes past the budgets; an IPv4 header the stack
refuses (version not 4, under 20 bytes) is dropped on every protected
interface. A client's DHCP message from 0.0.0.0 is not dropped for its
source. The program reads IPv4 alone: IPv6, DHCPv6 and router
advertisements are the ruleset's.

## Prerequisites

[`apt`](apt.md) lays the facility's environment and installs `clang-19`
into it as it installs an image's packages, every one from the verified
indexes; [`systemd-unit`](systemd-unit.md) writes the unit under its
baseline. `atomos-node` is put into the image by the build, as every
program atomos ships is.

## Declared ports

None. The program reads frames; it opens nothing.

## Hardening

The unit is a user of the moment holding `CAP_BPF` and `CAP_NET_ADMIN` and
nothing else ([`Capability::LoadPrograms`](systemd-unit.md)), in the
machine's own network namespace with **no address family at all**
(`Network::Interfaces`): the program is attached by
`bpf(BPF_LINK_CREATE)`, a link the kernel closes when the process ends,
and netlink's way, an attachment that outlives the process, is closed. Its
one call beyond `@system-service` is `bpf`, the named exception
`Exception::PacketFilter`; nothing of the baseline is lifted. It scores 1.6
under `systemd-analyze security`, held under 1.9
(`hardening:confined/atomos-node.service`). The machine keeps
`kernel.unprivileged_bpf_disabled=1` and `net.core.bpf_jit_harden=2`
([`hardening`](hardening.md)): no other process loads a program. Linux 6.12
checks no signature on a BPF program; its integrity is the verified
image's, where dm-verity holds the object as it holds the loader.

## Tests

| Test | Level | What it proves |
| --- | --- | --- |
| `ingress::tests` (unit) | L1 | The object compiled once in the facility and kept, or laid from the store without a compile; a compile whose SHA-256 is not the pinned one refused, naming both, and never kept; every refusal says what it was doing; the key moves with every package, with the module's code and with the pin; the one compile command |
| `tests/ingress.rs` | L1 | The unit a router and a client get: the command, the two capabilities, no address family, the machine's own namespace, `bpf` beside `@system-service`; a machine on no network gets nothing |
| `clang_compiles_the_program_the_module_builds_to_the_same_bytes_twice` (oracle) | L2 | Debian's clang compiles the sources by the module's own command to an ELF object for BPF, the same bytes in two directories, naming neither |
| `systemd_analyze_scores_the_packet_filter_s_unit_under_its_ceiling` (oracle) | L2 | The unit as the build writes it scores under its ceiling |
| `every_link_file_a_card_matches_has_the_vlan_offload_s_drop_in` (oracle) | L2 | Every link file Debian's udev and systemd ship that asks no virtual kind -- the default, and USB cards' own -- is one the build drops the VLAN offload's drop-in beside |
| `atomos-node` `tests/object.rs` (oracle) | L2 | The object defines the maps and the program the loader asks for, as aya's own reader reads it, and its digest is the pinned one |
| `atomos-node` `xdp::leases`, `xdp::links`, `xdp::stacking`, `program` (unit, property) | L1 | Kea's lease file read as Kea reads it, the last line of an address its lease; a link's interface read off its descriptor's information; what a detach takes from the VLANs judged on their ports -- the entries naming the interface as port or as VLAN, and the port's VLANs' interfaces judging for themselves; a link the kernel no longer runs attached again and said; a port attached before what is stacked on it, and one attached anew with its VLANs' interfaces taken off first and attached again after it, as a stand-in that refuses as Linux does shows; the clients with a lease told per interface |
| `atomos-testd` `tests/starvation.rs` (oracle) | L2 | The prober's starvation in two namespaces, in each of its three manners -- from the made-up addresses, from a borrowed source, with a priority tag within -- each made-up address asking twice and taking its offer, against a server nothing stands in front of, takes far more leases than the newcomers' budgets let |
| `atomos-testd` `ingress` (unit) | L1 | The verdicts the claim asks for -- a tag within a VLAN's tag in every reading, a third tag, a tag cut short, a tagged frame on the VLAN's own interface, a known client's source borrowed, messages to the server's port from any port and of any claimed length, IPv4 headers the stack refuses -- the tag and digest it compares, and each way a reattach can fail -- not attached, a link not taken off, not attached again, attached again unsaid, a frame passed unjudged at a step of a detach or a reattach -- against a stand-in kernel |
| `a_prober_asks_a_gateway_what_only_its_networks_can_answer` (QEMU) | L4 | On the gateway the kernel's verdicts on frames the daemon makes, with what a frame costs; the attached program's tag on every interface it is attached to; `atomos-node`'s round attaching a probe and a VLAN on it again after the kernel took their links off, and a frame for the VLAN judged at every step of the loader's detach and the round's reattach of each; from the prober's wire floods of discoveries -- from made-up addresses, from the known client's borrowed source, and double-tagged on a tagged network -- held to the newcomers' budgets while a client gets its lease |

Breakers: the object hidden (`ingress:verdicts`, `ingress:reattached`);
for `ingress:attached/<n>`, the unit killed while it runs, its restart held
back by a runtime drop-in -- the kernel takes its links with the process,
and the claim, asking the kernel rather than the unit, sees the program
gone -- mended by the drop-in taken away and the unit started again;
`atomos-node` stopped for `ingress:dhcp_flood/<n>`,
`ingress:dhcp_flood_spoofed_source/<n>` and
`ingress:dhcp_flood_double_tagged/<n>`, mended by Kea's leases forgotten,
which the unprotected flood took. What tells the two last apart from the
first -- the borrowed source a newcomer, the tag within judged -- the
program shows frame by frame in `ingress:verdicts`. The unit's own link is not
detached by a breaker: that needs `BPF_LINK_DETACH`, which no safe
interface atomos may use offers; `ingress:reattached` shows the round
recovering a link the kernel took off instead, on an interface of its own.

## Pitfalls

- **Generic XDP costs about what nftables costs.** On a card without native
  XDP the early drops save little; the DHCP budgets still hold, since they
  run before the packet sockets. What each driver costs is stage 3's
  measurement on the router hardware.
- **A card whose VLAN offload a link file of another's turns on** -- one
  that matches before udev's own, which no image atomos builds has, and
  which the oracle would name were Debian to ship one -- hands the program untagged frames
  on the parent interface, which then decides with the parent network's
  protections; the VLAN's own interface stands aside for them, as for any
  frame that reaches it untagged, and judges only a tag within the tag.
- **Budgets bound a starvation; they do not end it.** A port that floods
  with made-up addresses takes two leases a second for as long as it
  floods, and a new client competes with it for the newcomers' share;
  ending it takes port security or IEEE 802.1X on the switch
  ([decision 0085](../decisions/0085-atomos-as-a-switch.md)). Clients that
  hold a lease are never limited by it.

## Example

Nothing to write: any machine on a network gets the early drops there, and
a router serving a network by DHCP every protection on it.

```yaml
# gw01.atomos.yaml
networks:
  - network: uplink
```

Realistic: [the office's gateway](../../examples/office/gw01.atomos.yaml).

## See also

[`firewall`](firewall.md), [`kea`](kea.md), [`hardening`](hardening.md),
[`systemd-unit`](systemd-unit.md), [the testing daemon's kinds](../boot/testd.md),
[decision 0086](../decisions/0086-xdp-and-the-dhcp-limit.md).
