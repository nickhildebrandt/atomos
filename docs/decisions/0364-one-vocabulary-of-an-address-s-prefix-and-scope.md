# 0364 -- One vocabulary of an address's prefix and scope: `atomos-ip-address`

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 by the addressscope
block (architecture reviews r4 R4-8, r6, r11 R11-12(b), r40 R40-10; roadmap
M3.237), for the coordinator's review · **Paragraphs:** §5, §5a, §5d rule
28, §7, §7a rule 10 · **Cites:** [0121](0121-the-network-manager-speaks-route-netlink-itself.md),
[0224](0224-the-scan-service-escl-over-tls-to-a-confirmed-key.md),
[0249](0249-ipp-one-codec-for-the-print-service-and-its-client-printers-by-a-confirmed-key.md), [0089](0089-dns-threat-feeds.md),
[0309](0309-the-ruleset-proved-from-its-text.md)

## Context

On develop (46b25c9926) the question "is this address local, private,
routed, a host's?" was answered by about twenty predicates, each with a
list of its own, and the arithmetic of a prefix -- a mask, a network, a
broadcast address, a cover -- was written about fifteen times, in four
prefix types:

| site | what it admitted |
|---|---|
| atomos-config `schema/dns.rs` `private` | RFC 1918, 6598, 169.254/16 |
| atomos-modules `unbound.rs` `PRIVATE`, `UNROUTED`, `UNROUTED6` | the same as strings, "kept equal by a comment", and dnsmasq's 14 others |
| atomos-config `filtering.rs` `BOGONS`, `MARTIANS` | 21 blocks by hand, held to a dated registry copy; two literals |
| atomos-feeds `addresses.rs` `UNROUTED_V4`, `routed_v6` | 14 blocks, `192.0.0.0/24` whole; IPv6 by hand |
| atomos-testd `probe/forged.rs` `SPECIAL_PURPOSE` | 14 blocks, a third copy |
| atomos-dyndns `address.rs` `private` | RFC 1918, 6598, link-local, loopback, 0/8 |
| atomos-dhcp `lease.rs` `is_private`, `leads_anywhere` | RFC 1918 and 6598; 0/8, 127/8, 224/3 |
| atomos-mdns `browse.rs` `on_link`, `admission.rs` `is_local` | v6 loopback, ULA and `fe80::/10`; ULA alone |
| atomos-scand `found.rs` `LOCAL_NETWORKS`, its own `Prefix` | seven literals beside the admission's predicate |
| atomos-network-pppoe `ipcp.rs` `usable`, Network Manager `control.rs` `host` | four and three of std's tests |

Two of them disagreed in behaviour: the firewall carved `192.0.0.9` and
`192.0.0.10` (globally reachable anycast) out of `192.0.0.0/24`, the feeds
took the whole block; the DHCP client's private ranges lacked link-local,
which the configuration's had. And "local" meant two things on one path:
multicast DNS took answers from `fe80::/10` (RFC 6762 section 11) while the
scan service passed over a link-local IPv6 address on purpose (an `https`
address cannot carry its zone).

## Decision

1. **One leaf, `atomos-ip-address`**, on `serde` and `thiserror` alone, no
   input or output. It holds:
   - **`Prefix` and `Family`**, moved from `atomos-network-plan`, with every
     computation on a prefix's bits: its network, its last address (an IPv4
     network's broadcast), its mask, a prefix of a mask, whether it holds an
     address or another prefix, and `cover`, the fewest prefixes that hold a
     range. `Prefix::new` takes a host's address on its network;
     `Prefix::block` makes a network's and is evaluated as the program is
     compiled in a constant, so that a wrong one is a compile error.
   - **The scope table, `BLOCKS`**, generated from dated copies of the
     registries in the crate's `data/` (`src/table.rs`, written by
     `tests/registry.rs` under `ATOMOS_BLESS=1` and held to them otherwise,
     CONTRIBUTING §5d rule 7): every row of IANA's IPv4 and IPv6
     Special-Purpose Address Registries (RFC 6890 as updated by RFC 8190),
     in their order, and the rows of the IPv4 and IPv6 Address Space
     registries that say more than "allocated" -- IPv4's multicast, IPv6's
     global unicast, multicast and the space the IETF keeps (the former
     site-local `fec0::/10` among it). Each row has its **`Scope`**
     (unspecified, loopback, link-local, private, shared, documentation,
     benchmarking, special, multicast, reserved, broadcast, global) and its
     **`Reach`**, the registry's *Globally Reachable* (true, false, N/A, or
     unstated for a deprecated row; the address space registries say none,
     and multicast and reserved space are held not reachable). An address
     is what its most specific row says, as a router chooses a route.
   - **The rules every reader shares, said once**: `LOCAL_NETWORK` (private,
     shared, link-local: what a network of somebody's own is numbered
     from), `globally_reachable`, `assignable` (an address a host may be
     numbered with: none of this network, the loopback, multicast, reserved
     space or the broadcast -- archreview-r11's "usable host"), and
     `zoned` (reached only with its zone named, RFC 4007 section 6: an IPv6
     link-local address) -- the scan service's exclusion, now a named rule
     that the print service shares through `atomos_mdns::admission`.
   - **`blocks(family, keeps)`**: the fewest networks holding the addresses
     whose scope and reach a reader keeps. Every list a program writes --
     the firewall's bogons and martians, Unbound's `private-address`, a
     service's `IPAddressAllow=` -- is drawn from it, never written by hand.

2. **Every site says which scopes or which reach it admits**, and keeps no
   list:
   - the firewall's bogons are the blocks of `Reach::Limited` (21 networks,
     unchanged); its martians the loopback, multicast, reserved and
     broadcast blocks (`127.0.0.0/8`, `224.0.0.0/3`, unchanged); the
     threat feeds' and the forged flood's "routed" is `globally_reachable`,
     so `192.0.0.9` and `192.0.0.10` are routed everywhere (the registry
     decides r11's first disagreement);
   - a resolver is "on the internet" when it is in no scope of
     `LOCAL_NETWORK`, and then Unbound refuses every answer naming an
     address of `Reach::Limited` in those scopes, the unspecified, the
     loopback or the documentation's -- with IPv4's broadcast and IANA's own
     special blocks, and IPv6's IPv4-mapped (`IPV4_MAPPED`) and former
     site-local (`IPV6_SITE_LOCAL`) blocks, which dnsmasq refused: the
     machine and the networks of somebody's own, not the benchmarks',
     multicast or reserved space -- the boundary decided as a detail by the
     coordinator on 2026-12-25: rebinding is an answer that points a browser
     at the machine or at somebody's own network, and no other block is
     anybody's network;
   - multicast DNS takes answers from `LOCAL_NETWORK` and the loopback;
     an instance is admitted in `LOCAL_NETWORK` and reached never at a
     `zoned` address; the scan and print services' units are held to the
     blocks of `LOCAL_NETWORK`;
   - dynamic DNS's "nobody outside reaches it" is `LOCAL_NETWORK`, the
     loopback and this network; the DHCP client's lease and route checks,
     the PPPoE client's and the Network Manager's host checks are
     `assignable`; a route the DHCP client keeps on a network that is no
     way out lies wholly in a private or shared block (its missing
     link-local, r11's second disagreement, stays missing on purpose:
     link-local is never routed, RFC 3927 section 7).

3. **The prefix arithmetic is the leaf's.** The configuration's `Fixed`
   holds a `Prefix`; its readers that hold an IPv4 address as octets take
   `ipv4_mask`. The threat feeds' `Network` holds a `Prefix`, and its
   cover is the leaf's. The DHCP codec's mask and prefix length, the
   Network Manager's broadcast, the reflector's link, the HTTPS client's
   `no_proxy` network and the test daemon's layout compute by it.

4. **`atomos-ruleset` does not reach it.** The proof of a ruleset computes
   its own intervals: what generates a ruleset and what proves it share no
   arithmetic (decision 0309).

## Alternatives

- **The registry as a feed**, fetched at build time: refused for the
  firewall's reason, kept here -- a feed that stopped updating would come
  to refuse newly allocated space, and the registries change once in
  years. Dated copies are the table's source, and a test generates the
  table from them and holds it to them.
- **The `ipnet` or `ipnetwork` crate** for the prefix: either brings a
  second prefix type beside the plan's serialised one and no scope at all;
  the arithmetic is fifty lines that a property test holds to integer
  ranges.
- **The standard library's `is_global`, `is_shared`, `is_benchmarking`**:
  unstable since 2018 (rust-lang/rust#27709), and a judgement of their
  own rather than the registry's rows.
- **A list per site, held equal by a test**: a test proves two lists equal
  today; one table makes a second list impossible to write.

## Consequences

- An address's scope is decided once: a new reader names the scopes it
  admits. A registry update is one fixture and the rows it changes.
- IPv6 stays as Q-570 leaves it: the table holds both families' rows, as
  the registries do, and no IPv6 support is added by it. Unbound's IPv6
  refusals are dnsmasq's seven and the documentation's second block,
  `3fff::/20` (RFC 9637, 2024); every block not globally reachable would
  be every reserved block of IPv6 cut around its globally reachable rows,
  some two hundred networks, for a family atomos serves on no network.
- Unbound's IPv4 refusals are dnsmasq's twelve by the registry: they add
  `192.88.99.2` and let `192.0.0.9` and `192.0.0.10` through. The
  benchmarks' `198.18.0.0/15`, which the test world stands its servers in,
  is not refused, as before.
- The threat feeds read IPv6 by the registry as well: an address of
  `64:ff9b::/96` (NAT64's, globally reachable) is routed, and one of
  `3fff::/20`, `2001:2::/48` or `2001:5::/32` is not, so that a feed's
  version naming one is refused at that line, as one naming a private
  address always was.
- Stricter, by the registry: a PPPoE peer's address, and an address the
  Network Manager is told -- a lease's, its gateway's, a served lease's --
  of `0.0.0.0/8`, the loopback `127.0.0.0/8` or `240.0.0.0/4` is refused
  (before, only `0.0.0.0`, the broadcast and multicast).
- Wider, by the one local network: the admission of the scan and print
  services (`atomos_mdns::admission::is_local`) now takes `fe80::/10` as
  local, where it refused it before; an instance there is still never
  reached, as `zoned` keeps a link-local IPv6 address out of what a
  service connects to (an `https` address cannot carry its zone).

## Open, not decided here

- **r40's on-link admission** (archreview-r40 R40-10): admitting a printer
  or scanner at a public address of an on-link prefix of the machine's,
  and keeping the kernel's wall (`IPAddressAllow=`) following it as a
  laptop's prefixes change. The wall takes decision 0086's pattern: a
  oneshot that holds `CAP_BPF` loads a cgroup program and pins it and its
  map, and exits; a process with no capability writes the pinned map
  (`0660`, Linux 6.5 and later) from netlink; the service's unit names the
  program by `IPIngressFilterPath=` and `IPEgressFilterPath=`. Its own
  brief, after the owner says whether a public on-link prefix -- a
  router's uplink shared with a provider's other customers among them --
  is the local network, and whether the shared space `100.64.0.0/10` is
  admitted only on-link; `LOCAL_NETWORK` is the one place either changes.

  > **Amended 2026-12-29** (block onlinkadmission): **not built, and not
  > to be.** The owner's decisions after R40-10 take its subject away:
  > printers are not searched for, the configuration names each
  > (D-20261224-1340-2); network scanners belong to the print service
  > (D-20261224-1347); a machine bound to a print service prints over it,
  > elsewhere by USB alone (D-20261224-1431). So no device a browse found
  > is admitted anywhere, on-link or not, and no service's wall follows
  > the on-link networks: the browse, its admission and the scan
  > service's local reach go (brief 01-discoveryremoval), and the print
  > service's reach is the configured devices' addresses exactly (brief
  > 01-printdevices). What stays of it is the rule of the machine's
  > on-link networks itself, which the apps' local network needs (roadmap
  > M22.157; the coordinator's ruling of 2026-12-27, coretech-r4 N3-2):
  > built once, in `atomos-netlink` (`on_link::prefixes`,
  > `KernelLink::is_tunnel`, REQ-NETLINK-33), with the one follower of the
  > kernel's announcements (`Observed::follow`, REQ-NETLINK-34), and fed
  > by each reader's own route netlink socket. Its reader leaves out by
  > name the links its configuration gives another role -- a router's
  > uplink, a bridge hosted for others --, and IPv6's link-local networks
  > are said with their link. The coordinator confirmed the drop in its
  > note of 2026-12-29 on the block's review: the print service reaches
  > its configured addresses exactly and needs no wall of its own, and
  > the apps' local network (brief 47-appnetwork1) is the reader the rule
  > is built for before it has one.
  > `LOCAL_NETWORK` is unchanged.
