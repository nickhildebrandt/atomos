# 0360 -- Generic netlink, ethtool, nl80211 and nf_tables' tables read by `atomos-netlink`

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 by the
netlinkfamilies block (roadmap M21.2's remainder), for the coordinator's
review · **Amended by:**
[0450](0450-atomos-firewall-the-kernel-owner-of-the-packet-filter.md)
(point 5: nf_tables' sets and elements read and written, its tables
written owned and persistent) · **Paragraphs:** §4, §5, §6, §7 · **Cites:**
[0121](0121-the-network-manager-speaks-route-netlink-itself.md),
[0125](0125-atomos-syscall.md),
[0312](0312-one-netlink-framing-atomos-netlink.md)

**Amended 2026-12-30 by [0450](0450-atomos-firewall-the-kernel-owner-of-the-packet-filter.md) (block firewallowner, roadmap M21.19):** point 5's "the tables alone, read only" is widened: `atomos-netlink` reads and writes nf_tables' sets and elements and writes tables owned and persistent, each change one transaction (`nftables::sets`, `nftables::batch`), for the firewall's owner alone; chains and rules follow with the base ruleset (roadmap M21.57), here, never beside it.

## Context

Decision 0121 (lines 108-110) and 0312 (its last consequence) say each
further netlink family's crate is a decision of its own. M21.2 left the
generic families -- their controller, ethtool, nl80211 --, a bridge port's
flags and VLANs, the nf_tables read of O3 (research atomos-network-manager
§4.13: no link `IFF_UP` before the firewall's policy table is loaded),
and the socket options every reader wants: the kernel's words with a
refusal (`NETLINK_EXT_ACK`), a dump's request checked whole
(`NETLINK_GET_STRICT_CHK`) and groups above 32 (`NETLINK_ADD_MEMBERSHIP`).

The rust-netlink project's crates for these families were measured
against the workspace's lock (`netlink-packet-core` 0.9,
`netlink-packet-route` 0.34) on 2026-12-25:

| crate | what it reads | against core 0.9 |
|---|---|---|
| `netlink-packet-generic` 0.4 | the controller | built on core 0.8: a second core in the lock, and its payload trait not the leaf's |
| `netlink-packet-generic` 1.0 rc, `-nl80211`, `-ethtool` 1.0 rc | the controller, nl80211, ethtool | release candidates only, on core 1.0 -- with route 1.0 rc beside it, the whole family moved at once |
| `ethtool`, `wl-nl80211` | ethtool, nl80211 | their requests asynchronous over tokio (§14: the owner table refuses every async runtime, in every crate) |
| `netlink-packet-netfilter` 0.4 | conntrack, nf_tables | five crates more (0312, point 5) |

What atomos reads of each family is small: a family's number and groups
by name; a card's features, link modes, link state, channels and rings;
a wiphy's interface types, combinations, commands and extended features,
interfaces and the regulatory domain; a table's family, name and flags.

## Decision

1. **No new crate: each family is a payload of `atomos-netlink`**, over
   `netlink-packet-core` 0.9, as the connection tracker's messages are
   (0312, point 5). Its attributes are read by one walker of its own
   (`attributes`): bounds held, the two flag bits masked, a string one
   NUL-ended UTF-8 text, a number its exact size, the last of a kind
   kept as `nla_parse` keeps it; and written by one writer that refuses a
   value longer than an attribute can say (`Overlong`) rather than cut
   it. Every message is read whole or refused, as 0312 reads every
   answer.
2. **One generic family layer** (`generic`): a family is a type that
   names itself, its version and the commands it reads, in one table
   (`Family::reader`): an answer of another command is refused, an
   announcement of one passed over (`Announcement`), since a group
   carries notifications no reader asks beside those it does and an
   announcement is only a reason to look again; a
   command is written once and sent to whatever number the controller
   says (`Command::to`). **The controller's answers and announcements
   are kept per socket** (`controller::Families`): a family known as
   said, one gone forgotten, groups added and removed -- each only where
   the number said is the one known, so that an announcement read late
   changes nothing --, everything forgotten on an overrun of the socket
   that hears them. The Network Manager's `netlink::generic::Generic`
   reads the announcements before every request; a request refused as of
   no family (`ENOENT`) after a number changed unheard is asked once
   more by the number the controller says then, never twice.
3. **ethtool** (`ethtool`): features (read and set by name, answered by
   the acknowledgement alone, `ETHTOOL_FLAG_OMIT_REPLY`), link modes,
   link state, channels and rings; every bit set in both of the kernel's
   forms, verbose with names and compact as its announcements send it.
   The reconciler does not use it yet (M21.3).
4. **nl80211, a subset** (`nl80211`): the split dump of the wiphys made
   whole by index; interface types, combinations and whether one runs an
   access point beside a station; the extended features
   `BEACON_PROTECTION`, `BEACON_PROTECTION_CLIENT` and
   `OPERATING_CHANNEL_VALIDATION`; the station's management judged the
   host's where the wiphy takes `NL80211_CMD_AUTHENTICATE`, as
   wpa_supplicant judges it (`driver_nl80211_capa.c`); interfaces and
   their events; the regulatory domain read and asked to be set.
5. **nf_tables, the tables alone, read only** (`nftables`): the listing
   the firewall's owner (M21.19, 40-firewallowner) adopts and widens --
   chains, sets, elements -- here, never beside it. The Network Manager
   checks `table inet atomos` last before its first pass, which is its
   first write; absent, dormant (`NFT_TABLE_F_DORMANT`) or unreadable,
   it brings no link up and its unit fails. The check is held by
   construction: its proof (`Protected`), which nothing else can make,
   is what the one writer of links (`Rtnetlink::new`) takes. The check
   reads once and does not wait: the waiting is the unit's, which
   requires the unit that loads the table and starts after it
   (`Requires=` and `After=` `nftables.service`, atomos-firewall's unit
   once M21.19 brings one), as NetworkManager's does today
   (`atomos-modules`' firewall module, "The network waits for it").
   Without that order a boot that starts the Network Manager first would
   fail its unit every time, and a version on trial would fall back for
   no fault of its own. The table's chains and their policies are the
   firewall owner's to hold (M21.19).
6. **Bridge ports and VLANs on the route family** (`route`): a port's
   flags (`IFLA_BRPORT_*`) read and written through its link's
   information; its VLANs read from the bridge family's link dump with
   `RTEXT_FILTER_BRVLAN_COMPRESSED`, which says membership whole on Linux
   6.12, rather than `RTM_GETVLAN`, whose per-VLAN options no reader asks
   and `netlink-packet-route` 0.34 does not read.
7. **The socket options are `atomos-syscall`'s** (0125): the two
   switches (`NETLINK_EXT_ACK`, `NETLINK_GET_STRICT_CHK`) and a membership
   by number. Every socket of the Network Manager sets both switches; a
   refusal says the kernel's words after the request's own, and carries
   the offset of the attribute it refused and the attribute it missed for
   its reader -- no offset means anything to a person reading the
   journal.

## Alternatives

- **The rust-netlink 1.0 series** once released: the whole family --
  core, route, generic, ethtool, nl80211 -- moves at once, a change of
  every reader's types. Weighed again when it is released; until then,
  release candidates are no dependency of a system service.
- **`netlink-packet-generic` 0.4 alone** for the controller: a second
  `netlink-packet-core` in the lock and in every program that links the
  leaf, for a reader of six attributes.
- **The asynchronous crates**: an async runtime inside a synchronous
  service, against §14.
- **Each family in a crate of its own**: the families share the walker,
  the writer and the generic layer; split, each would carry a copy or a
  third crate beneath them.

## Consequences

- No package is added to the lock.
- Four fuzz targets feed the readers through the one framing:
  `read_generic_netlink`, `read_ethtool_message`, `read_nl80211_message`
  and `read_nftables_table`, each with seeds a unit test reads.
- The nl80211 reader is held to the kernel's numbers (linux-raw-sys), to
  the messages as `nl80211.c` writes them, and to `iw` -- pinned among
  the oracles' packages (decision 0077), since no build machine carries
  it -- on `mac80211_hwsim` in a QEMU guest of the acceptance tests'
  own (`atomos-testkit`'s `tests/qemu/radios.rs`), as the build
  machines' cloud kernel has no cfg80211: decision 0063's one machine,
  described by `atomos_qemu`'s `Machine` alone, starting a signed UKI of
  Debian's kernel whose initramfs holds the test itself, `iw` and the
  radios' modules. The effect stage lays the pinned environment out for
  its tests as the mechanism stage does.
- The policy table's name is a constant of the Network Manager's, the
  words the firewall module's template writes, with no test holding the
  two together -- neither crate reaches the other, and a test may not read
  another crate's tests (CONTRIBUTING §5d rule 7) -- until the firewall's
  owner takes it into its own crate (M21.19), where both read it.

## Amendment (2026-12-28): the libraries left

The owner's decision of 2026-12-27 (D-20261227-1953) took `netlink-packet-core`
and `netlink-packet-sock-diag` out of atomos, and `netlink-packet-route` with
them (D-20261226-2153): netlink's header and the route family's messages are
`atomos-netlink`'s own since roadmap M3.332 (ownnetlink), as decision 0312's
amendment of the same day says. What this record says of those crates is
history.
