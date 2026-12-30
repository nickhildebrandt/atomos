# 0121 -- The Network Manager speaks route netlink itself, over rustix

**Date:** 2026-12-20 · **Status:** superseded in part; accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed (roadmap M21.1 to M21.3, within
the owner's decisions A-1 to A-10 of 2026-12-18; numbered from 0121 for QA
to renumber); superseded in part by 0125 · **Paragraphs:** §3, §4, §5, §14 ·
atomos-coordination `research/atomos-network-manager.md` sections 4.5 to
4.13 and 11.1 · **Superseded in part by:** [0125](0125-atomos-syscall.md)

## Context

The atomos Network Manager replaces NetworkManager on every image (A-1,
permanently). Its foundation is three rows of the roadmap: a typed network
plan in place of NetworkManager's keyfiles (M21.1), a layer that reads and
writes the kernel's links, addresses, routes and rules (M21.2), and the
reconciler that drives the kernel towards the plan (M21.3).

The research names `netlink-sys` for the socket and `netlink-packet-route`
for the messages. Two crates of the workspace already speak netlink by
hand on rustix -- `atomos-dyndns` its addresses, `atomos-feeds` the
connection tracker -- and the owner's decision A-2 gathers every system
call of atomos's in one place, `atomos-syscall` (roadmap M4.77), an adopted
and trimmed rustix.

## Decision

1. **Two crates.** `atomos-network-plan` is a leaf: the plan's entity
   types, its one reader (`read`, which holds a plan together and refuses
   one that does not, naming what) and its writer (`Plan::json`). The
   writer of the settings (`atomos-settings`, `plan`), the Network Manager,
   the fuzz target `read_plan` and later the configuration's schema share
   it, so that no two definitions of a link drift apart.
   `atomos-network-manager` is the program -- the netlink layer, the model
   of what the kernel has, the intended state, the reconciler and the
   service -- and depends on the plan, `atomos-journal` and
   `atomos-version`.
2. **The messages are `atomos-netlink`'s own** (amended in place
   2026-12-30: the amendment of 2026-12-28 below). Before, they were
   `netlink-packet-route` 0.34's, with `netlink-packet-core` 0.9 (MIT; `forbid(unsafe_code)`-clean callers,
   no `unsafe` of theirs on our path; of their own dependencies `bitflags`,
   `libc` and `log` are in the lock already, and `zerocopy` with
   `zerocopy-derive` comes back with them, after the trim of 2026-12-20 took
   it out with `jsonschema`'s `ahash`). Writing rtnetlink's
   some three hundred attributes by hand, as `atomos-dyndns` does its four,
   would be a second implementation of a protocol whose correctness is all
   in the details; the crate is the one the Rust ecosystem uses (rtnetlink,
   the `ip` of youki, netavark).
3. **The socket is rustix's, not `netlink-sys`'s.** A-2 puts every system
   call in one crate; `netlink-sys` would be a second layer of system calls
   beside it, with `unsafe` of its own. What rustix has no call for yet --
   extended acknowledgements (`NETLINK_EXT_ACK`), strict dumps, membership
   of a multicast group above 32 -- comes with `atomos-syscall`; until then
   a refusal says its errno alone, and the groups the reconciler hears are
   all below 32.
   **Since [decision 0125](0125-atomos-syscall.md)** (2026-12-20) the
   socket is `atomos-syscall`'s, rustix adopted there: a netlink socket of
   `NETLINK_ROUTE` that waits or does not (`net::netlink::socket`), its
   address, `poll`, a receive peeked and cut (`MSG_PEEK`, `MSG_TRUNC`) and
   `SO_RCVBUF`, each held to the kernel by that crate's tests.
4. **Ownership is the kernel's to say.** Every route, rule and address the
   reconciler adds carries protocol number **167**, which neither the
   kernel's `rtnetlink.h` nor iproute2's `rt_protos` assigns (`rtm_protocol`,
   `FRA_PROTOCOL`, `IFA_PROTO`, the last since Linux 6.3); only what carries
   it is ever taken away (O6), and only after the first pass that found the
   plan whole (Cilium's startup hazard).
5. **A wired card is a driver's device -- and, on a machine that runs in a
   container (`/run/systemd/container`), one end of a virtual wire pair**
   (`veth`), the card its host made for it. Outside a container a `veth`
   under a card's name is a conflict, not a card; the namespace tests run
   as a container and hold the reconciler to the real kernel with them.
6. **Writes that leave nothing half-done** (the review of 2026-12-20): a
   route of atomos's own whose router, link or type changed is replaced in
   one write (`NLM_F_REPLACE`), never taken away and added, so that a way
   out is never without its default route; a route is taken away by its
   type and protocol, of any scope, and a delete answered "not there" is
   looked for again -- one the kernel still lists is a refusal; the plan's
   IPv6 addresses are added without duplicate address detection
   (`IFA_F_NODAD`, RFC 4862 section 5.4), as the authority of their
   network, and an address the kernel marks as failed is a conflict; every
   link of the plan is told to promote a subnet's next IPv4 address when
   its primary goes (`promote_secondaries` through `IFLA_INET_CONF` of
   `RTM_SETLINK`, no sysctl file). **Amended 2026-12-25** (M0.129 fix round
   1, the review's pair 19): the plan's IPv6 addresses added without
   duplicate address detection (the builder's foundation, 2026-12-20, "the
   owner may overturn any of it", Q-522) are superseded by Q-570 (the
   owner's voice, 2026-12-15 ~20:35: IPv4 only, inside and outside; Q-330's
   IPv6 code removed), an owner's decision over a lane's. With IPv4 alone,
   the Network Manager's IPv6 address path is dead code under §5c and goes
   with roadmap M21.2's next round.
7. **`Supervisor` and `Systemd` move from `atomos-ingress` to
   `atomos_journal::notify`**, where `notify` already was: the Network
   Manager is the second service told `READY=1` and `WATCHDOG=1`, and one
   implementation serves both.

## Alternatives

- **`netlink-sys` for the socket**, as the research named it: a second
  layer of system calls beside rustix, against A-2, for nothing rustix does
  not do already but the three options above, which `atomos-syscall` adds.
- **Every message by hand**, as `atomos-dyndns` does its addresses: four
  attributes are a page; links, bonds, VLANs, bridges, macvlan, routes and
  rules of both families are the crate again, unreviewed.
- **The `rtnetlink` crate**: asynchronous, on tokio, against §14.
- **One crate**: the plan's types in the program would make atomos-settings,
  which writes the plan at build time, depend on a program that speaks to
  the kernel.

## Consequences

- A kernel answer the crate cannot read is a refusal of the whole dump
  (`Undecodable`), never a guess, and the service counts and says each one
  at `err`; the fuzz target `read_route_netlink`, whose seeds a unit test
  reads, and the namespace tests hold the reading.
- A converged service makes no pass for its watchdog: the watchdog's time
  passing tells systemd it is alive, and only an announcement or a retry
  makes the kernel read again.
- The program links the C library and `libgcc_s` alone (decision 0039).
- `netlink-packet-generic` (WireGuard's, ethtool's and nl80211's families),
  qdisc and the nf_tables read of O3 come with the rows that need them
  (M21.6 on); each is a decision of its own if it adds a crate.

## Amendment (2026-12-28): the libraries left

The owner's decision of 2026-12-27 (D-20261227-1953) took `netlink-packet-core`
and `netlink-packet-sock-diag` out of atomos, and `netlink-packet-route` with
them (D-20261226-2153): netlink's header and the route family's messages are
`atomos-netlink`'s own since roadmap M3.332 (ownnetlink), as decision 0312's
amendment of the same day says. What this record says of those crates is
history.

The owner had kept both crates without a last day on 2026-12-29 (Q-725,
D-20261229-1348-7) while `atomos-netlink` still read through them. With its
own messages laid (the coordinator, 2026-12-30), they left both locks, and
their rows of `ci/dependencies.tsv` with them: the grant is spent. Before
they left, both readers and writers were held to each other over a
namespace's answers and by property ([measurement
0551](../measurements/0551-own-netlink-messages-against-the-crates.md)): every object read
alike, the writers apart by `NLA_F_NESTED` alone.
