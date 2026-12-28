# 0312 -- Netlink framed and read once: `atomos-netlink`

**Date:** 2026-12-23 · **Status:** accepted 2026-12-25 (the coordinator, on the
review of M0.129: built, a detail of the implementation); before: proposed 2026-12-23 by the netlinkonce
block (architecture review r4, R4-7; review r25, R25-4), for the
coordinator's review · **Paragraphs:** §4, §5, §5d rules 11 and 17, §7 ·
**Cites:** [0121](0121-the-network-manager-speaks-route-netlink-itself.md),
[0125](0125-atomos-syscall.md), [0092](0092-ip-reputation-and-country-narrowing.md)

## Context

Decision 0121 gave the Network Manager `netlink-packet-route` and
`netlink-packet-core` for route netlink, and named hand framing "as
`atomos-dyndns` does" the rejected alternative. On develop (0442d3ba5) four
more readers still framed netlink by hand, each under rules of its own:

| reader | sequence checked | `NLMSG_DONE` carrying `-errno` | `NLM_F_DUMP_INTR` | a code no errno is |
|---|---|---|---|---|
| Network Manager, `netlink/mod.rs` | yes | refused | dump read again, 8 times at most | a positive end read as the end; a positive error refused with a negative "errno"; `i32::MIN` refused as `i32::MAX` |
| `atomos-dyndns`, `address.rs` | no | **read as the end** | not read | any error a refusal, no errno kept |
| `atomos-feeds`, `conntrack.rs` | no | **read as the end** | not read | an error outside `-4095..=0` refused as no errno |
| `atomos-testkit`, `sockets.rs` | yes | refused | not read | refused, its negation saturated |
| `atomos-testkit`, `held.rs` | yes | -- | -- | refused, its negation saturated |

Two of them took a dump the kernel ended early -- out of memory, a
filter that failed -- for the whole list: dyndns read an interface as
having no address, feeds forgot fewer connections than its sets hold.
None but the Network Manager read again a dump the kernel changed under
it. nf_tables (M5.45, M21.19), generic netlink (M21.2's remainder, M21.10)
and the command that shows the kernel's network (`lsnetwork`) are planned
on top; each would have added a sixth rule set. And the route family's
typed reading -- links, addresses, routes, rules -- lived inside the
Network Manager's crate, where neither `lsnetwork` nor the claims runner
can reach it without the program.

Decision 0121 (lines 108-110) says each further netlink family's crate is
a decision of its own: this is that record for `netlink-packet-sock-diag`,
and for the framing all families share.

## Decision

1. **One leaf, `atomos-netlink`, sans input and output.** It frames a
   request (`Requests::framed`: the header, the next sequence number --
   never nought, the number of the kernel's announcements --,
   `NLM_F_REQUEST` and the flags asked, any payload that is
   `NetlinkSerializable`) and reads the kernel's answer to it
   (`Answer::read`, generic over any `NetlinkDeserializable`): the
   messages of its sequence handed on in order, those of another passed
   over unread; an acknowledgement; a refusal with its errno, whether an
   error message's or a dump's end's; the end of a dump; and whether the
   kernel changed what it dumped (`NLM_F_DUMP_INTR`). `redumped` asks a
   changed dump again, eight times at most, told so by the answer it was
   read by -- handed back itself, not a flag taken from it.
   It is the Network Manager's
   reader of 0121, made generic and given its request builder; every
   caller keeps its own socket and its own way of waiting, over
   `atomos-syscall` (0125): the manager polls, dyndns waits through a
   frozen unit's signal, the harness reads without waiting.
2. **One rule set, the strictest of the five.** An answer is read whole or
   refused: a datagram that is no netlink message, a message of the
   answer its family's reader cannot read, and a code outside
   `-MAX_ERRNO..=-1` (`include/linux/err.h`) are `Undecodable` -- the
   feeds' rule, which the manager's reading as a refusal of `i32::MAX`
   gave way to; a dump's end carrying an errno is a refusal; an
   interrupted dump is asked again.
3. **The route family's objects are the leaf's** (`atomos_netlink::route`):
   the links, addresses, routes and rules the Network Manager compares
   with its plan, moved out of its crate, and neighbours, read for the
   readers to come. They are said in the network plan's prefixes and
   families (the leaf depends on `atomos-network-plan`, itself a leaf), so
   that what the kernel has and what the plan wants are compared in one
   vocabulary. What a reader needs beyond what is read today is added
   there, never beside it. **The leaf gives the kernel's facts whole, and
   each reader chooses among them** (the coordinator's ruling on the
   review, 2026-12-23): every routing rule of an IP family is read, either
   with every selector it has where it asks a table by a whole mark at
   most (`ObservedRule::Marked`, the kind the Network Manager writes; a
   whole mask the kernel says without a mark is mark 0, as
   `fib_nl_fill_rule` writes it) or
   said to select by more (`ObservedRule::Wider`: addresses, interfaces,
   ports, a partial or inverted mark, an attribute the reader does not
   know, or an action other than a table), never left out; which rules
   are the Network Manager's to compare is its reconciler's filter. A
   property holds it: every rule message is one or the other, with the
   family, priority and maker it says.
4. **The sockets' diagnostics: `netlink-packet-sock-diag` 0.5.0** (MIT, the
   rust-netlink project's, 2026-08-24; 2,999 lines, no `unsafe`), for the
   test harness's two lookups -- the dump of a port's sockets and the
   exact lookup of a connection, now one module and one request builder
   (roadmap M0.152) -- and later `lsnetwork`'s sockets (§4, every new
   direct dependency):
   - *What it does:* writes `inet_diag_req_v2` and reads `inet_diag_msg`
     with its attributes (and the Unix family's), as
     `NetlinkSerializable`/`NetlinkDeserializable` payloads the leaf frames
     and reads.
   - *Why this one:* the one maintained crate of the family, kept by the
     rust-netlink project beside `netlink-packet-core` and
     `netlink-packet-route` (decision 0121), released since 2020-09-28;
     measured on crates.io on 2026-12-23: 1,542,018 downloads, 540,593 in
     the last 90 days, 11 crates depending on it (`netstat2` among them).
     Measured against the workspace's lock: its dependencies --
     `bitflags`, `libc`, `netlink-packet-core`, `smallvec`, `zerocopy` --
     are all there already; it adds itself alone.
   - *The alternative:* the harness's own reader, as it was: two of them,
     about 220 lines of hand framing and parsing in `sockets.rs` and
     `held.rs` at 0442d3ba5, under two rule sets.
   - *What dropping it would cost:* a reader of our own of
     `inet_diag_req_v2`, `inet_diag_msg` and the one attribute read
     (`INET_DIAG_SKV6ONLY`), about 120 lines as a payload of the leaf,
     with its fuzz target `read_socket_diagnostics` kept; no caller
     outside `atomos-testkit` changes, as the crate's types end at its
     `sockets` module.
   - *Amended 2026-12-29* (train foldtrainmends14, laying block
     doubledebts; the owner's release of the foreign crates on 2026-12-27,
     D-20261227-1953, and his rule on doubles, D-20261226-2249): the crate
     left. See the amendment of 2026-12-29 below.
5. **The connection tracker's messages stay atomos's** (`atomos-feeds`,
   `conntrack::Asked` and `Reply`), their attributes walked by
   `netlink-packet-core`'s `NlasIterator`. `netlink-packet-netfilter`
   0.4.0 (2026-08-22, 7,384 lines, no `unsafe`) reads conntrack and
   nf_tables, but measured against the lock it adds five crates --
   itself, `derive_more` 0.99.20 (a procedural macro of a superseded
   major), `convert_case` 0.4, `rustc_version` 0.4 and `semver` -- for a
   reader of four attributes; and an entry is deleted by naming it with
   the kernel's own bytes, which a reader that parses the tuple into types
   and writes it again gives back only as far as it knows every
   protocol's fields. Its nf_tables half is 40-firewallowner's to weigh
   (M21.19), against this record.

   *Amended (2026-12-25):* the messages moved from `atomos-feeds` into
   the leaf, `atomos_netlink::conntrack`, when a second reader came: the
   Network Manager reads the tracker's entries every minute for a line's
   quiet time (M21.33), and two readers of one dump would be two rule
   sets. An entry is read for its number, status, protocol, TCP state,
   counters and start beside its ends (REQ-NETLINK-29), a reader of nine
   attributes, which still weighs `netlink-packet-netfilter`'s five crates
   as above; `atomos-feeds` keeps which entries it deletes and its socket.
6. **dyndns reads its addresses through the leaf**, over
   `netlink-packet-route` (M21.22 removes the code once the switch,
   M21.27, carries the address of a way out; until then this is the one
   path, not a second).

## Alternatives

- **The framing in each crate, a helper copied**: what was there, five
  rule sets, two of them wrong on a dump ended early.
- **A blocking socket in the leaf**, over `atomos-syscall`: the waiting
  differs per caller (a poll beside other descriptors, a timeout no
  signal ends, no wait at all), and a leaf that makes system calls is no
  longer one every reader -- the fuzz targets among them -- reaches
  without them.
- **`netlink-packet-netfilter` for conntrack now**: point 5.
- **The leaf's objects in the kernel's own words** -- a bond's every mode,
  every selector of every rule: the right shape for `lsnetwork`, which
  will widen them. Today a bond's or a macvlan link's mode the plan has no
  word for reads as unsaid, and a rule that selects by more than a whole
  mark is said as such without its further selectors; both are widened
  with their first reader. A rule left out of the leaf's reading, as the
  Network Manager's comparison had it before the review, was ruled out:
  a reader of the kernel would not see it at all.

## Consequences

- The Network Manager, dyndns, the feeds' settle and the harness read
  netlink by one reader, held by its unit tests, properties (frames
  written read back in order, foreign sequences passed over; any bytes
  read or refused) and the fuzz targets `read_route_netlink`,
  `read_conntrack_dump`, `read_socket_diagnostics` and, new,
  `read_interface_addresses`, each fed through it.
- dyndns refuses a dump the kernel ended with an errno instead of reading
  the interface as without address, and asks again one the kernel changed
  under it; the feeds' settle does both, and refuses a dump whose entry's
  attributes overrun its message rather than skipping the entry.
- The leaf's public items name `netlink-packet-core`'s and
  `netlink-packet-route`'s types (the two payload traits, the route
  family's message and each kind of it `route` reads, a neighbour's
  state); each is re-exported once, at the leaf's root, with why (§5d
  rule 11), so that a caller names the very types the leaf was built
  against. A caller still depends on those crates for what it builds its
  requests of -- attributes, flags, headers --, as a caller of
  `atomos-clocks-model` does on `jiff`.
- Every crate whose tests link the harness now links the network plan, and
  with it `serde_json`, through the harness's `atomos-netlink`: a
  comparison left to inference among `PartialEq` impls -- a vector against
  `[]` -- became ambiguous in four test files of the compositor and the
  desktop kit, now typed. A framing leaf free of the plan, the route
  objects a crate beside it, would have avoided that edge; the review's
  word (R25-4) was one leaf, and the edge costs no program anything.
- nf_tables (40-firewallowner), generic netlink (46-netlinkfamilies,
  08-netwaysout), `lsnetwork` (46-lsnetwork) and the claims runner
  (03-claimsrunner) build on this layer and its objects; a family crate
  they add is a decision of its own, citing 0121 and this one.

**Amended 2026-12-24 (block conflictoracle, roadmap M3.170):** the sockets'
diagnostics are read whole by one module of the leaf,
`atomos_netlink::diagnostics`: a dump of every socket of a network
namespace a socket can claim an address or a name in -- TCP, UDP and raw of
both of the internet's families, Unix and packet sockets -- and each socket
as the kernel says it (REQ-NETLINK-10). The test harness's two lookups
(§4) read each socket through it, and so does the test daemon's inventory of
a booted machine's sockets (roadmap M3.170), which a
program in the image runs and the harness may not be a dependency of. The
packet family (`packet_diag`, linux/packet_diag.h), which
`netlink-packet-sock-diag` does not read, is read by the leaf's own type,
as the leaf's rule lets a family no maintained crate has be its reader's;
`INET_DIAG_CGROUP_ID` and `UNIX_DIAG_UID`, which the crate hands on as
attributes it does not know, are read from them. No crate is added.

**Amended 2026-12-29 (train foldtrainmends14, laying block doubledebts;
D-20261227-1953, D-20261226-2249; roadmap M3.328):** `netlink-packet-sock-diag`
left both locks. `atomos_netlink::diagnostics` reads and writes every
family's message itself, as it read the packet family's already:
`inet_diag_req_v2` and `inet_diag_msg` (`linux/inet_diag.h`) with the
attributes `INET_DIAG_SKV6ONLY` and `INET_DIAG_CGROUP_ID`, `unix_diag_req`
and `unix_diag_msg` (`linux/unix_diag.h`) with `UNIX_DIAG_NAME`,
`UNIX_DIAG_PEER` and `UNIX_DIAG_UID`, their attributes read by the leaf's
one reader of attributes and written in place, as a message that cannot
fail is written; an internet socket's two ends are of one family by their
type, so no request names ends the kernel would read in another. An attribute read here in a size its
type does not have now refuses the answer, as every family's of the leaf
does, where the crate's attributes it did not know -- the control group's,
the Unix user's -- were passed over. The harness's `sockets`, the test
daemon's inventory and the fuzz target `read_socket_diagnostics` read
through it unchanged. Doubledebts' own narrower reader (`sock_diag`, the
internet's family alone) was not laid: one reader of the family stands.

## Amendment (2026-12-28): netlink's messages are atomos's own

The owner released `netlink-packet-core` and `netlink-packet-sock-diag`
(2026-12-27 19:53, D-20261227-1953: of netlink-packet-sock-diag and the
other test libraries, "all of that can go, we do all of it ourselves"), and
with them
`netlink-packet-route`, which stands on the first, since each core
technology is atomos's once (D-20261226-2153). So point 4 and what this
record says of the libraries are replaced (roadmap M3.332, ownnetlink):

- `atomos-netlink` frames netlink's header and its control messages itself
  (`Payload`, `Readable`, `frame`, `messages`): the trait pair the leaf's
  callers named from `netlink-packet-core` is its own. A request is
  written whole into one buffer (`Buffer`) that wipes what it leaves as it
  grows and when it goes, so that a WireGuard key a request carries stays
  in no memory freed (decision 0156).
- The route family's messages are `atomos_netlink::route`'s: each kind's
  fixed header as `linux/rtnetlink.h`, `linux/if_link.h` and
  `linux/fib_rules.h` lay it out, and its attributes kept as the kernel
  wrote them. An attribute no reader knows is kept, never an error; the
  ones the readers take are read whole or refuse the message, so that an
  answer is still read whole or refused (REQ-NETLINK-4).
- The sockets' diagnostics stay `atomos_netlink::diagnostics`'s as the
  amendment of 2026-12-29 above lays them out -- the module's own requests
  and the kernel's word of a socket of each family --, now framed and read
  by the leaf's own traits (`Payload`, `Readable`) in place of
  `netlink-packet-core`'s. A second reader of the family this amendment
  brought was not laid (the coordinator, 2026-12-30): one reader of it
  stands.
- The connection tracker's messages (`atomos_netlink::conntrack`) are
  walked by the leaf's one reader of attributes.
- Each number is held to the kernel's headers by the tests (`linux-raw-sys`,
  `libc`), and the readers to iproute2's `ip -json`, `bridge -json` and `ss`
  of a namespace of the test's own (the oracle groups of `ci/oracles.tsv`).
- The three crates leave both locks and are refused by `ci/owners.tsv`;
  the format table's netlink debts (M0.317) are paid, and M3.273, the
  libraries' next release, is dropped.

Decision 0121's point 2 and decision 0360's table, which weighed the same
libraries, are replaced alike: no family atomos speaks is read by a
foreign crate.
