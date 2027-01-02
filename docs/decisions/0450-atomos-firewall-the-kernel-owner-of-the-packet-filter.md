# 0450 -- `atomos-firewall`, the kernel owner of the packet filter

**Date:** 2026-12-30 · **Status:** proposed 2026-12-30 by the
firewallowner block (roadmap M21.19), for the coordinator's review; it
records the owner's A-9 of 2026-12-18, which had no record ·
**Amends:**
[0360](0360-generic-netlink-ethtool-nl80211-and-nf-tables-read-by-atomos-netlink.md)
(point 5: nf_tables' sets and elements read and written, its tables
written owned and persistent, not its tables alone read) ·
**Paragraphs:** §4, §5d rule 4, §7 · **Cites:**
[0092](0092-ip-reputation-and-country-narrowing.md),
[0136](0136-varlink-synchronous-for-the-network-manager-s-model.md),
[0309](0309-the-ruleset-proved-from-its-text.md),
[0312](0312-one-netlink-framing-atomos-netlink.md)

**Amended 2027-01-01 (block baseruleset, roadmap M21.57; the coordinator's
ruling of 2027-01-01 on the block's review, decision 7):** point 5's "only
the rules that differ replaced" stays the aim; until it is built, the unit
of change of the owner's load is the **chain**. A chain whose rules differ
in any one has every rule deleted and its rules placed again, and where a
set, a named object or a chain is made again -- its declaration changed --
every chain's rules are, since a rule may refer to it and the kernel takes
nothing away under a rule. The swap stays one transaction of nf_tables,
atomic to every packet. **What it resets:** what each remade rule held --
its anonymous counters, its anonymous limits' buckets (the logged drops'
limit, R25-6, among them). **What it
keeps:** the sets' elements where their declaration is the same -- each
client's `ct count` and rate held in its element among them --, the named
objects and the chains whose declaration is the same, the connection
tracker's entries. **Why:** nft itself remakes a chain whole, and a rule
replaced in place costs the same counters; replacing single rules is work
of its own. **What replacing single rules by handle takes:** the held
rules of a chain compared with the value's in order (their expressions as
the kernel reads them back, which the drift's comparison already does per
chain); a rule that differs deleted by its handle, a new one added after a
kept neighbour's handle (`NFTA_RULE_POSITION`) or after a rule added in the
same transaction (`NFTA_RULE_POSITION_ID`); and for a set or an object
made again, only the rules whose expressions name it deleted before it and
added again after it, in the same transaction. The manual says the same
([firewall](../modules/firewall.md#pitfalls)).

## Context

The kernel's packet filter of a machine has several writers on develop
(0c4c1d0d9db): `nftables.service` loads the image's ruleset with `nft -f`
and empties every table at its stop (`flush ruleset`); the feeds' loader
runs its own `nft -f` to fill the threat and country sets (0092); the
connection tracker's settle deletes entries; and a cluster's node and
kube-proxy add their own. Any process with `CAP_NET_ADMIN` -- root's `nft`
among them -- may change or empty the tables atomos's protections stand on,
and nothing would say so.

The owner decided on 2026-12-18 (A-9, (a)): the firewall's tables belong to
`atomos-firewall` alone, enforced by the kernel, against root and `nft` too;
atomos's own tools in place of `nft`.

Linux gives a table an owner: `NFT_TABLE_F_OWNER` (Linux 5.12) binds a table
to the netlink socket that declares it, and `nft_table_lookup` refuses every
change of it from another socket with `EPERM`, while any socket with the
privilege still reads it. `NFT_TABLE_F_PERSIST` (Linux 6.9) keeps an owned
table when its socket closes, orphaned, until a socket declares it owned
again and so adopts it with its chains, sets and elements
(`nf_tables_updtable`). Every image runs Linux 6.12.

## Decision

1. **One owner.** `atomos-firewall` declares the table of atomos owned and
   persistent on its one netlink socket. While that socket is open no other
   process changes it; a restarted owner adopts it with every element, so a
   restart opens no window in which a listed address passes or a set is
   empty. It opens another: while the table is orphaned the kernel guards
   it no more -- any socket with `CAP_NET_ADMIN` in the namespace may
   change it or adopt it first, and `nft flush ruleset` deletes it, as it
   spares only owned tables (`nft_flush`). The owner's start refuses a
   table another socket adopted, naming its port; the socket kept in the
   file-descriptor store across a restart closes the window (M21.59).
   Today's shared table cannot be adopted -- the kernel gives no owner to a
   table that was declared without one (`nf_tables_updtable`,
   `EOPNOTSUPP`) --, so the first load replaces it (M21.57).
2. **One transaction a change.** Every change -- the table taken with its
   sets, a request's elements -- is one batch of `nf_tables`, which the
   kernel commits whole or not at all (`nfnetlink_rcv_batch`), written by
   `atomos-netlink` (decisions 0312, 0360: the one netlink library, in which
   nf_tables' tables, sets and elements are read and written, never beside
   it). Elements beyond one attribute's length go in several messages of the
   same batch.
3. **Read back, never echoed.** A change is answered held only where the
   kernel's dump, asked after the commit, holds it; the table is taken only
   where the dump says it is owned by the owner's port, persistent, and
   holds every declared set as declared and no other.
4. **Sets asked of the owner, by the build's writers.** A program that
   needs a set's membership changed -- the link agent's `attested` and
   `steer` (0291 as amended), a cluster node's pods -- asks the owner over
   Varlink (`de.ts13.atomos.Firewall`, `Change`; 0136's protocol), never
   writes the kernel itself. The build declares each set with the users
   whose programs may ask for it; the owner admits a request only for a
   declared set, from a user among its writers as the kernel says the caller
   at the connection, and only with texts that are values of the set's key.
   A set with writers is neither `dynamic` (a rule would add behind the
   owner's read-back), `constant` nor of ranges (the feeds' sets, filled
   whole), and root is no set's writer: root asks through the typed
   emergency requests the row names.
5. **What else M21.19 brings, on these parts.** The base ruleset loaded by
   the owner from the typed value the firewall module builds (the
   coordinator's re-decision of 0309's "one reading", archreview-r39
   R39-8), the sets kept and only the rules that differ replaced, in one
   transaction (the coordinator's ruling of 2026-12-24 20:44); the feeds'
   loader and the connection tracker's settle absorbed (0092); the
   counters as an `io.systemd.Metrics` provider (0324); the socket kept in
   the file-descriptor store; drift reports; a read-only listing in place of
   `nft`. Each is the roadmap's, built on items 1 to 4.

## Alternatives considered

- **Tables loaded by `nft -f` and guarded by a check.** A check that reads
  the tables and warns finds a change after the fact; root's `nft flush
  ruleset` still empties them between two checks. The kernel's ownership
  refuses the change itself.
- **An owned table that is not persistent.** It goes when its socket
  closes: a crash or a restart of the owner would empty the machine's
  protections until the next start loaded them. Persistent, it stays
  orphaned and is adopted; the orphan's window is shorter than an
  emptied table's and closed by the stored socket.
- **Callers that write their sets themselves.** Each would need
  `CAP_NET_ADMIN`, which is the privilege to change every table, and the
  table could not be owned by one socket. A request names one set and its
  elements and is judged by one process.

## Consequences

- Every program that changed the kernel's rules moves onto the owner: the
  image's `nftables.service` and `/etc/nftables.conf` go when the owner
  loads the base ruleset (M21.19, makeshift A51), and with them the last
  `nft` of the image (the recipes of nftables, libnftnl and libmnl).
- Tests of the kernel's ownership run in a network namespace of the test's
  own on a build machine (`atomos-netlink`'s `tests/owned.rs`,
  `atomos-firewall`'s `tests/owner.rs`).
- A process that holds `CAP_NET_ADMIN` can still create a table of its own,
  which the owner does not see; the owner's drift report reads every table
  and names one it did not declare, once it lists the whole namespace
  (M21.19's drift reports).
