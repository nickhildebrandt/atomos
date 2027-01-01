# 0081 -- The site switch by majority, and the restore key held in parts

**Date:** 2026-12-14 · **Status:** amended; accepted 2026-12-14, by the
owner's voice (Q-440), on Q-361 of 2026-12-12; amended 2026-12-25, 2026-12-26, 2026-12-28 and 2026-12-30 (below);
not built (roadmap M5.30) · **Amends:** Q-361 and
[0058](0058-the-backup-role.md) (who may open a failed site's backups) ·
**Research:** atomos-coordination `research/cluster-secrets.md` §4.10,
§4.14, §7 question 3; `research/replication-review.md` §2.4.3 ·
**Paragraphs:** §12, §14 · **Amended by:**
[0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md)
(2026-12-25: Ceph struck, D-20261218-1800; two servers at one site,
D-20261222-2056-5, item 6.3 (a)); Q-610 (2026-12-20: a small third site
an ordinary site);
[0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
(2026-12-28: the switch by itself where a majority remains, by one
person's declaration where none does; the restore material opened by the
backup key); D-20261227-1930 (the owner, 2026-12-27: where a majority of
the sites remains the system heals itself, amended by D-20261227-2253 for
applications with data of their own); D-20261227-1912-9 (2026-12-30: a
lost site's data opened by the administrators alone, as with backups; the
restore key in parts struck); D-20261229-2152-7 (2026-12-31: the sites'
agreement group, below)

> **Amended 2026-12-31** (roadmap M5.30, the lane sitesgroup;
> D-20261229-2152-7, the form (B): a stand-alone etcd group;
> D-20261230-1927-15 as amended 21:50; D-20261231-0500-3). **The sites'
> agreement group:** one etcd group per project that has a management
> plane, one voting member per site, never part of a k3s
> (`atomos_config::project::sitesgroup`, `atomos_modules::sitesgroup`, a
> step of the `k3s` module's,
> `atomos-node sites-member`). Its member is on the site's router -- of a
> pair, the first member, its partner the learner -- else on the machine
> that holds the site's plane, else on the site's cluster's server or
> machine the plane's order ranks first; its data on that machine's own
> pool (the state place `atomos-sites-member`). A learner stands beside
> the member wherever the site has a second router or server, and becomes
> the member only by voter-set changes: planned, promoted then the member
> removed; unplanned with three or more sites, the member removed then the
> learner promoted; unplanned with one or two sites, never directly --
> handed to the founding anew. A voter-set change is proposed only once
> every member applied what the leader committed before it
> (etcd-io/raft#558), and only by the proposer that holds the group's
> claim -- a key swapped in by one compare-and-swap, holding the member
> list it was claimed over, under a lease of a minute -- so that two
> members proposing at once make one change, in the one place that
> proposes them (`atomos_etcd::voters::proposed`); a member's seat, joined
> as a learner, is promoted by a unit of its own once etcd is ready. The
> group is founded by one call that names the machine it starts on and
> its voter set, made on that machine and refused where any other seat
> answers as a member of a group, with a leader or waiting for its
> majority, or is not asked for another reason than being out of reach.
> The member's state is held at every start of its machine to an NV
> counter of its own (`NvIndex::MemberAnchor`, [decision 0094](0094-one-state-model.md) as
> amended 2026-12-31) through the one holder of every anchor
> (`atomos_tpm::anchor::Anchor`), raised once a boot after its record is
> durable: a member whose record is behind its counter -- its state taken
> back from before an earlier start of its machine -- does not start.
> The counter counts starts, not the state: a state taken back to a copy
> made after this boot's raise, or lost while etcd starts again within a
> boot (which runs no anchor), is not caught by it. So the member's place
> is kept out of every restore path -- a place of the machine's own state,
> never sent to a backup hub and so never restored
> (`Config::backed_up`, the coordinator's K7 (a)) -- and binding the
> counter to the state's content (roadmap M4.78) closes the rest (the
> coordinator's ruling 1 on the review of sitesgroup, decision 2 (a),
> 2026-12-31). That counter is this part's; by the coordinator's ruling
> of 2026-12-31 12:00 (simpler-r55 T1 (b4)) the member's anchor becomes a
> line of the machine's one TPM list (roadmap M4.78's, 04-poolsgeneration),
> written by the keyring alone and laid by the block that issues the
> members' certificates (48-sitescertificates), which replaces it. A
> member waiting for its majority says so in the record its start lays
> for `atomos status`. Its peers
> and clients are held to the sites' authorities at TLS 1.3, with the
> peers' revocation list; its timings follow the round trip between the
> sites. A project without a plane has no group. The group is a
> stand-alone group of atomos's own records: not a k3s cluster, and not a
> witness. It holds a closed list: the
> register's acts, its voter set, the store writers' records (one per
> writer group, one heartbeat per site) and the claim records -- nothing
> of a person's, and never the configuration's history. Rules 1 to 3 (a write answered at a majority's
> cosignatures, the override at the survivor that applied most, exchange
> and forwarding) are the certified log's and the site declaration's;
> rule 4 is the group's own.

> **Amended 2026-12-28** by
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
> (the owner, D-20261227-1930, -1930-2, -1930-3, -1912, -1912-9 and
> -2253). **The switch:** where a majority of the sites remains, the
> standing moves to it by itself, and with it the writers of the global
> records, every workload without data of its own and every workload of
> the project whose data are in atomos's PostgreSQL or S3; a workload on a
> volume, or on a key-value store that keeps its keys without copies of
> its own, starts there from its copy only by one person's act, who sees
> the copy's age and the loss first (D-20261227-2253). Where no
> majority remains, one person with `full` declares the gone sites out of
> service, countersigned by every remaining site's acceptor that has heard
> none of them for the standing's bound -- no second administrator
> (D-20261227-1912). D-20261226-1658-2, quoted in the note of 2026-12-25
> below, is replaced by D-20261227-1930 where a majority remains and stands
> where none does (the coordinator's reading, D-20261227-2119-2). **The
> cut-off site** no longer stops its own services:
> it writes nothing that touches other sites and runs and writes what it
> alone owns, with a warning (D-20261227-1930-2); only the project's
> workloads stop writing there, before the majority may start them, and
> only with three or more sites: with two sites there is no majority
> without the other site, so nothing is taken over by itself across sites, the
> site that holds a workload's writer runs it on through a cut, and the
> other site starts it only after a person's declaration (D-20261227-2253;
> the coordinator's ruling of 2026-12-29, R7-1).
> **The restore material** is opened by the project's backup key (Q-397),
> by one person with `full`, as with backups (D-20261227-1912-9: "Also nur
> die Administratoren wie bei Sicherungen"): the Decision's (b), its
> threshold and the Consequences' note on how to split the key no longer
> hold, and nothing of a site's key is held by the other sites.

> **Amended 2026-12-25** (roadmap M5.121; the owner's addendum to the
> replication review of 2026-12-20, Q-610, D-20261225-0425, decisions
> [0127](0127-volumes-replicated-by-atomos.md) and
> [0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md)).
> Only what is decided is written here.
> - **Ceph is gone** (the owner, 2026-12-18, confirmed by voice
>   2026-12-20): the alternative "a k3s or Ceph cluster stretched over
>   sites" below stands for k3s alone; Ceph's stretch mode describes
>   nothing atomos has.
> - **Confirmed 2026-12-25: "Every site gets a k3s of its own; none is
>   stretched over the sites"** (the owner, D-20261225-0425), as Q-361
>   settled and the Decision below says.
> - **A small third site is an ordinary site**: one whose images atomos
>   builds, never a witness or a role that only votes
>   ([Q-610](../QUESTIONS.md#settled), the owner, 2026-12-20).
> - **Two servers at one site are two single-server clusters**, never one
>   k3s cluster of two servers, whose etcd has no quorum once one is lost
>   (the coordinator, 2026-12-22, D-20261222-2056-5, item 6.3 (a),
>   following Q-580 and the owner's F10; decision 0376). The study
>   siteconcept2 (2026-12-25) reads this item against D-20261225-0425;
>   whether the two conflict is the coordinator's to rule on or to put to
>   the owner.
> - **What the grant's lease is, and what a cut-off site does, is decided
>   with the whole concept of several sites** (the owner, 2026-12-24,
>   D-20261224-1452-4), which records it. The owner's rules of 2026-12-25
>   already bear on this record, for atomos's global systems: "a global
>   one has one writer, and a site that cannot reach enough others only
>   reads. Nothing is written at two sites and merged later. How an
>   application's data behaves is its operator's choice"
>   (D-20261225-0432); "blocks and wipes, like every global change, need
>   the majority" (D-20261225-0437). The Decision's "stops its movable services, even
>   for its own people" no longer holds for applications and virtual
>   machines: the owner, by voice 2026-12-26 (D-20261226-1658-2): "Between
>   sites too nothing moves by itself after a failure: applications and
>   virtual machines start at another site by command only. The stores and
>   databases that replicate across sites themselves are untouched." So a
>   cut-off site's applications run on and its stores only read; the
>   majority's grant chooses a store's writer and countersigns the
>   administrators' command, which opens the restore key. If the command is
>   given while the site is only cut off, both sides may run until the link
>   returns; then the older side stops by the generation, and what it wrote
>   meanwhile is kept aside and named, never merged. How the lease is built
>   is roadmap M5.30's (`atomos-standing`) and M5.115's (its model check).

> **Amended 2026-12-30** (moveremoval; the owner's D-20261227-1930,
> -1930-2, -1930-3 and D-20261227-2253, as decision 0420 records them in
> its amendment of 2026-12-28 above).
> D-20261227-1930 replaces D-20261226-1658-2, quoted above, where a
> majority remains: "Where a majority of the sites remains (one of three
> lost), the system heals itself wholly, the applications of the lost site
> included; no person is needed. Only where no majority remains (one of
> two, two of three) does an administrator with the permission declare the
> lost sites." D-20261227-2253 narrows it for applications with data of
> their own: "After an unplanned failure an application that keeps its
> data on ordinary storage and does not replicate itself is never started
> from an older copy or a backup by itself: it waits for a person." So the
> majority's signed decision -- the standing -- makes, with no person, the
> writer of the global records, of every store serving several sites and
> of every workload of the project whose data are in atomos's PostgreSQL
> or S3, wherever a majority of the sites remains; a workload on ordinary
> storage and a site's own workloads start elsewhere only after one
> administrator declares its site out of service; where no majority
> remains, one administrator's declaration, checked by the remaining sites
> by machine, after which what replicates itself heals by itself. No
> second administrator is asked anywhere (D-20261227-1912). A cut-off site
> writes nothing that touches other sites and reads its shared data in
> their last state, while what it alone owns and hosts runs and writes on,
> with a warning (D-20261227-1930-2). Where two sides were both declared
> the survivor by hand and both wrote, one state is chosen whole, the other
> kept readable, never merged, and atomos warns before such a declaration
> (D-20261227-1930-3). The sites agree through an etcd group of atomos's
> own, one member per site, never part of a k3s (D-20261229-2152-7). Who
> opens a lost site's data is the administrators' alone, as with backups
> (D-20261227-1912-9), carried by 47-primarysite2: so no site holds
> another's restore key in parts and no protocol releases parts (the
> coordinator's ruling of 2026-12-27 on it); the project's backup key
> opens the restore material of a site one administrator declared lost.
> This decision's restore key in parts, its threshold and its release
> against the majority's decision are struck.

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): "as for
servers" became "as for a two-node cluster", "standby server" "standby
machine".

## Context

Q-361 settled the shape of several sites: a k3s cluster never spans sites,
and moving to another site carries out a standby plan published before.
From three sites atomos switches by itself, by majority; with two, only by
an administrator's command. No witness, as for a two-node cluster.

What it left open was who may decrypt the failed site's backups and
secrets at the standby once the switch is made. Three answers were put to
the owner: (a) the standby site always holds the failed site's restore
key; (b) the other sites hold it in parts, released only against the
majority's signed decision; (c) only an administrator, which turns the
automatic switch into a manual one.

## Decision

**(b), as recommended. The other sites hold each site's restore key in
parts -- Shamir's secret sharing, as the owner said it -- with a threshold
equal to the majority that decides a switch.** They
release their parts only against the **signed majority decision that the
site failed** -- the same decision that drives the switch and that stops
the cut-off site's movable services. One signed fact therefore carries
three consequences: the switch, the right to decrypt, and the fencing of
the site that lost the majority.

- **A cut-off site stops its movable services** -- the workloads and
  guests the standby plan moves -- once it has lost the majority's grant,
  even while its local users could still reach it; otherwise they would
  run twice. The time is derived from the grant's lease and printed.
- **With two sites there is no majority.** The administrator's command
  (Q-361) asserts that the other site is down, and opens the restore key.
- **Never a cluster across sites**, and never a witness: Q-361 stands.

This key is not the recovery key. Q-384's recovery key, the one an
administrator prints, stays a single key, never split.

## Alternatives

- **(a) the standby holds the key whole**: one broken-into standby machine
  and the backup storage expose every backup of the primary, at any time.
- **(c) an administrator alone**: nothing opens by itself, and the switch
  Q-361 made automatic waits for a person.
- **A k3s or Ceph cluster stretched over sites** (Ceph's stretch mode):
  a witness and a cluster across sites, both ruled out by Q-361.

## Consequences

- No single site is a new weak point for another site's backups; opening
  them needs what the switch needs anyway.
- The parts are Shamir parts, as decided. **A note for the builder, not a
  change to the decision:** the cluster-secrets research (§4.3.3) found a
  split that gives the same threshold for the numbers of sites atomos has
  without Shamir's arithmetic -- the key XOR-split once per qualifying
  subset of sites, each subset's parts wrapped to its members -- so that
  atomos carries no secret-sharing primitive of its own and needs no
  library for one (OpenSSL has none). Its cost grows with the number of
  subsets, which stays small for a handful of sites. Building it instead of
  Shamir is a departure from the owner's word and goes to the owner first.
- A site that loses its uplinks stops its movable services, even for its
  own people: the price of never running a service twice, stated in the
  documentation with the principle behind it.
- With two sites, a switch waits for a person.
