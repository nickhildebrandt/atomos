# 0376 -- High availability in the application, and one replication path per data class

**Date:** 2026-12-25 · **Status:** amended (0418, 0420; below); accepted; the direction by the owner,
in writing, 2026-12-18 about 18:00, confirmed by voice 2026-12-20 about
02:15 (D-20261218-1800); classical fencing removed, F2, F3 and F4 by his
voice 2026-12-20 about 02:15; the replicated block layers rejected about
02:35; the replication of what does not replicate itself by his voice, F10,
about 03:35 to 03:50, its automatic failover taken back by him on
2026-12-26 (D-20261226-1644, -1658, -1658-2, by voice); planned operations invisible about 04:05; the data
classes and their one path each the replication review's (research
`replication-review` §2.1); two servers at one site and the databases'
snapshots ruled by the coordinator under the owner's delegation
(2026-12-22, D-20261222-2056-5, items 6.3 and 6.4); "every site gets a
k3s of its own; none is stretched over the sites", the owner 2026-12-25
about 04:25, confirming Q-361 (D-20261225-0425); recorded 2026-12-25
(roadmap M5.121); built: the replication's decisions ([0127](0127-volumes-replicated-by-atomos.md));
the rest not (below) · **Amends:**
[0081](0081-the-site-switch-by-majority.md) (Ceph struck; two servers at
one site) · **Amended by:**
[0418](0418-every-act-on-its-actor-s-permission-alone.md), 2026-12-27 (`out-of-service`
on one administrator's signature); [0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md),
2026-12-28 (between sites: by itself where a majority of three or more
sites remains for what proves its one writer; with two sites by one
person's declaration; a cut site runs what it owns) · **Research:** atomos-coordination
 atomos-coordination
`research/stateless-ha.md` (§0 to §2, §5, §8.3), `research/replication-review.md`
(§1, §2.1, §2.2, §6.1) · **Paragraphs:** §11b, §11d, §12

> **Amended 2026-12-27** by [decision
> 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the owner,
> voice, about 19:12, D-20261227-1912): `atomos machine out-of-service`,
> which item 5 says "takes four eyes", is signed by one administrator who
> holds `full` and counted by the velocity brake, without four eyes.

> **Amended 2026-12-28** by
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
> (the owner, D-20261227-1930, -1930-2 and -2253; the coordinator's
> reading D-20261227-2119-2 and his ruling of 2026-12-29, R7-1). **Between
> sites** (3., "Across sites", and 4., "Several sites"):
> D-20261226-1658-2, by which applications and virtual machines start at
> another site by command only, now holds only where no majority of the
> sites remains -- with two sites always -- and there one person with
> `full` declares the gone sites out of service. Where a majority of three
> or more sites remains, the standing moves to it by itself, and with it
> the writers of the stores that replicate across sites, every workload
> without data of its own and every workload of the project whose data are
> in atomos's PostgreSQL or S3. **A workload on a class-C volume**, or on
> a key-value store that keeps its keys without copies of its own, is
> still never started elsewhere from its copy by itself after an
> unplanned failure, inside a site or between sites: one person with
> `full` starts it, after a preview of the copy's age and what would be
> lost (D-20261227-2253). **A site cut off** writes nothing that touches
> other sites and runs and writes what it alone owns, with a warning
> (D-20261227-1930-2): a workload whose data lie at that site alone -- a
> volume's standby copy elsewhere does not count, a database's does -- is
> the site's and is started elsewhere only by a person, after the site is
> declared out of service. With two sites there is no majority without
> the other site, so nothing is taken over by itself across sites: the
> site that holds a workload's writer runs it on through a cut, and the
> other site starts it only after a person's declaration; with three or
> more sites the majority decides, and a site cut off from it stops
> writing. The rest of the concept of several sites, which 4. leaves
> to the owner (D-20261224-1452-4), is recorded in 0420.

## Context

Until 2026-12-18 the plan made a cluster highly available below its
applications: Ceph through Rook for every server's disks, its block
devices, files and objects ([decision 0047](0047-k3s-and-the-cluster-stack.md),
roadmap M5.10), a virtual machine's disk and its vTPM state replicated on
Ceph, and fencing by a watchdog and the BMC so that a lost host's guest
could restart elsewhere ([decision 0079](0079-a-guest-s-vault-key-in-two-halves.md),
Q-435). On 2026-12-18 about 18:00 the owner turned that around, in writing:
Ceph is dropped, reversing 2026-12-06; "storage is ZFS or none, high
availability always in the application, its own distributed S3 on ZFS"
(the register's words, D-20261218-1800); and virtual machines are treated
like pods. The high-availability research (`stateless-ha.md`) measured the
model on k3s 1.37 and KubeVirt 1.10 and asked eleven questions, which the
owner answered by voice in the night of 2026-12-20. F1, about 02:15, kept a
non-clustering application on one instance with its backup and nothing
more, as the first direction had it; F10, about 03:35 to 03:50, revised
that: what does not replicate itself is copied by atomos and fails over. On
2026-12-26 he took the failover back and kept the copies: "every automatic
move of an application or a virtual machine to another server" is dropped,
"high availability is the application's own matter" (D-20261226-1644). The replication review
(`replication-review.md`, on his request of about 04:05) read the night's
answers in order, the last one winning, and settled which data is copied
by what.

This record writes the model down as one decision. Its parts have records
or rows of their own, which it names rather than repeats: the replication
of class C and its planned move are decision 0127's; a
virtual machine of the cluster is decision
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)'s;
the rule on what a workload may write is decision
[0378](0378-a-workload-keeps-durable-state-only-in-a-platform-service-or-an-acknowledged-volume.md)'s;
the switch between sites is decision
[0081](0081-the-site-switch-by-majority.md)'s, whose form the owner decides
with the whole concept of several sites (D-20261224-1452-4).

## Decision

**1. High availability lies in the application.** Databases and key-value
stores replicate themselves, files go to atomos's own S3 store, which
spreads them over servers itself, and a workload is available because
several of its instances run, not because a disk beneath it is mirrored to
another server. In the owner's words, recorded in English from his voice
of 2026-12-20 about 02:35: "clustering is the app's job; we provide
everything needed". This is the hyperscalers' model brought on premises
(stateless-ha §0, §5.5), and the documentation says openly that they also
offer replicated block disks and atomos deliberately does not (the owner,
the same call; the manual's page "High availability in the app").

**2. No replicated block storage, and no shared file system.** Ceph is
gone, with RBD, CephFS, its object gateway and its encryption questions
(D-20261218-1800). DRBD and LINSTOR, Longhorn, GlusterFS, NFS and a block
layer on the S3 store were rejected as well (the owner, 2026-12-20 about
02:35, "no research on them"). A volume therefore never exceeds one
server's pool, and an application that needs a shared POSIX file system to
run several instances runs once (stateless-ha §5.3).

**3. Every piece of durable data belongs to one class, and its class
decides the one way it is copied** -- the owner's "each piece of data is
replicated exactly once, by the application or by the storage, never both"
(2026-12-06, the replication policy, as stateless-ha §1 records it) and
F10's "each volume has exactly one replication path, chosen by its
storage class" (decided.md, "Volumes that do not replicate themselves").
Both speak of copies between servers: a pool's own redundancy beneath
them -- its mirror or RAIDZ -- is no second path, and stays: "ZFS local
redundancy stays always, as the fallback layer" (the owner, 2026-12-20
about 05:35, on the S3 store's placement), so the S3 store's coding across
servers lies on each server's redundant pool.
The classes are the replication review's (§2.1), as the manual's page
"Data classes and the runtime-data rule" explains them:

| Class | What it holds | Copied between servers by | Copied to another site by |
| --- | --- | --- | --- |
| A. Platform services that replicate themselves | PostgreSQL by CloudNativePG (Q-362), the S3 store, Valkey that keeps its keys, etcd, atomos Identity's data (in PostgreSQL, Q-347), the metrics and logs stores | the service itself | the service itself: a CloudNativePG replica cluster, the S3 store's replication; etcd never, since a cluster never spans sites (Q-361) |
| B. A project's own application that replicates itself | members of an application cluster a reviewed module declares; a foreign image with several replicas, each owning a volume (F2) | the application itself, each replica on a volume of its own | the application itself, or nothing |
| C. A volume that does not replicate itself | an acknowledged volume of a single-instance application (decision 0378), a virtual machine's volume (F6, decision 0377) | **atomos**: incremental raw ZFS sends to the volume's other servers in the site | **atomos**: the same, to the volume's server at the standby site |
| D. Stateless workloads | web tiers, workers, schedulers | nothing | nothing |
| E. A machine's own state | its journal, its runtime vault, the threat feeds it fetched | never | never |
| F. Scratch | caches, indexes, temporary files | never | never |

- **The class is a consequence, never a field** (decision
  [0100](0100-no-implicit-choices.md)): class C alone has a storage class
  of its own, `atomos-replicated`; every other volume is `atomos-local`.
  No line of a project can put a class-A or class-B volume on
  `atomos-replicated`, so no data is copied twice, by construction
  (§11b; roadmap M19.29).
- **Class C is decision 0127's**, as the owner decided it (F10): local
  snapshots and incremental raw ZFS sends to another server of the site and
  to other sites, one cadence for both (the replication review's D1); a
  planned move that stops the workload, sends a final snapshot and starts
  it elsewhere, losing nothing. **Nothing moves by itself after a
  failure**, with any number of servers or sites (D-20261226-1644,
  -1658-2, which take back F10's automatic failover): the workload stands
  still until its server returns or an administrator starts it from its
  newest copy, and atomos says so openly. A planned power-off moves by
  itself, a restart moves nothing (D-20261226-1658). Its intervals are 5 minutes in the site and 15 across sites,
  each overridden per service ([Q-526](../QUESTIONS.md#settled), settled by
  the owner 2026-12-20 about 20:45).
- **A database is restored by point-in-time recovery from its
  write-ahead-log archive, and its instances' volumes get no ZFS
  snapshot**: F10's "CloudNativePG and the S3 store replicate themselves
  and get local snapshots only" applies to the S3 store's datasets and to
  every other dataset, not to a database's instance volumes, whose
  crash-consistent snapshot would be a second, weaker restore beside PITR
  (the replication review's D2; ruled by the coordinator, item 6.4 (a),
  2026-12-22, D-20261222-2056-5).
- **Across sites there is no synchronous variant** (F10; roadmap M5.39
  dropped): only an asynchronous standby, on which applications and
  virtual machines start by command only (D-20261226-1658-2).

**4. What survives what follows from the topology** (replication review
§2.2):

- **One server**: nothing fails over; the hub's backup is the copy, and
  `atomos validate` prints its recovery point.
- **One site of three servers or more**: each class-A service fails over
  by itself. A workload with a class-C volume stands still when its server
  fails; it is moved by a planned power-off or by command, and started
  from its copy by command once the server is stated out of service
  (D-20261226-1644, -1658; decision 0127).
- **Two servers at one site** are two single-server clusters, failed over
  by hand -- never one cluster of two servers, whose etcd has no quorum
  once one is lost (Q-580; ruled by the coordinator, item 6.3 (a),
  2026-12-22, D-20261222-2056-5, following Q-580 and F10). The study
  siteconcept2 (2026-12-25) reads this ruling against the owner's "every
  site gets a k3s of its own" (D-20261225-0425); whether the two conflict
  is the coordinator's to rule on or to put to the owner.
- **Several sites**: within each site as above. Between them, the writer
  of a store that replicates across sites is chosen by a majority of the
  project's sites (decision 0081; Q-361); applications and virtual
  machines start at another site by command only, with any number of sites
  (D-20261226-1658-2). A small third site added only for the majority is
  an ordinary site
  ([Q-610](../QUESTIONS.md#settled)). The owner's rule of 2026-12-25 for
  atomos's global systems, in his words: "One global rule: a system works
  locally (agrees with nobody) or globally over the sites (Identity,
  PostgreSQL, S3 and the like); a global one has one writer, and a site
  that cannot reach enough others only reads. Nothing is written at two
  sites and merged later. How an application's data behaves is its
  operator's choice" (D-20261225-0432); and "blocks and wipes, like every
  global change, need the majority" (D-20261225-0437). The rest of the
  concept of several sites -- the standing's form, two sites -- the owner
  decides as a whole (D-20261224-1452-4); its carrier records it.
- **"Every site gets a k3s of its own; none is stretched over the
  sites"** (the owner, 2026-12-25 about 04:25, D-20261225-0425, confirming
  Q-361).

**5. Classical fencing is removed** (the owner, 2026-12-20 about 02:15;
Q-435 as superseded): no medik8s, no BMC power fencing. What may never run
twice is held in one of two ways: a singleton that keeps no volume by its
own leader election through a Kubernetes Lease -- atomos's own do it, a
foreign one brings its own -- and a workload with a class-C volume by never
being started anywhere else by itself: one machine is the volume's home,
and only a planned move or an administrator's command names another
(D-20261226-1644; decision 0127). Members with a role of their own, a database instance or
another member of an application cluster, never move by themselves (F3): the survivors carry the
service, and the member returns with its node or is rebuilt after
`atomos machine out-of-service`, which takes four eyes (roadmap M5.118).

**6. Kubernetes' node detection stays at its default, about 50 seconds**
(F4: "a good default; upstream has a reason"), and a replaceable workload
tolerates a lost node for 30 seconds, spread with `ScheduleAnyway`, so
that its replacement runs about 90 seconds after the loss (the owner,
2026-12-20 about 02:15; roadmap M5.12).

**7. Planned operations are invisible** (the owner, 2026-12-20 about
04:05, a hard requirement): an update, a shutdown or a drain causes no
error a user sees for anything that runs two instances or more; a
single-instance application with a class-C volume pauses as briefly as it
can, and the pause is shown beforehand (roadmap M5.119): a power-off or a
drain moves it first, a restart stops and starts it with its server
(D-20261226-1658).

**8. A router stands outside all of this** (F11, decision
[0128](0128-a-router-pair-shares-its-leases-through-kea.md)): it depends
on no database, no k3s and no other machine for its operation, so it is
never a workload of the cluster (roadmap M5.120).

## Alternatives

- **Ceph through Rook** (decision 0047; chosen 2026-12-06): one storage
  for blocks, files and objects, at the price of an OSD's memory -- at
  least 4 GiB each -- with its monitors and gateways on every node, a
  second storage technology, backup path and encryption model beside ZFS
  with the cephx exception to the cryptography policy, and a fencing
  infrastructure (stateless-ha §5.4). Dropped by the owner.
- **A replicated block layer** (DRBD, LINSTOR, Longhorn, GlusterFS, NFS, a
  block layer on the S3 store): a second replication path beneath the
  applications that replicate themselves, against "never both". Rejected
  by the owner.
- **One instance with its backup and no copy** (F1, 2026-12-20 about
  02:15): no fencing needed, but a recovery point of the backup interval
  and a pause for every maintenance of the node. Reversed by F10 the same
  night, about an hour and a half later; taken up again in part on
  2026-12-26 (D-20261226-1644): no automatic failover, but the copies stay,
  so that a start by hand loses minutes and maintenance moves the
  workload.
- **A failover by a Lease with self-fencing** (F10; decision 0127 before its
  amendment): it needs a guard on every server that stops a workload
  whenever it can no longer prove its claim, and so stops healthy ones.
  Taken back by the owner, 2026-12-26 (D-20261226-1644).
- **ZFS replication by zrepl or sanoid**: decision 0127's alternatives.
- **A cluster stretched over sites**: ruled out by Q-361.

## Consequences

- An application that cannot cluster -- Forgejo, Immich, Paperless-ngx,
  Jellyfin, Home Assistant, Mailu with Dovecot, the Odoo file store (stateless-ha
  §5.1) -- runs once on a class-C volume: when its server is lost it stands
  still until the server returns, or until an administrator starts it from
  its newest copy, which costs what was written since; the manual says so.
- Large data belongs in the S3 store, whose buckets span servers; a volume
  that does not fit its server's pool is named by `atomos validate`.
- No BMC credentials in a cluster and no watchdog reboots of healthy
  nodes; the price is the 50 seconds of node detection, measured at stage
  3 (roadmap M11.20).
- What carries it: decision 0127 (built: the decisions), the planned move
  and a server's leaving (its row, M5.119), the configuration and its continuity
  table (M5.116), the runtime-data rule (M5.117), `out-of-service`
  (M5.118), the routers' independence (M5.120), spread and tolerations
  (M5.12), the stores' standing and the start at another site (M5.30), the CSI driver (M19.29), the
  virtual machines (decision 0377), and the manual's pages (M14.43,
  written 2026-12-22, 85 %).
- Reversing it would bring back a storage layer below the applications,
  and with it fencing; every class keeps its own path, so a class could be
  moved to another without touching the others.
