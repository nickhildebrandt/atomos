# 0378 -- A workload keeps durable state only in a platform service or an acknowledged volume

**Date:** 2026-12-25 · **Status:** amended; accepted; the rule by the owner, in
writing, 2026-12-18 about 18:05 (the runtime-data rule, roadmap M5.117);
its warnings refined by his voice, F2 (2026-12-20 about 02:15), and
replicas sharing one volume called "provably impossible" (about 02:35); its exception changed
by F10 (about 03:35 to 03:50): an acknowledged volume is copied; and by
D-20261226-1644 (voice, 2026-12-26): it fails over never by itself; the guard, the scratch on disk and the warnings' texts the
builder's (research `stateless-ha` §6, `replication-review` §5.3 and
§6.1); recorded 2026-12-25 (roadmap M5.121); not built (roadmap M5.116,
M5.117) · **Amended by:**
[0418](0418-every-act-on-its-actor-s-permission-alone.md), 2026-12-27 (a start from a
copy on one administrator's signature) · **Research:** atomos-coordination `research/stateless-ha.md`
§6, `research/replication-review.md` §1, §5.3, §6.1 (D6, D11, D12) ·
**Paragraphs:** §11b, §11c, §12

> **Amended 2026-12-27** by [decision
> 0418](0418-every-act-on-its-actor-s-permission-alone.md) (the owner,
> voice, about 19:12, D-20261227-1912): starting from a copy, which the
> restore's rule below puts "under four eyes and the statement that the
> old server is out of service", is the act of one administrator who
> holds `full`, with that statement and counted by the velocity brake,
> without four eyes.

## Context

A workload that writes its state to the disk of the server it runs on
binds itself to that server: it cannot be replaced elsewhere, its server's
maintenance is its outage, and its data is safe only as far as that
server's backup reaches. High availability in the application (decision
[0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md))
needs the opposite: instances that can be replaced at any moment, because
what they must keep lives elsewhere.

The owner decided on 2026-12-18 about 18:05, in writing, as his answers
of that evening are recorded: "persistent runtime data is forbidden by
default, in VMs and in containers alike. Ephemeral scratch, caches and
temp files are allowed. Durable state lives only in the platform services
(DB, Valkey, S3). A local volume is only an acknowledged weakening, for an
app that cannot cluster: a single instance, no HA, a short backup
interval. atomos VMs become stateless too." The high-availability research
worked out how (`stateless-ha.md` §6); his answers of 2026-12-20 refined
the warnings (F2) and changed the exception (F10), and the replication
review reconciled the rule with them (§1, §6.1).

"Runtime data" names two things in the records. Q-356 gives the words to
the records of registered kinds the management API changes -- people,
groups, devices -- and that sense stands. This record means what a
workload writes while it runs, and calls it a workload's **durable
state**; the roadmap and the manual call the rule "the runtime-data rule".

## Decision

**1. A workload writes to three kinds of place, and to no other**
(stateless-ha §6.1):

- **Scratch**: a path that may vanish at any restart, replacement or move.
  It is in memory unless it is given a size, and then on disk: a ZFS
  dataset of the replica's own, held to that size and encrypted with a key
  that exists only in memory, so that a reboot erases it; it is destroyed
  with the replica and never backed up. A search index rebuilt from the
  database, thumbnails and build caches belong there.
- **A platform service**, by reference: a database, a key-value store, a
  bucket of the S3 store, the mail relay. A workload's logs never touch
  its disk: they are collected from its output and shipped.
- **An acknowledged volume** (point 4).

The volumes of the platform services that keep their state themselves are
the platform's own and no weakening: those that replicate themselves --
etcd, the CloudNativePG instances, a Valkey store that keeps its keys, the
S3 store's datasets, the metrics and logs stores -- are class A of
decision 0376; the CA's issuing instances each keep a store of their own
and are available because there are several independent ones, not by
replication (stateless-ha §6.1; Q-345).

**2. Every other path that would outlive a restart is refused** at its
line: a volume nobody acknowledged, a path of the server's own
(`hostPath`), a writable root file system, a virtual machine's disk
beyond the overlay that vanishes with its instance (stateless-ha §6.1).

**3. It is held three ways** (stateless-ha §6.3):

- **in the configuration**, by a project-wide guard in `atomos validate`
  -- a protective rule is checked over the whole project, as the
  configuration's principles ask: every writable path of every workload,
  container or virtual machine, a project's own or a module's, is scratch,
  a platform reference or an acknowledged volume. Modules declare their
  paths as projects do, so atomos's own services pass the same check;
- **at run time**: a container's root file system is read-only, and a
  virtual machine's root is its image's, verified by dm-verity, under an
  overlay that lives as long as the instance; a write anywhere else fails,
  and stage 3 proves it per kind of workload by a claim whose breaker
  writes outside scratch;
- **in what `atomos validate` prints**: for each workload, where its state
  lives -- a database, a store, a bucket, or the acknowledged volume and
  its servers -- with its recovery point and time back (roadmap M5.116's
  continuity table).

**4. The acknowledged exception: a volume of an application that cannot
cluster** (stateless-ha §6.2, as F10 changed it; replication review §5.3,
§6.1):

- **The warning `local-state`** names the volume and its cost, in the text
  that is true since D-20261226-1644: the workload that mounts it runs
  once and has no high availability; when its server fails it stands still
  until the server returns or an administrator starts it from its newest
  copy, which loses what was written since; a planned power-off moves it
  and loses nothing, a restart pauses it (D-20261226-1658). The review's
  D6 ("no HA" no longer holds once there is a copy) is void with it.
- **The acknowledgement names the volume** and says why, as every
  acknowledgement in atomos does.
- **The workload runs as one replica.** Replicas sharing one such volume
  are refused: the owner called them "provably impossible" (2026-12-20
  about 02:35), and roadmap M5.116 makes them an error.
- **atomos copies the volume**, as class C, to the servers the project
  lists for it; a planned move goes to one of them, and a start from a copy
  is a command (decision [0127](0127-volumes-replicated-by-atomos.md)). A volume that names one
  server alone in a site of three or more has no copy in its site: the
  further warning `local-state-single-copy` names the line that adds a
  second.
- **No recovery point is required of it** (the review's D11): a
  workload's objectives are facts that may be absent ([decision
  0100](0100-no-implicit-choices.md), Q-518), and replication is the
  standard (F10); where none is written the standard interval applies, a
  written one overrides it (decision 0127, rule 11), and its worst loss is
  printed. stateless-ha §6.2 had made `recovery_point` a required choice
  for such a workload, before both.
- **A restore on another server is a command, never automatic**:
  `atomos restore <service> --on <machine>`, the service its unit, for a
  volume with no copy and for an older point in time (the review's D12).
  Starting from a copy is a command as well (decision 0127 as amended
  2026-12-26), under four eyes and the statement that the old server is out
  of service; the generation it raises makes a returning server stop.

**5. A warning only where its cost is provable** (F2, the owner,
2026-12-20 about 02:15):

- a reviewed module that declares its application replicates itself gives
  each replica a volume of its own, with no warning (class B);
- a single instance with a volume keeps `local-state`;
- a foreign image with several replicas, each owning a volume, gets no
  warning and no hint: atomos cannot prove anything about its
  replication either way, and "not checked" reads oddly (the owner);
  whether it works is proven only by stage-3 or penetration tests and
  analyses -- the owner's idea of one: stop a replica and check that the
  data is complete.

**6. Where it reaches**: every workload of atomos's own cluster,
containers and VM sets alike (decision
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)).
A machine's own state -- its journal, its runtime vault, the threat
feeds it fetched -- is class E of decision 0376 and no workload's;
an atomos image on a foreign hypervisor is a normal machine with its own
disk (F9).

## Alternatives

- **Volumes as any workload's** (the platform design before 2026-12-18):
  every workload bound to the server that holds its data, and no high
  availability without a storage layer below the applications, which
  decision 0376 removes.
- **The exception as stateless-ha wrote it** -- a single instance with no
  copy, its backup interval its loss, and `recovery_point` a required
  choice: F10 made the volume a copied one and its interval a standard,
  and the objective is a fact that may be absent (D11).
- **A warning for every volume, a foreign image's included**: the owner
  chose to warn only where the cost is provable (F2); for a foreign
  image's replicas it is not, either way.
- **A restore elsewhere made automatically**: a returning server would
  hold data newer than the restored copy, and two copies would diverge.
  No copy takes over by itself either (D-20261226-1644).

## Consequences

- About half of thirty popular self-hosted applications run entirely on a
  database, a key-value store and the S3 store; seven cannot, namely
  Forgejo and Gitea, Immich, Paperless-ngx, Jellyfin, Home Assistant,
  Mailu with Dovecot, and the Odoo file store, and run once on an acknowledged volume
  (stateless-ha §5.1, §6.4). atomos's modules make each application they
  bring as stateless as it allows: PostgreSQL in place of SQLite, files in
  the S3 store (the owner, 2026-12-20 about 02:35).
- A project states, line by line, the cost of every place an application
  keeps data, and the business-continuity plan can cite it (stateless-ha
  §5.6).
- What carries it: the guard, scratch on disk, the run-time hold and the
  claims (roadmap M5.117), the warnings, the continuity table and the
  storage class (M5.116, M19.29), the workload types (M5.87), and the
  manual's page "Data classes and the runtime-data rule" (M14.43).
