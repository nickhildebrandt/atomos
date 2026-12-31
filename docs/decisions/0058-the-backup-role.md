# 0058 -- Backup is a role: hubs per site, copies across sites

**Date:** 2026-12-12 · **Status:** superseded in part; the backup role
accepted 2026-12-12, by voice; its open points settled in the read-back
round and after it (Q-360, Q-361, Q-386, Q-387; one history and maintenance
without a Management Server the builder's, as implementation details); the
vocabulary for the user's own workloads (`survives:`) still a proposal; not
built (M10.8-M10.23) · **Paragraphs:** §11d, §12, §13 · **Supersedes in
part:** Q-299's pruning by the backing-up machine · **Amended by:**
[0081](0081-the-site-switch-by-majority.md) (a failed site's restore key
held in parts by the other sites) and [0084](0084-the-continuity-model.md)
(a standby site warm by continuous replication by default; `survives:`
derived, never written); Q-464, Q-467 and Q-468 (2026-12-20: modules, not
roles; the immutable copy a risk warning; hub-to-hub sends forbidden), and
Ceph gone; D-20261227-1930 and D-20261227-2253 (the owner, 2026-12-27:
where a majority of the sites remains the system heals itself; nothing on
ordinary storage starts elsewhere by itself after an unplanned failure) ·
**Superseded in part by:** Q-454 (2026-12-14): restic is
dropped; backups are ZFS raw sends pulled by the hub, which holds no key,
with no stream validator of atomos's own -- every part below that rests on
restic is marked so

> **Superseded in part, 2026-12-14 (Q-454).** The owner dropped restic.
> The format is the ZFS dataset, carried by raw incremental sends that
> each hub pulls and keeps under holds, never received with `-F`; a hub
> thins its own history by `zfs destroy`, which needs no key, so neither
> a Management Server nor a prune-only key reads or holds one for
> maintenance; `zfs send` between hubs is allowed, pulled; and there is no
> stream validator of atomos's own in front of `zfs receive` -- the
> receivers' holds and the immutable external copy carry that risk. What
> follows stands where it does not rest on restic: the role, the hubs per
> site, the copies across sites, ciphertext alone on a hub, one history,
> the external copy, the restore test before every publish, the standby
> site. The passages marked *(superseded by Q-454)* do not.

> **Amended 2026-12-20** (reconciliation R-44, R-45; the owner's later
> decisions, recorded here): four statements below no longer hold, and
> their text is kept for the reasons it gives.
> - **`zfs send` between hubs is forbidden**, not allowed: another site's
>   hub pulls each device's stream from the origin device, never from
>   another hub (Q-468, owner, voice 2026-12-16), which amends Q-454.
> - **The immutable external copy is no longer "recommended and
>   optional"**: it is a warning the risk analysis raises from a certain
>   size or risk, acknowledged with a reason (Q-467, owner, voice
>   2026-12-16), changing Q-360.
> - **atomos does not choose the hubs**: hubs are named by hand (the
>   coordinator's reconciliation of 2026-12-16, A16), as roadmap M10.24
>   built them.
> - **Backup is no role**: central facilities are ordinary modules, and a
>   module pulls in what it needs on its own machine (Q-464, owner, voice
>   2026-12-16).
> - **Ceph is gone** (owner, 2026-12-18, confirmed by voice 2026-12-20,
>   roadmap M5.10): the passage on RBD snapshots, `export-diff` and CephFS
>   snapshots describes no storage atomos has; a VM's disks and files are
>   ZFS volumes replicated by atomos ([decision
>   0127](0127-volumes-replicated-by-atomos.md)).

> **Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): the decision's
> first sentence says "Backup is a module" and names the hub where the
> project names one, no longer "every site with servers" with "the servers
> and pools" atomos chooses; a hub's members are counted as members, not
> servers; "laptops back up through their VPN profile" became a machine
> that is not on its site's network; "as for servers" became "as for a
> two-node cluster".

> **Amended 2026-12-30** (moveremoval; the owner's D-20261227-1930 and
> D-20261227-2253, in
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md),
> which amends [decision 0081](0081-the-site-switch-by-majority.md)
> in the same way): the switch below -- "from three sites atomos carries it
> out by itself, by majority; with two, only by an administrator's
> command" -- now reads: wherever a majority of the sites remains, the
> stores' writer and every workload of the project whose data are in
> atomos's PostgreSQL or S3 move to the majority by themselves; a workload
> on ordinary storage, and every site's own workload, starts elsewhere only
> after one administrator declares its site out of service; where no
> majority remains -- two sites, one lost; three, two lost -- one
> administrator's declaration, after which what replicates itself heals by
> itself.

## Context

Backups went to a target a configuration named, a machine pruned its own
repository (Q-299), and an external copy was planned through rclone. The
first plan of 2026-12-12 put one backup server in the cluster in their place
-- one place, one failure domain, and an external copy as the only answer to
losing the site. The owner asked for a role instead: designated servers and
pools per site as hubs, hubs replicating across sites and able to replace an
external target, a highly available role, a cloud target optional, all
simple to configure and explained by hints and warnings.

*(Superseded by Q-454.)* restic writes every object once and names it by
its content's hash. Two copies of a repository can therefore never
contradict each other: what one lacks, it fetches. That makes replication a
union, not a consensus.

## Decision

**Backup is a module.** Every site whose project names a **backup hub** has
one; the machines and pools that carry it are named, and the plan says why.
A pool may be named for it, never must be.

- **Each device backs up to its site's hub**, its home copy; a hub
  member's own data never goes to itself, which would be no second failure
  domain.
- **Within a site, synchronously**: with three members, a backup is
  acknowledged once two of them hold it. A member
  that fails changes nothing; it is filled again from the others when it
  returns.
- **Across sites, asynchronously and pulled**: each backup lies at two
  sites by default, the second hub chosen stably by rendezvous hashing
  weighted by free space, so that a hub added moves little. Each copy
  checks the hashes of what it pulls and decides itself what it accepts.
  *(Superseded by Q-454:)* `zfs send` serves filling a new member, moving
  a hub and a fast copy of large datasets, never replication between
  sites.
- **Hubs hold ciphertext alone.** *(Its maintenance by a decrypting
  Management Server or a prune-only key superseded by Q-454: a hub thins
  by `zfs destroy`, with no key.)* Where the project has a Management
  Server -- a role assigned explicitly (Q-394) -- it decrypts online: its
  maintenance forgets, prunes and checks, and deletes only by markers it
  signs into the ledger. **Without a Management Server the backup role
  maintains itself**, with a key that may forget and prune and cannot read;
  only administrators decrypt. Either way every copy verifies the deletions
  itself, holds a floor, and brakes when too much would go at once.
  *(The grace period superseded by [decision
  0097](0097-the-velocity-brake.md): no waiting time anywhere -- the copy's
  brake is the velocity brake, its deletions and backup reductions counted
  per actor and blocked at a limit until administrators release them.)*
  CloudNativePG's archives are encrypted before they reach a hub.
- **Keys by envelope, with no service to hand them out** (Q-397). The
  image carries the project's backup public key. Each device makes a data
  key of its own at its first backup, encrypts its backups with it and
  keeps the key wrapped to that public key beside them, on the hub. The
  private half lies in the vault, which every administrator reads
  (Q-393), and on a Management Server where the project has one. So fifty
  devices need nothing carried into the vault: a restore unwraps the
  device's key with the private half, and a device lost loses no backup.
  What maintenance needs -- sizes, times, what may be forgotten -- is
  plaintext metadata, so pruning never needs to read.
- **One strategy for every kind of data** (Q-387). Databases are backed up
  at the application's level -- a WAL archive and base backups --
  whatever storage they are on. Block and file data are backed up the way
  their storage does it, incrementally: `zfs send` for ZFS, RBD snapshots
  and `export-diff` for Ceph's block devices (a VM's disks), CephFS
  snapshots for Ceph's files, so that a cluster with Ceph alone and no ZFS
  is covered as well. All of it lands in one backup format and one
  catalogue on the backup role, and one `atomos restore` takes any of it
  back. atomos analyses the strategy, rates its risks and documents it:
  what it protects, how, and whether it meets what the configuration
  declares.
- **One history for every copy** (Q-360): the copies differ only in how
  long they keep what was deleted -- two weeks at home, a month at the
  remote site, the Object Lock's period in a cloud.
- **Hubs replace an external copy against losing a site, not against an
  attacker with administrative rights on every hub.** Only storage that
  cannot be changed, at another provider -- S3 with Object Lock, say --
  holds against that. **Such an external, immutable copy is recommended
  and optional** (Q-360): atomos advises it, with the reason, and an S3
  target can be added at any time.
- **A machine that is not on its site's network backs up through its VPN
  profile**; no hub is reachable from the internet, and a machine without a
  profile waits, the risk analysis saying where that breaks the recovery
  point.
- **Integrity in operation is cheap and constant**: every backup is
  verified -- the home copy read in full where a Management Server is, the
  other copies proving by hash that they hold the same bytes. There are
  **no restore or failover drills in operation**, which would need hardware
  of their own and are no test of the real infrastructure.
- **A restore test before every publish** (Q-386). Where backups exist,
  `atomos test` -- the project's own test -- restores the newest real
  backup into its simulation, runs the new images against that production
  data (the migration test) and, for a cluster, tests the cluster's
  migration; `atomos publish` requires it to have passed, so that a new
  version can never be published that cannot take the old data. Backups
  hold personal data, so the test machine is one the company controls,
  encrypted, its copy deleted afterwards and every run recorded (Art. 32
  GDPR asks for exactly such testing). Very large data is restored in full
  for databases and verified by checksums and samples for bulk data.
- **A hub on ZFS** ([0054](0054-zfs-the-one-filesystem.md)): a dataset per
  repository, encrypted with the hub's key, host snapshots as one more way
  back.

**A standby site, and the switch to it** (Q-361). Moving central services
to another site is a change of infrastructure, so it is planned like one:
the configuration declares a **standby site**; backups, and PostgreSQL's
WAL, are replicated continuously to its hub; and the switch is a
**declared plan, built, tested and published with the configuration**,
under which the services come up at the standby site, restored from the
newest backup -- never live-migrated. **No new configuration is introduced
in an emergency**: the switch only carries out the plan published before,
and it works without the failed site's Management Server. **From three
sites atomos carries it out by itself, by majority; with two, only by an
administrator's command** -- with two, a parting cannot be told from a loss,
and there is no witness, as for a two-node cluster. A k3s cluster never spans sites.

**Replication beyond backup** follows the same rule, as proposed and not
yet decided: what atomos runs, atomos distributes as far as the hardware
allows, without switches; for the user's own workloads the configuration
names what a service must survive (`survives:`), the loss of data allowed,
the time to recover and where data must stay, never the mechanism.

## Alternatives

| | Why not |
| --- | --- |
| One backup server in the cluster | One failure domain; losing the site needs the external copy |
| Hubs replicating by `zfs send` between sites *(superseded by Q-454: pulled raw sends are the format)* | A receiving copy cannot judge what it accepts; a compromised sender writes into every copy |
| Separate retention rules per copy | restic shares blocks between snapshots; copies would drift and their union would no longer be a repository *(the reason superseded with restic by Q-454; one history stays Q-360's)* |
| A hub reachable from the internet for machines off their site's networks | A larger surface on the one place every device reaches |
| A cluster stretched over sites | etcd over a WAN is slow and without quorum when the sites part; with two sites a parting cannot be told from a loss |
| Restore and failover drills in operation | Need dedicated hardware and test a copy, not the real infrastructure; the restore test before publish runs against the real backups instead |
| An automatic switch between two sites | With two sites a parting cannot be told from a loss; the switch is an administrator's command there |

## Consequences

- A hub lost, a member lost or a site lost leaves a complete copy, and a
  device restores from any copy without a cluster.
- Backups are maintained with or without a Management Server; the prune
  key of the backup role reads nothing.
- Every publish where backups exist costs a restore test; in return no
  version reaches production that cannot read its data, and every release
  proves the backups restorable.
- Losing a site is answered by a plan published before the loss, never by
  improvisation; the migrations it relies on have to be as mature as every
  other migration of atomos (M16).
- The configuration shrinks to `backup` in the project (`copies`, `keep`,
  `external`) and `holds` on a pool; the old fields are translated or
  refused with a clear message (Q-331).
- New code: an object manifest, a write quorum, anti-entropy, pulled
  copies, signed deletion markers and the encryption layer for database
  archives; restic stays the client. *(Superseded by Q-454: no restic,
  and no object manifest, quorum protocol or anti-entropy of atomos's own;
  what is built instead is in roadmap M10.)*
