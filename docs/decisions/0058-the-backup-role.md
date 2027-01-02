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
roles; the immutable copy a risk warning; hub-to-hub sends forbidden),
Ceph gone, and restorecheckshape (2026-12-29: what the restore's check
proves and reads, each dataset judged alone, the marker immutable, the
receivers' holds; 2026-12-30: an order carried out dataset by dataset,
what the check reads beside file data, its bound, the marker's threat
model); D-20261227-1930 and D-20261227-2253 (the owner, 2026-12-27:
where a majority of the sites remains the system heals itself; nothing on
ordinary storage starts elsewhere by itself after an unplanned failure);
poolkeepsroom (2027-01-01: one quota on the pool's root keeps the
backup's room; the hub holds an earlier generation for the administrator's
act, D-20261231-1241-2) ·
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

> **Amended 2026-12-29** (restorecheckshape; attack-r5-1, -2 and -5, proven
> in guests; the coordinator's rulings of 2026-12-29 15:53, 16:17 and
> 16:56): **what the restore's check proves, and how it reads.**
> - **What `zfs receive` proves, and what it does not.** A raw receive
>   writes each block with the salt, IV and MAC the stream carries and
>   checks none of them: the key is not loaded, and the stream's own
>   checksums (Fletcher-4) are unkeyed, so a hub that alters a block
>   recomputes them and the receive takes it. A block's MAC is checked
>   where the block is read with the pool's key, and nowhere else. So the
>   check reads every block that holds data with the key loaded: that read
>   is what proves the hub altered nothing, and it stays.
> - **Holes are never read.** A hole holds no block and so no MAC: reading
>   it proves nothing, and a file can say it is as large as ZFS allows
>   while it holds two blocks -- read whole, such a file held a pool's
>   restore for years (attack-r5-1). The check reads each file from each
>   start of data to the hole after it (`SEEK_DATA`, `SEEK_HOLE`), so that
>   it takes the time of the data a dataset holds -- as its files read it:
>   a block that compresses is read as large as it was written, up to its
>   record size over the smallest block the pool allocates (32 times what
>   it uses for 128 KiB records on 4 KiB sectors) -- and says every minute
>   how far it is with each dataset it is still reading. It has no time
>   limit, which would turn a slow restore into a refused one.
> - **Each dataset is judged alone.** One that is refused -- not fetched,
>   not sealed, a volume, a snapshot the machine never took, of another
>   moment, or one whose blocks fail their MAC -- holds back itself alone:
>   the others are read, each on a thread of its own, marked for a restore
>   order and put in place; the refused one stays as it is, said.
> - **The moment marker lies where no account reaches it.** Its directory
>   is made once and immutable (`FS_IMMUTABLE_FL`), so that the service
>   whose dataset it is in -- whose root that service owns, as [decision
>   0094](0094-one-state-model.md) mounts a service's dataset at the path
>   it knows with its owner at the root, nothing between -- can neither
>   rename, replace nor fill it; the snapshot has `atomos-backup` write
>   the marker in place through that directory, held to being the
>   backup's and never through a link.
>   A ZFS property cannot carry it: a property is the hub's word, which no
>   MAC covers. The ruling's other form, the service's data in a directory
>   below a root of root's, would tell the service another path than its
>   own, which 0094 rules out.
> - **What a receiver takes.** The restore's staging and a hub's received
>   tree carry `volmode=none`, which what is received below inherits and no
>   account of the backup's may change, so that a volume a stream makes is
>   never a device the kernel and udev read (attack-r5-2). A received
>   dataset is held to being a filesystem with no descendant and sealed;
>   a machine destroys what fails, whole, and fetches the next; a hub
>   refuses it, never pulls onto it, and its thinning -- the hub's own
>   privileged step, never the receiving account, which holds no `destroy`
>   -- takes it away, of every type.

> **Amended 2026-12-30** (restorecheckshape, its review's findings 1-5, 8
> and 9; the coordinator's rulings of 2026-12-30 05:10, his note of 05:20
> and his ruling (i) on finding 1 of 12:35):
> - **A restore order is carried out dataset by dataset** (rulings 3 and
>   5). The order's check does not wait for its slowest read: once it says
>   how far it is and one dataset is whole, it stops the reads still
>   running, marks the whole ones and the machine restarts; their services
>   start then, and the slow ones follow at a later start, where the check
>   reads them alone. A dataset the check refused stays as it is and the
>   order stays pending for it, its reason recorded on the pool and said
>   at every start and by status; the next start fetches it anew as of the
>   moment the others are in place, so that the pool is restored to one
>   moment. The order is recorded carried out once every dataset is in
>   place. Before, one refused dataset was dropped from the order for good,
>   and the restart waited for the slowest read.
> - **What the check reads beside file data.** Each file's extended
>   attributes and each link's target lie in blocks of their own -- the
>   system-attribute spill block where `xattr=sa`, an attribute directory
>   otherwise -- under the same MACs, and a hub may alter them as it alters
>   file data; the check reads them too (finding 2).
> - **The check's bound** (ruling 8). The check takes the time of reading
>   what each dataset holds, as its files read it. For data that does not
>   compress, that is the time of its used bytes: each block read once,
>   its MAC checked. For data that compresses, a block is read as large as
>   it was written, so the read takes up to the time of its record size
>   over the smallest block the pool allocates for each block it uses --
>   32 times the used bytes for 128 KiB records on 4 KiB sectors, more for
>   larger records -- while the disk reads only the used bytes. No
>   non-raw send is used to shorten it: a raw send is what keeps the
>   sender from ever sending plaintext to the hub, which holds no key.
> - **The marker's directory, and what a service's account can do to it**
>   (ruling 4, accepted expressly). The directory is written by the
>   snapshots' account, which makes it, writes the marker inside it and
>   sets it immutable; the mark unit holds `CAP_LINUX_IMMUTABLE` for that
>   one purpose, effective only around the flag's ioctl (the note of
>   05:20). An attacker with the rights of the service whose dataset it is
>   in owns the dataset's root, and so: cannot rename, remove or replace
>   the directory, nor create, change or remove anything inside it, once
>   it is immutable -- `EPERM`, as for root without the capability; cannot
>   write the marker, the snapshots' account's file; cannot alter a
>   snapshot already taken. It can, before the directory is first made,
>   put its own directory, file or link in its place -- moved aside and
>   said, never followed --, and swap one in between the directory's
>   making and its flag: the mark looks at the directory it opened by its
>   descriptor (`fstat`) and refuses one of another account's before it
>   creates the marker or sets the flag, so that it never makes a
>   service's directory immutable (finding 9). It can fill its dataset so
>   that the marker cannot be written: that dataset's snapshot then
>   carries no marker and its restore is refused alone, said the day it is
>   taken. It cannot fill the pool: see the next point. It can read the
>   marker, which says only the moment.
> - *(Superseded 2027-01-01, poolkeepsroom: one quota on the pool's root in
>   its place; see the amendment below.)* **Each dataset backed up is
>   bounded by a quota that leaves the pool a headroom** (finding 1, the
>   coordinator's ruling (i) of 12:35). A pool
>   filled whole holds back every dataset: ZFS then takes no snapshot at
>   all (`out of space`) and no marker can be written. A `refreservation`
>   on each dataset does not prevent it (measured in a guest at 128 KiB and
>   at 1 MiB): it lets neither a marker be written nor the snapshot be
>   taken. So each dataset backed up gets a quota: what it holds and what
>   the pool has free, less the headroom, `HEADROOM` (64 MiB). The
>   delegation sets it at every start, so it follows the pool's size when
>   a disk is added. A service that fills its own dataset is then refused
>   at its quota (`Disk quota exceeded`), and the pool keeps the headroom.
>   Every dataset is still snapshotted at one moment and the other markers
>   are written; only the full dataset's own marker is refused.
>   The headroom was measured in a guest on 2026-12-30, with the pool's
>   seven datasets backed up and one service at its quota: ZFS refused the
>   snapshot of them all with 1.98 MB free and took it with 4.14 MB free.
>   With 47 datasets listed, ZFS refused the snapshot with 3.84 MB free
>   and took it with 8.39 MB. The room needed grows by about 0.1 MB per
>   dataset, and each marker writes up to 135 KB more, so 64 MiB holds a
>   pool of some 250 datasets backed up.
>   The quota does not cover two cases:
>   - Two services filling together fill the pool, and so does one filling
>     while the others grew after the start, because each quota counts
>     what the others held as the machine started. Then, measured, ZFS
>     takes no snapshot of any dataset (`out of space`) and no marker is
>     written. This is said at the error level each time the snapshot runs
>     and the unit fails; the newest backup stays the one before, until room
>     is made.
>   - A pool with less than the headroom free as the machine starts: each
>     dataset is bounded by what it holds, said at the warning level.
>   The claim `backup:headroom/<pool>` holds each quota at or below the
>   pool's size less the headroom.

> **Amended 2027-01-01** (poolkeepsroom; archreview-r176-4, open-reds row
> 180; the coordinator's D-20261231-1241-2; [measurement
> 0601](../measurements/0601-the-room-a-filled-pool-leaves-the-backup.md)):
> - **One quota on the pool's root keeps the backup's room, at every
>   moment.** The quota per dataset of 2026-12-30 was set once at the
>   start, from what the pool then had free, so it went stale both ways:
>   after the other datasets grew it no longer left the headroom, and
>   after they shrank it refused a write the pool had room for. ZFS
>   refuses a quota below a dataset's reservation, which the journal's
>   dataset met on every pool near full, and the claim held only each
>   quota's number. In its place the pool's root carries one quota, its
>   whole room less `FOR_SNAPSHOTS` (64 MiB, the headroom measured on
>   2026-12-30). ZFS counts every dataset below the root against it at
>   every write, so no dataset, however the others grew, takes the room
>   the snapshots' transaction needs.
> - **Applied once, kept while it stands, a person's quota left** (the
>   coordinator's ruling of 2027-01-01 23:27, on the owner's
>   D-20261223-0423-2). `atomos-backup-room-<pool>.service` runs at every
>   start once the pool is imported, before its kept datasets' room is
>   reserved and the local file systems are reached. The root records the
>   bound its backup applied and what it was read of (`atomos:room`), as
>   ZFS answers the root's room as the quota while the quota binds. Where
>   the quota is the one recorded and the pool's size what it was, the
>   bound stands. Where the quota is not the one recorded, that is a
>   person's act: nothing is set, it is said with the command that bounds
>   the pool again -- `zfs set quota=` the one recorded, or, where ZFS
>   refuses it as the datasets hold more, `zfs set atomos:room=none` and
>   the unit started again -- (`pool-not-bound`), and the unit succeeds.
>   Where the bound is not applied yet -- the first start, a start cut
>   while it was applied or let go, a bound left short, a disk added,
>   grown or taken away -- it is applied once: the record marked pending
>   first, the quota let go, the room read, the quota set, the record
>   written last, so that a start cut between any two reads as not applied
>   yet, never as a person's act. A pool at its bound so keeps it across a
>   start: its datasets hold a little more than the quota once filled (117
>   KB after the fill, 486 KB with the snapshots, measured), and ZFS
>   refuses a quota below what is held. Where the room cannot be read, the
>   root cannot be opened again or the bound's quota is refused, the quota
>   it had is set again; where a setting fails, the record stays pending,
>   for the next start to apply, and the unit fails. A pool with less than
>   `FOR_SNAPSHOTS` free is bounded at what its datasets hold, said at the
>   warning level, and the unit succeeds; the next start applies the bound
>   in full once the room is there. For a person's quota and a bound left
>   short the unit does not fail: a failed unit would keep every update on
>   trial from being marked good (the coordinator, 2027-01-02 04:32); the
>   claim `backup:room` and the room watch fail for them. Its class, under
>   C-STATE-1, is an applied configuration, which no update starts.
> - **A reservation does not keep it** (the brief's first branch, Q-509's
>   headroom enlarged, not taken). Measured in a guest on 2027-01-01: with
>   64 MiB more reserved beside the headroom's, a service that filled the
>   pool left every snapshot refused (`out of space`), the backup's and a
>   bare one; with the root's quota the fill was refused at the bound
>   (`Disk quota exceeded`), 66.6 MB stayed beside it, and the snapshot
>   was taken. A reservation is counted in its parent's used bytes, which
>   the snapshot's space check holds against the pool's size.
> - **At the bound every dataset is full** -- a departure from the point
>   above, ruled (a) by the coordinator on 2027-01-01 (ruling 1 on
>   poolkeepsroom's review): the snapshot of every dataset is still taken
>   at one moment, but no moment marker can be written, so that moment
>   restores no dataset, each held back from a restore and said at the
>   error level, and every moment before stays whole. That one service
>   filling its dataset holds back its own marker alone is lost: ZFS has no
>   way to bound one dataset against what the others hold, and the quota
>   per dataset that tried held it only until another grew. The datasets
>   with a reservation of their own, the journal's among them, write on
>   within it. So the pool's room watch speaks well before the bound: from
>   the share it warns from (nine tenths) of what the bound leaves the
>   datasets, it fails naming the dataset that holds the most and the unit
>   that writes it (`pool-nearly-bound`); and the QEMU test restores the
>   last moment whole once a pool reached its bound.
> - **A full pool is a pool at a quota** (decisions-r97 R97-1): every
>   write past a dataset's own reservation meets `EDQUOT`, not `ENOSPC`,
>   so that on OpenZFS 2.4.5 a program writing through a shared mapping --
>   journald's files -- is told pages written that are not
>   (openzfs/zfs#19915) and its writeback may stall the whole machine
>   (#19737), which the reserve and the full-pool warning of
>   D-20270101-1108 do not hold; 05-zfsmmaptest measures it, and whether
>   the root's quota stands is the coordinator's ruling on decisions-r97
>   N2.
> - **A pool backed up no more lets the bound go.** Its import, told
>   whether its backup bounds it, lets go the quota the backup recorded
>   (`atomos:room` on the root) where it does not, the record marked
>   pending first and struck last (`pool-unbound`), so that a start cut in
>   between lets it go again, or applies it where the pool is backed up
>   again, never a person's act; a quota with no record, or another than
>   the one recorded, is a person's, and stays.
> - **One reckoning.** A pool's room, its share, its per cent, the bound
>   and the judgement of a hub's shares are reckoned in
>   `atomos_pools_model::room` alone; the hub's shares and their claim
>   (`atomos-pools within`), the pools' upkeep, the headroom's claim and
>   the bound ask it.
> - **The claim** `backup:room/<pool>` (in place of
>   `backup:headroom/<pool>`) judges what the pool holds free for the
>   backup while a dataset is filled to its end: the room the bound was
>   read of less the quota at least `FOR_SNAPSHOTS`, the pool's size not
>   less than it was then, and ZFS answering at least the quota once its
>   deferred frees are free. Its breaker lets the quota go; the QEMU test
>   breaks each of the brief's three cases besides, and sets the quota at
>   all of the room. The claim judges the quota against the room read as
>   the bound was set, which the same act wrote, not the room itself --
>   ZFS answers the root's room as the quota while it binds --, so a pool
>   that lost room with its size unchanged is not seen by it: the QEMU
>   case, which fills a dataset to its end and takes the snapshot, proves
>   the room, not the claim (the coordinator's ruling 2 (a) of
>   2027-01-01, on the brief's item 3's "not a quota's number").
> - **The hub lets no earlier generation go by its age**
>   (D-20261231-1241-2), in the one form madeonce keeps a broken chain's:
>   the pull holds the last whole snapshot of a generation a later stream
>   left unsealed -- as a captured machine's stream can -- under the same
>   hold (`atomos-broken-chain`) before it lets its own hold go, and the
>   thinning thins nothing of a generation a snapshot of which carries it,
>   said at the warning level at every thinning, until a person's act lets
>   it go (05-hubholdact builds the signed act that releases the hold).
> - **Room freed within a boot is written again at once** (archreview-r183
>   R183-5 (a)). The boot quotas per dataset are gone; the one bound of
>   the root counts every dataset together, so what the hub's thinning, a
>   person or a service frees in one, any may write again without a start
>   -- a pool bounded short at a start, at what its datasets held, too.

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
