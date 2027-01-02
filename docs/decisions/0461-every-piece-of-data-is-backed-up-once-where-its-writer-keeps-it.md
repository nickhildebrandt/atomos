# 0461 -- Every piece of data is backed up once: where its writer keeps it

**Date:** 2026-12-31 · **Status:** accepted; the owner's words of
2026-12-31 19:08 (D-20261231-1909-2: everything backed up rightly and
nothing twice without need, what the drive keeps in step not backed up
once from the machine and once from the drive); the coordinator's ruling
of 2026-12-31 20:4x on the study backuponce's question bo-1, answered (a)
(D-20261231-2118-4): a person's drive folders backed up only through the
drive's server, its consequences to be told to the owner, who may object;
the design from the study backuponce (2026-12-31), recorded by the block
backuponcerecord. Not recorded here: the S3 copy's chain period (the
study's bo-2), which the coordinator answered (a) at 20:4x, one chain per
keeping period, against his D-20261230-1642 (a chain's period below the
keeping period), until the two are reconciled ·
**Builds on:** [0058](0058-the-backup-role.md),
[0160](0160-three-retention-classes.md),
[0371](0371-the-image-store.md),
[0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md),
the drive (D-20261229-2152-15, D-20261229-2152-30, D-20261230-1159-7),
Q-360, Q-454, Q-468, Q-469 · **Amends:**
[0094](0094-one-state-model.md) (a kind `replica`)

## Context

The owner, 2026-12-31 19:08: nothing backed up twice without a reason --
the Documents the drive synchronises would be backed up on the device and
again on the server; see the whole system; everything rightly backed up,
nothing needlessly, since storage is expensive. As planned, one photo in a
person's drive folder with two devices lies about 22 times in the backups,
of which about 9 remain once the devices leave it out; caches go with
every home every night.

## Decision

1. Every datum has one writer, and the backup takes it once, where its
   writer keeps it. A replica -- a person's drive folders on a device, a
   database instance's volume, a replicated volume's copy -- is never
   backed up where its writer's backup is in the plan; where it is not,
   the replica is data.
2. What a replica holds that a finished backup of its writer does not yet
   hold is pending data, and the replica's machine backs it up. For the
   drive this is the sealed queue: every close is sealed into it whatever
   the server's state, and a version leaves it only when, at every copy
   the backup plan names, a finished run of the drive's workload covers
   the version's log entry and the drive database's archive reaches that
   run's cut. At the backup's moment every file changed since its last
   seal is sealed from the moment's snapshot. A wrong answer errs to one
   copy too many.
3. Whether a place is backed up follows from its kind alone, decided from
   the configuration ([decision 0094](0094-one-state-model.md), roadmap
   M10.28). Cache and derived places are never backed up; a place counts
   as made again only where its inputs are backed up or immutable and
   addressed by digest, and is data where they are not. A person's caches
   lie in a dataset of kind cache at `$XDG_CACHE_HOME`.
4. Because ZFS sends whole datasets, a person's drive folders lie in one
   dataset beside her home, and her caches in another, each its own
   encryption root under her key, their names telling nothing. A move
   across that boundary is a copy; the person is told before a folder is
   moved in.
5. A restore is one act whose plan names, before anything moves, the
   source of every place -- a copy at the moment, the writer for a
   replica, made again for a cache -- and refuses where a place has none.
   A new device signs a restored queue's versions again as its own.
6. The person sees what is backed up through the drive, by the device and
   not at all, with sizes; the administrators see every kind's bytes and
   reason per copy, and any place backed up by two paths with its reason.

## Alternatives

The device's backup as the one place for synchronised folders (rejected:
the server holds what no device holds, and one copy per device
multiplies); leaving the folders in the home and backing up twice
(rejected: the owner's order); per-directory exclusion (ZFS cannot); the
folders as children of the home (a restore of the home moves them); a
dataset per folder switched in and out of the sent set at run time (the
sent set is a function of the configuration); a device that drops a
version on the server's acknowledgement alone, or on the home hub's copy
alone (one copy too few when a run or a site is lost); a queue kept two
weeks on the hub (a machine's moments must hold every dataset).

## Consequences

Per person in the example (two devices, 40 GB in drive folders), the three
backup copies fall from about 1.6 TB to 0.8 TB -- a model, which
40-backuponcemeasure measures. The study's bo-2 (a new chain on the S3
copy once per keeping period) would bring them to about 0.65 TB, but
stands against 47-externalcopy's lock rule (D-20261230-1642: every object
of a chain locked to the put of the chain's full send plus the keeping
period, the chain period below the keeping period with a margin) until the
coordinator reconciles the two.

For a person with drive folders: states of her documents older than the
drive's 30 days of versions come back through an administrator who
restores the drive's workload beside the live one, without seeing file
names (42-drivefileback), no longer by her own restore from her home's
backup; a new device gets her drive folders by download from the drive's
server, the names at once and the contents after; what the drive does not
carry does not come back that way (a hard link comes back as separate
files). The person reads these three consequences on the drive's settings
page and in the manual. A move between a drive folder and the rest of the
home, or between two drive folders, becomes a copy on the device; a move
between two drive folders is never uploaded again.

The parts are built by 40-drivefoldersonce (the drive dataset, the
queue's rule, the device's restore), 08-statekinds (the kind `replica`,
caches by kind, the sent set by kind), 04-homefolder (the cache dataset
beside the home), 47-s3backuponce (a run's catalogue entry names its
writer's own log position at the cut), 47-pgbackup (a database instance's
volume a replica), 47-clusterrestore (containerd's images out of the k3s
dataset), 08-restoreplan (one source for every place), and
40-backupviewonce (what the person and the administrators see).
