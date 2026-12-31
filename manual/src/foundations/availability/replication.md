---
type: explanation
---

# Synchronous and asynchronous replication

Data that exists on one machine is lost with that machine. Replication
keeps copies of it on others, so that a copy can take over. Every
replicated system has to answer one question, and the answer decides what
it costs and what it loses: when does a write count as done? This page
explains the two answers, synchronous and asynchronous, what each costs in
time and in data, the other choices a replicated system makes, and the
limits that physics and logic put on all of them.

This page builds on [Availability and failure domains](availability-and-failure-domains.md)
and [Snapshots, send and receive](../storage/snapshots-and-replication.md).

## The primary and its replicas

Most replicated systems have one **primary**, also called the leader, that
accepts every write, and one or more **replicas**, also called followers or
standbys, that receive the writes from it and apply them in the same order.
Readers may read from the replicas; writers write only to the primary.
Because one machine orders every write, the replicas hold the same history,
only perhaps behind. This *single-leader* design is the one PostgreSQL,
etcd and most databases use, and the one the rest of this page assumes.

What travels from the primary to a replica is one of three things:

- **A log of changes.** The primary writes every change to a log before it
  applies it, for its own crash recovery, and sends the same log to its
  replicas, which replay it. PostgreSQL's write-ahead log, the WAL, is the
  standard example, and *streaming replication* sends it record by record.
- **Snapshots.** The primary takes a consistent snapshot of a filesystem or
  a volume at intervals, and sends the difference between it and the
  previous one. ZFS's incremental send is an example. A copy is then always
  a state that existed at a moment, never a write half done.
- **Blocks.** The storage layer copies every block written to a disk to
  another disk, below any filesystem or database. This needs no
  cooperation from the app, and it gives the copy only what a
  power cut would have left behind: a disk that the app must
  recover as after a crash.

## Synchronous: done when the copy has it

{{#diagram replication-synchronous}}

In synchronous replication, the primary tells the client that a write is
done only once at least one replica has confirmed that it holds the write
too. A commit therefore survives the loss of the primary: whatever a
client was told is done, a replica already has. The recovery point of a
failover is zero.

The price is paid on every write. The primary waits for one round trip to
the replica, and for the replica to put the write somewhere durable. The
round trip is bounded below by the speed of light in glass fibre, about
200,000 km a second, which is one millisecond for every 100 km of fibre
there and back. Fibre does not run straight, and every switch and router
on the way adds to it:

| Distance between copies | Round trip, at least | What it means for writes |
| --- | --- | --- |
| Same rack | 0.05 ms | hardly noticeable |
| Same site, another building | 0.1 to 0.5 ms | noticeable on many small writes |
| 200 km | 2 ms | a commit takes several times longer than locally |
| 1,000 km | 10 ms | a few hundred commits a second, one after another |

The second price is paid when the link fails. If the primary waits for a
replica that does not answer, no write completes, and the service stops
writing although both machines are up. A system then has two options, and
each gives something up. It can keep waiting, and be unavailable for
writes until the replica or the link returns. Or it can stop waiting and
carry on alone, which makes it asynchronous for as long as that lasts, and
a failure in that time loses data after all. Many systems do the second
silently, which is worth knowing when a system promises a recovery point
of zero.

A common middle way is to wait for *any one* of several replicas, so that
one slow or lost replica does not stop the writes. PostgreSQL's
`synchronous_standby_names` with `ANY 1` does that.

## Asynchronous: done when the primary has it

{{#diagram replication-asynchronous}}

In asynchronous replication, the primary confirms a write as soon as it
holds it itself, and sends it to the replicas afterwards. Writes are as
fast as on a single machine, and a slow or lost replica does not affect the
primary at all.

The price is the **replication lag**: the replicas are always somewhat
behind, by milliseconds on a quiet local network, by seconds under load,
by as long as the link is down when it fails. If the primary is lost, the
writes in that lag are lost with it, although their clients were told they
were done. The recovery point of a failover is the lag at the moment of
failure. For snapshot shipping, it is the interval between snapshots plus
the time a send takes.

A replica that takes over after an asynchronous failover is also behind
what clients last saw. A client that wrote, was told it succeeded, and then
reads from the new primary finds its write gone. Apps that cannot
accept that need synchronous replication, or must be told of the loss.

## The limits

### CAP

In 2000 Eric Brewer conjectured, and in 2002 Seth Gilbert and Nancy Lynch
proved, that a replicated system cannot have all three of these at once:

- **Consistency**: every read sees the latest completed write, as if there
  were one copy;
- **Availability**: every request to a machine that is up gets an answer;
- **Partition tolerance**: the system keeps working when the network
  between its machines drops messages.

Networks do drop messages, so the real choice is what a system does during
a *partition*: refuse requests on the side that cannot reach the others,
and stay consistent, or answer them, and let the sides diverge. A
synchronous system that waits chooses consistency. An asynchronous system,
or a synchronous one that stops waiting, chooses availability.

### PACELC

Daniel Abadi pointed out in 2012 that CAP describes only the rare case.
PACELC adds the common one: if there is a **P**artition, choose between
**A**vailability and **C**onsistency; **E**lse, when everything works,
choose between **L**atency and **C**onsistency. Synchronous replication pays
latency on every write to buy consistency; asynchronous replication saves
the latency and gives consistency up. That trade-off is present all the
time, not only during failures.

## Where replication sits

Replication can be done at the level of the app, or under it.

- **In the app.** A database replicates its own transactions, an
  object store its own objects, a directory its own entries. The
  app knows what a consistent state is, which writes belong
  together and how to promote a replica. This is the more robust way
  wherever an app offers it.
- **Under the app.** The storage copies volumes or blocks for an
  app that does not replicate itself. It works for anything, and
  knows nothing: the copy is crash-consistent at best, and two machines
  must never mount the same volume for writing, since neither knows of the
  other's writes.

## Caveats

- **Replication is not a backup.** A deletion, a corruption or a
  ransomware's encryption is replicated as faithfully as a good write,
  within the lag. Only copies that are kept as they were at a past moment,
  and that the primary cannot change, protect against that.
- **Synchronous is not always zero loss.** A system that drops to
  asynchronous when its replica is slow has a recovery point of zero only
  while nothing is wrong, which is exactly when it does not matter.
- **Lag is unbounded.** An asynchronous replica can fall behind by any
  amount under load or during an outage of its link. The lag has to be
  measured and alarmed on, not assumed.
- **Two primaries are worse than none.** Promoting a replica while the old
  primary still accepts writes creates two histories that cannot be merged
  automatically. Every failover has to ensure the old primary has stopped,
  as [Quorum, consensus and split brain](quorum-and-consensus.md)
  explains.
- **Distance is a choice between latency and loss.** Synchronous
  replication over hundreds of kilometres makes every commit slow, and a
  second site close enough to be fast may share the region's failure.

## Where atomos uses it

- Apps that replicate themselves do so: databases through
  CloudNativePG's PostgreSQL replicas, and files through atomos's own S3
  store, which keeps several copies. These parts are planned.
- Volumes that do not replicate themselves -- a single-instance
  app's volume, a virtual machine's disk -- are copied by atomos
  as incremental raw ZFS sends, each volume by exactly one path, as
  [Copies and the planned move](../../concepts/copies-and-the-planned-move.md)
  explains.
- Across sites, atomos replicates asynchronously only and offers no
  synchronous variant: a service that may lose nothing survives a lost
  server, not a lost site.
- Backups stay a separate, older copy that replication cannot overwrite,
  as [Backups](../../concepts/backups.md) describes.
- The two members of a router pair replicate every DHCP lease, as
  [Router pairs](../../concepts/router-pairs.md) explains.

## Specifications

- [Gilbert and Lynch, 2002](https://doi.org/10.1145/564585.564601),
  *Brewer's conjecture and the feasibility of consistent, available,
  partition-tolerant web services*, ACM SIGACT News 33 (2)
- [Abadi, 2012](https://doi.org/10.1109/MC.2012.33), *Consistency tradeoffs
  in modern distributed database system design*, IEEE Computer 45 (2)
- [PostgreSQL documentation](https://www.postgresql.org/docs/current/high-availability.html),
  *High Availability, Load Balancing, and Replication*, with streaming and
  synchronous replication
- [OpenZFS, zfs-send(8)](https://openzfs.github.io/openzfs-docs/man/master/8/zfs-send.8.html),
  incremental and raw sends

## Related

- [Quorum, consensus and split brain](quorum-and-consensus.md), how a
  replica knows it may take over
- [Continuity objectives](continuity-objectives.md), the recovery point a
  business can accept
- [Snapshots, send and receive](../storage/snapshots-and-replication.md),
  the snapshots that atomos replicates
- [Availability and failure domains](availability-and-failure-domains.md),
  where the copies should sit
