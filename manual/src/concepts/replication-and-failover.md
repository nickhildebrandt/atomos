---
type: explanation
area: storage
---

# Replication and failover

Databases and the S3 store keep their own copies on several servers. A
volume that does not -- an app that runs as one instance with a
local volume, a virtual machine's disk -- is copied by atomos itself, to
another server of its site and to other sites, and taken over by a copy
when its server is lost. This page explains how the copies are made, why
two servers never write one volume at once, what a failover and a planned
move lose, and what atomos does not offer.

atomos does not replicate volumes yet. What is built is the part that
decides -- who holds a volume, when a copy takes it over, what a copy
pulls -- and its proof; the program on each server that acts on those
decisions follows once the cluster it runs in is built.

## One way per volume

Each volume has exactly one way of being replicated, chosen by its
storage class. A database's volumes and the S3 store's replicate
themselves and get local snapshots only; atomos copies the rest. Nothing
is replicated twice, and nothing is mirrored block by block: atomos offers
no replicated disk, as the large clouds do with theirs, because a disk
mirrored under an app that does not expect it is a disk two
servers may believe they own. Clustering is the app's job; what
does not cluster is copied.

## Copies, pulled

The server that holds a volume snapshots it, and each copy pulls the
snapshots it lacks with an incremental raw ZFS send: the data stays
encrypted on the wire and on the copy, which never holds its key until it
takes the volume over. A copy pulls from the holder alone, and refuses a
snapshot of an older holder than one it already has. Every snapshot
carries the holder's generation, a number that rises with every new
holder, so a server that still believes it holds the volume after it lost
it can hand no copy anything that counts.

A copy is made every five minutes to a server of the same site and every
fifteen to another site; a service may ask for less loss, or accept more,
for each of the two apart. atomos shows each service the most it can
lose: the interval and the time a send takes, where the copies keep up.

## One holder

Exactly one server holds a volume at a time: the one a Kubernetes Lease
names. The holder renews the Lease every five seconds and believes it
holds the volume for a little less than the Lease's fifteen seconds after
each renewal, measured on its own clock since boot, which no time server
moves. When it can no longer renew -- cut off, or its cluster's API
unanswered -- it stops its workload itself before that belief ends.

{{#diagram replication-and-failover}}

A copy takes the volume over only when four things hold at once:

- Kubernetes has declared the holder's server lost.
- The copy has itself seen the Lease unchanged for longer than the Lease
  lasts, with a margin for clocks that run fast or slow.
- No other server reports a newer copy.
- Its write of the Lease succeeds, naming it and raising the generation by
  one; a second copy's write, made at the same moment, fails.

The holder's last belief ends before the copy's wait does, so the two
never overlap. A program on each server that hangs is killed by systemd's
watchdog, the workload with it, no later than its belief would have
ended; one that is healthy stops its workload before the watchdog's time
comes, so the watchdog never kills it.

## What a stop keeps

Every stop is followed by a final snapshot of whatever the workload wrote
since the last one, and every start of the program begins with one. A
server that lost the volume keeps what it wrote last in that snapshot.
When it returns and pulls from the new holder, it sets that snapshot
aside, readable for an administrator, rather than overwrite it: nothing
is rolled back.

## Planned moves

A drain moves a volume without losing anything. The holder stops its
workload, takes a final snapshot, waits until the target has pulled it,
and hands the Lease over in one write. A drain that does not finish in
time starts the workload again where it was. The workload pauses for as
long as the move takes, and the drain says beforehand which workloads
pause.

## Limits

- **A failover loses what was written since the last copy arrived**: up
  to the interval and the time a send takes, where the old server does not
  answer.
- **Automatic failover needs three servers or sites.** With two, it is a
  command; with two servers, a lost one leaves the cluster without a
  quorum to write the Lease, and how that command raises the generation
  without one is still being designed.
- **Across sites there is no synchronous copy.** A service that may lose
  nothing survives a lost server, not a lost site.
- **A virtual machine its hypervisor pauses** may see no time pass across
  the pause. Whether such a machine may hold a volume is measured before
  this ships.

## Related

- [Backups](backups.md)
- [Image-based and stateless](image-based-and-stateless.md)
