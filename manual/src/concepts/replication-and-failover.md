---
type: explanation
area: storage
---

# Replication and failover

Databases and the S3 store keep their own copies on several machines. A
volume that does not -- an app that runs as one instance with a
local volume, a virtual machine's disk -- is copied by atomos itself, to
other machines of its site and to the standby site, and taken over by a
copy when its machine is lost. This page explains how the copies are made
and how often, what a failover does in each topology, how much each kind
of data can lose and how long it is away, and what happens to a machine
that comes back.

atomos does not replicate volumes yet. What is built is the part that
decides -- who holds a volume, when a copy takes it over, what a copy
pulls -- and its proof, described in
[Leases, self-fencing and generations](leases-and-self-fencing.md); the
program on each machine that acts on those decisions, the copy programs and
the fields of the configuration follow once the cluster they run in is
built.

## Copies, pulled

Each volume has one **holder**, the machine whose workload uses it. The
holder snapshots the volume, and each machine that keeps a copy pulls the
snapshots it lacks with an incremental raw ZFS send: the data stays
encrypted on the wire and on the copy. The machines that keep copies are
the volume's machines, which the project names, in no order; a machine at
another site keeps the standby site's copy.

{{#diagram replication-and-failover}}

- **Pulled, never pushed.** A copy pulls from the holder alone, and refuses
  a holder that the Lease does not name or that lists an older generation
  than one the copy already has. A machine that still believes it holds the
  volume after it lost it can hand no copy anything. The one exception is
  the new holder's: it pulls the old holder's fenced final snapshot,
  below, which carries the old generation and so can only be older than
  anything the new holder writes.
- **Received as it was sent, never over it.** A copy is never received
  with `zfs receive -F`, which would roll back what the copy holds; a copy
  that holds snapshots the holder never had is set aside whole, below.
- **Inert on its machine.** A copy is read-only, mounted nowhere, a virtual
  machine's disk not even shown as a device, and its blocks are not kept
  in the machine's cache, which stays for that machine's own workloads.
- **The same key on every copy.** A raw send keeps the dataset's key, so
  each class-C volume has a random key of its own, shared by its copies.
  A machine that keeps a copy never holds that key until it takes the
  volume over; at the standby site, the key is part of the restore
  material the other sites release only when they switch to it.

The backup hub pulls each volume from its current holder too, and goes on
from the same snapshots after a failover, because a raw-received copy has
the same snapshots, by the same identifiers, as its source.

## How often

A copy is made every **five minutes** to a machine of the same site and
every **fifteen minutes** to the standby site: atomos's defaults, set
with the traffic each costs measured. A service may ask for
less loss, or accept more, for each of the two apart, by its recovery
point: atomos derives the interval from it, less the time a send
measurably takes, in whole minutes and never under one. A recovery point
that leaves no whole minute is refused, and the refusal says what is
achievable. A looser
recovery point for the standby site never stretches the copy in the site.

Each snapshot is kept on a grid that the holder and every copy share:
every snapshot of the last hour, one for each quarter of an hour of the
last day, and one for each day of the last fourteen. The local history
reaches two weeks back, for data that was damaged rather than lost.

`atomos validate` and a plan command print, for each workload with such a
volume, the most it can lose and how long it is away for each disruption,
and a status command the values achieved: the age of the newest complete
copy on each machine and the time the last send took. atomos does not have
the plan and status commands yet. An alert is raised when a copy falls
behind by half the recovery point.

## Failover, by topology

A cluster has one machine or at least three, and never spans sites. What
takes a volume over, and who decides, follows from the topology:

| Topology | When the holder's machine is lost | Who decides |
| --- | --- | --- |
| One machine | nothing takes over: there is nowhere to go. The hub's backups remain, and the machine's own snapshots if it returns | -- |
| One site, three or more machines | a copy on another machine of the site takes over by itself | Kubernetes declares the machine lost; the Lease lets exactly one copy take over |
| Two sites | in each site, as with one site; between the sites, only by command | an administrator, who states that the other site is off, by a command atomos does not have yet, which is to say it cannot check |
| Three or more sites | in each site, as with one site; between the sites, by themselves | the majority of the sites; a site cut off from it stops its movable services |

A site switch moves every movable service at once: the standby's
PostgreSQL replica clusters and Valkey replicas are promoted, its S3 store
takes writes, and each class-C copy there takes its volume over. Nothing is configured anew
in the emergency; the switch carries out the plan published with the
configuration.

### The fenced final snapshot

A holder that loses its Lease stops its workload and snapshots what the
workload wrote since the last copy: the fenced final snapshot. A copy
that takes over first tries, for a bounded time, to pull that snapshot
from the old holder. Where the old machine still answers -- it lost its way
to the cluster's API, not its network to the other machines -- the copy
starts from that snapshot and **nothing is lost**. Only where the old
machine is truly gone does the copy start from its newest received
snapshot, and lose what was written after it.

### A returning machine keeps what would be lost

A former holder that returns after a failover holds writes the new holder
never received, the very data the failover lost. atomos keeps them rather
than roll them away: the old dataset is set aside whole, as
`atomos-diverged/<volume>-g<generation>`, never mounted, and an alert
names it with its size and the span of time it covers. The machine
receives the new holder's history as a clone of the last snapshot both
share, so that the set-aside data costs no second copy of the blocks they
have in common. For thirty days an administrator can read a clone of it
and recover what the failover lost; then it is destroyed.

## Recovery point and recovery time

The recovery point and the recovery time are two of the
[continuity objectives](../foundations/availability/continuity-objectives.md)
in the terms of ISO 22300 and ISO 22301: how much may be lost, and how
long the service may be away. A workload may state them as facts --
`recovery_point`, and `recovery_time` beneath the `tolerable_downtime`
it may never exceed -- and atomos derives whether they are met. What each
kind of data achieves in a site of three or more machines, by the
standards and the research's measurements; a figure marked as an estimate
is measured at the acceptance:

| Data | Machine lost: loss | Machine lost: away for | Site lost: loss | Maintenance |
| --- | --- | --- | --- | --- |
| PostgreSQL, quorum-synchronous | nothing | CloudNativePG's failover, tens of seconds (an estimate) | the replica cluster's lag, seconds | nothing; a switchover first |
| S3 store | nothing acknowledged | its writes wait for its PostgreSQL's failover | its replication's lag | nothing |
| Valkey that keeps its keys, with Sentinel | the replicas' lag, seconds | Sentinel's failover, ten to fifteen seconds (an estimate) | the standby replica's lag, seconds (planned) | nothing |
| Valkey as a cache, evicting | its cache, rebuilt | its replacement's start | its cache, rebuilt | nothing |
| Interchangeable replicas | no state | with three replicas, about a third of new connections fail for about fifty seconds, with two about half; full capacity after about eighty-five seconds and the replacement's start | started at the standby | nothing |
| Single-active, one replica | no state | about eighty-five seconds and its start | started at the standby | its replacement's start |
| Class-C volume | up to five minutes and a send; nothing where the old machine answers | about eighty-five seconds, the promotion and its start | up to fifteen minutes and a send | nothing; a pause for the move |
| Class-C volume on one machine | the hub's last backup, a day by default | a restore by command | the standby hub's last backup | a pause until the machine is back |

A lost site is away until the switch. By topology:

| Topology | A machine lost | A site lost |
| --- | --- | --- |
| One machine | everything comes back from the hub's backups, by a restore an administrator starts: the loss up to the last backup, the time the restore takes | what left the site: a backup target outside it, where the project has one |
| One site, three or more machines | as the preceding table, by itself | what left the site, as with one machine |
| Two sites | as the preceding table, by itself | the standby's copies and replicas, by an administrator's command: the loss in the first table, the time until the command |
| Three or more sites | as the preceding table, by itself | the same, by the majority of the sites, once the cut-off site's standing has run out |

Data that was damaged rather than lost is the backups' to answer: a
class-C volume comes back from its local history, two weeks at most, and
everything lost at once comes back from the hubs, losing up to one backup
interval.

The times of a lost machine begin with Kubernetes' verdict, about fifty
seconds, and the thirty seconds a workload tolerates a machine that is not
ready. Their exact values, under load and on virtual machines, are
measured by the acceptance tests that break machines, networks and clocks.

## Limits

- **A failover loses what was written since the last copy arrived**: up
  to the interval and the time a send takes, where the old machine does not
  answer. A workload that may lose nothing belongs on a service that
  replicates synchronously, PostgreSQL or the S3 store.
- **Two machines are not settled.** The cluster rule is one machine or at
  least three. Whether a project of exactly two machines may exist, and how
  a volume would fail over between them when the one left has no quorum
  to write the Lease, is still being decided.
- **Across sites there is no synchronous copy.** A service that may lose
  nothing survives a lost machine, not a lost site, and `atomos validate`
  says so.
- **A copy that lags may take over further behind.** The newest copy
  among those that answer takes the volume over; where the newer ones are
  silent, an older one may, and the lag each copy shows says how far.
- **The workload must fit where its copies are.** A copy on a machine
  without the memory for the workload cannot take it over; `atomos
  validate` warns of it.
- **Two sites switch only by an administrator's statement**, which
  nothing can check. A wrong statement runs a service at both sites until
  they meet again; the site with the lower site token then stops, and
  keeps its divergent data aside.

## Related

- [Data classes and the workload-state rule](data-classes.md)
- [Leases, self-fencing and generations](leases-and-self-fencing.md)
- [Planned operations and outages](planned-operations-and-outages.md)
- [Backups](backups.md)
- [Synchronous and asynchronous replication](../foundations/availability/replication.md)
- [Snapshots, send and receive](../foundations/storage/snapshots-and-replication.md)
- [Continuity objectives](../foundations/availability/continuity-objectives.md)
