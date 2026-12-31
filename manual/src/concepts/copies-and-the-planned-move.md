---
type: explanation
area: storage
---

# Copies and the planned move

Databases and the S3 store keep their own copies on several machines and
carry on by themselves when one is lost. A volume that does not -- an app
that runs as one instance with a local volume, a virtual machine's disk --
is copied by atomos itself, to other machines of its site and to other
sites. atomos moves such a volume by itself only when the move is planned:
maintenance, an update, a machine shut down normally. When its machine is
lost unexpectedly, nothing starts the volume elsewhere by itself: the
workload waits, and atomos says so openly, until its machine returns or an
administrator decides to start it from a copy. This page explains how the
copies are made and how often, how a planned move loses nothing, what a
person decides after a loss, how much each kind of data can lose and how
long it is away, and what happens to a machine that comes back.

atomos does not copy or move volumes yet. What is built is the part that
decides -- whom a copy pulls from, what it pulls, each step of a planned
move and what follows when one fails -- and the move's proof by a model
check. The programs that carry the decisions out on each machine, the
commands and the fields of the configuration follow once the cluster they
run in is built.

## High availability is the app's

The owner decided it on December 26, 2026: the guard service
(atomos-holder) and every automatic move of an app or a virtual machine to
another server are dropped, and high availability is the app's own
matter. An app that must survive a lost machine keeps
its data in a service that replicates itself, as
[High availability in the app](high-availability-in-the-app.md) explains.
A volume atomos copies is the acknowledged exception, and its cost is
stated where it is declared: the warning `local-state` names it in the
build.

On December 27, 2026, the owner made it one rule at every level: after an
unplanned failure, an app that keeps its data on ordinary storage and does
not replicate itself is never started from an older copy or a backup by
itself, and waits for a person. A copy may be minutes behind, and no
program can know whether the minutes it lacks matter more than the time
the workload is away; the person who answers for the data can.

## Copies, pulled

Each volume has one **home**, the one machine its record in the cluster
names. Only the home's datasets are writable, only on the home is the
volume mounted and its workload started, and the home alone snapshots it.
Each machine that keeps a copy pulls the snapshots it lacks from the home
with an incremental raw ZFS send: the data stays encrypted on the wire and
on the copy. The machines that keep copies are the volume's machines,
which the project names, in no order; a machine at another site keeps that
site's copy.

{{#diagram copies-and-the-planned-move}}

- **Pulled, never pushed.** A copy pulls from the home alone, and refuses
  a machine that the volume's record does not name as its home, or that
  lists an older generation than one the copy already has.
- **The generation counts the homes.** Every new home raises the volume's
  generation by one, in its record and on its datasets, as the dataset
  property `atomos:generation`; a machine that comes back from before a
  move or a person's decision carries a lower one everywhere it looks, and
  no copy takes anything from it.
- **Received as it was sent, never over it.** A copy is never received
  with `zfs receive -F`, which would roll back what the copy holds; a copy
  that holds snapshots the home never had is set aside whole, below.
- **Inert on its machine.** A copy is read-only, mounted nowhere, a virtual
  machine's disk not even shown as a device, and its blocks are not kept
  in the machine's cache, which stays for that machine's own workloads.
- **The same key on every copy.** A raw send keeps the dataset's key, so
  each class-C volume has a random key of its own, shared by its copies.
  A machine that keeps a copy never holds that key until it becomes the
  volume's home.

The backup hub pulls each volume from its current home too, and goes on
from the same snapshots after a move, because a raw-received copy has the
same snapshots, by the same identifiers, as its source.

## How often

A copy is made every **five minutes** to a machine of the same site and
every **fifteen minutes** to another site: atomos's defaults, set with the
traffic each costs measured. A service may ask for less loss, or accept
more, for each of the two apart, by its recovery point: atomos derives the
interval from it, less the time a send measurably takes, in whole minutes
and never under one. A recovery point that leaves no whole minute is
refused, and the refusal says what is achievable. A looser recovery point
for another site never stretches the copy in the site.

Each snapshot is kept on a grid that the home and every copy share: every
snapshot of the last hour, one for each quarter of an hour of the last day,
and one for each day of the last fourteen. The local history reaches two
weeks back, for data that was damaged rather than lost.

`atomos validate` prints, for each workload with such a
volume, the most it can lose and how long it is away for each disruption.
An alert is raised when a copy falls behind by half the recovery point.

## The planned move

A volume moves only by a planned move: an administrator's command, the
maintenance of a machine, or a machine shut down normally, which first
hands its workloads with local data to the other machines and then goes
off. A restart moves nothing. What cannot move is said before the machine
goes off, and the person decides. After the machine's return, the
workloads stay where they are until they are brought back. All the volumes
of one workload move together, from their home, the **source**, to another
machine, the **target**, in eight steps. Each step is written into the
volume's record before the next begins:

1. **Checked.** The source and the target both answer, and the target has
   room for the data and the workload. Nothing has changed yet.
2. **Seeded.** The target pulls while the workload still runs, until what
   is left is one short increment. A volume the target holds no copy of is
   sent whole here, so that a move needs no copy made beforehand.
3. **Stopped.** The workload's placement is taken away first, so that it
   may start on no machine; then it is stopped, and the source reports the
   volume unstaged.
4. **Sealed.** The source takes the final snapshot of whatever was
   written since the last copy and sets the datasets read-only: it
   **quiesces** the volume. Each move takes a final snapshot of its own.
5. **Pulled.** The target reports that final snapshot, by its identifier,
   as its newest.
6. **Released.** The source writes on its own datasets that it is no
   longer the home.
7. **Taken.** The target writes the generation raised by one, makes its
   datasets writable and writes that it is the home, then takes the
   volume's first snapshot in the new generation, so that the copies
   follow it at once.
8. **Placed.** The workload may start on the target, and starts.

{{#diagram copies-and-the-planned-move-steps}}

**The order is what makes it safe.** The source is released before the
target is taken, so at every moment -- a power cut between any two steps
included -- at most one machine's datasets say that they are the home, and
the volume is mounted only on the home the record names. Nothing written is lost: the
target holds the final snapshot, taken after the workload stopped, before
it is taken.

**When a step fails**, the move goes back or forward, never sideways:

- **Up to the pull** (steps 1 to 5), the move goes back: the source makes
  its datasets writable again and the workload starts where it was, at
  its old generation. Before the workload is stopped nothing but the
  target has changed, and the move is simply over.
- **Between the release and the take** (steps 6 and 7), it goes back only
  if the target answers that it has not taken the volume. That answer
  binds: the target writes on its datasets that it renounces this move
  before it answers, and refuses to take it afterwards. Where the target
  does not answer, the workload stays stopped, and the move says so and
  names the machine it waits for: atomos never guesses whether the target
  took the volume.
- **From the take on** (steps 7 and 8), the move only goes forward.

Whatever carries the move out may stop at any point. Another reads the
volume's record and goes on from the step written there, and every step
done twice is the same as done once: a source sealed again reports the same
final snapshot, a target taken again reports what it took. Two that act at
once cannot both go on: each step is written by a compare-and-swap of the
record, and the one whose write fails stops. Every order carries the
version of the record it was given at, and a machine refuses an order
older than one it already carried out, so an order that arrives late
changes nothing.

**The pause** is the workload's stop, one incremental send of at most one
interval's changes over the site's network, and the workload's start on
the target. A move that cannot go on leaves the workload either stopped or
running on one machine, and names the step it reached.

## When a machine is lost

A machine lost without warning -- its power gone, its disks failed, its
network cut -- is no planned move, and nothing moves by itself:

- **The workload waits.** It is away until its machine returns, which then
  starts it where it was. atomos says so openly in `atomos status` and
  in the alert it raises.
- **One administrator decides.** An administrator who holds `full`
  declares the machine out of service and starts the workload from a copy.
  Before anything happens, the preview shows each copy's age against the
  workload's `recovery_point`: what starting from it would lose. The age
  informs the person; it is never a ground for atomos to act by itself. The
  declaration is the act of one administrator; no second one approves it.
  Everything after it -- the new home, the generation raised by one, the
  workload's start -- runs by itself.
- **A returning machine keeps what would be lost.** A former home that
  returns after a copy was started elsewhere holds writes the new home
  never received, the very data the loss cost. atomos keeps them rather
  than roll them away: the old dataset is set aside whole, as
  `atomos-diverged/<volume>-g<generation>`, never mounted, and an alert
  names it with its size and the span of time it covers. The machine
  receives the new home's history as a clone of the last snapshot both
  share, so that the set-aside data costs no second copy of the blocks they
  have in common. For thirty days an administrator can read a clone of it
  and recover what the loss cost; then it is destroyed.

The declaration, the preview and their command are planned.

## Between sites

Between sites the owner decided on December 27, 2026, and the preceding
rule holds there too: a volume on ordinary storage never starts at another site
by itself after an unplanned failure.

| Sites | When a site is lost | Who decides |
| --- | --- | --- |
| One | nothing moves: what left the site, a backup target outside it, is what remains | -- |
| Two | no majority remains: nothing moves by itself | one administrator declares the lost site, after which what replicates itself heals by itself |
| Three or more, a majority left | the stores' writer and every workload of the project whose data is in atomos's PostgreSQL or S3 move to the majority by themselves; a workload on ordinary storage, and every site's own workload, starts elsewhere only after one administrator declares its site out of service | the majority of the sites; one administrator for what waits |
| Three or more, no majority left | nothing moves by itself | one administrator declares the lost sites, after which what replicates itself heals by itself |

A site cut off from the others writes nothing that touches other sites:
its shared data is readable there in its last state only, while what the
site alone owns and hosts runs and writes on, with a warning. Where two
sides were both declared the survivor and both wrote, one state is chosen
whole, and the other is kept readable; single changes of the other are
never merged, and atomos warns before such a declaration. The sites agree
on what they share through an etcd group of atomos's own, one member per
site. How a site is declared out of service and how the majority decides
is decided; it is planned and not built yet.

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
| Interchangeable replicas | no state | with three replicas, about a third of new connections fail for about fifty seconds, with two about half; full capacity after about eighty-five seconds and the replacement's start | started at another site by itself where a majority of the sites remains, else after one administrator's declaration | nothing |
| Single-active, one replica | no state | about eighty-five seconds and its start | started at another site by itself where a majority of the sites remains, else after one administrator's declaration | its replacement's start |
| Class-C volume | nothing while it waits for its machine; started from a copy, up to five minutes and a send, shown before | until its machine returns, or an administrator's declaration and the workload's start | up to fifteen minutes and a send, after an administrator's declaration | nothing; a pause for the planned move |
| Class-C volume on one machine | the hub's last backup, a day by default | a restore by command | the other site's hub's last backup | a pause until the machine is back |

By topology:

| Topology | A machine lost | A site lost |
| --- | --- | --- |
| One machine | everything comes back from the hub's backups, by a restore an administrator starts: the loss up to the last backup, the time the restore takes | what left the site: a backup target outside it, where the project has one |
| One site, three or more machines | as the preceding table: what replicates itself by itself, a class-C volume by an administrator's declaration | what left the site, as with one machine |
| Two sites | as with one site | what replicates itself by itself once one administrator declared the lost site; a class-C volume after the same declaration |
| Three or more sites | as with one site | what replicates itself, of the project, by itself while a majority of the sites remains; a class-C volume and a site's own workloads after one administrator's declaration |

Data that was damaged rather than lost is the backups' to answer: a
class-C volume comes back from its local history, two weeks at most, and
everything lost at once comes back from the hubs, losing up to one backup
interval.

The times of a lost machine begin with Kubernetes' verdict, about fifty
seconds, and the thirty seconds a workload tolerates a machine that is not
ready. Their exact values, under load and on virtual machines, are
measured by the acceptance tests that break machines, networks and clocks.

## Limits

- **A lost machine's class-C workload is away until a person acts.** A
  workload that must stay up through a lost machine belongs on a service
  that replicates itself, PostgreSQL or the S3 store.
- **Starting from a copy loses what was written since the copy
  arrived**: up to the interval and the time a send takes. The preview says
  how much before anyone decides.
- **Across sites there is no synchronous copy.** A service that may lose
  nothing survives a lost machine, not a lost site, and `atomos validate`
  says so.
- **The target must have room.** A move to a machine without the memory or
  the space for the workload is refused at its first step; `atomos
  validate` warns of a volume whose machines cannot hold its workload.
- **A move whose target falls silent at the wrong moment stops.** Between
  the release and the take, a move whose target does not answer leaves the
  workload stopped until it does: the one case in which a planned move
  costs more than its pause.
- **A target lost for good during a move needs a declaration.** If the
  target never comes back after the release, one administrator declares it
  out of service. The source then becomes the home again two generations
  on, higher than anything the target may have written, so that the
  target, if it ever returns, holds an older generation and takes nothing
  over. The declaration for this case is not built yet.

## Related

- [Data classes and the workload-state rule](data-classes.md)
- [High availability in the app](high-availability-in-the-app.md)
- [Planned operations and outages](planned-operations-and-outages.md)
- [Backups](backups.md)
- [Quorum, consensus and split brain](../foundations/availability/quorum-and-consensus.md)
- [Synchronous and asynchronous replication](../foundations/availability/replication.md)
- [Snapshots, send and receive](../foundations/storage/snapshots-and-replication.md)
- [Continuity objectives](../foundations/availability/continuity-objectives.md)
