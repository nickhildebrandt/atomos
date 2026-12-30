---
type: explanation
area: storage
---

# Planned operations and outages

An update, a reboot or a drain is planned; a lost machine, a lost majority
or a lost site is not. atomos orders planned operations so that a service
with two or more instances shows no error at all, and says beforehand what
the one exception, a service that runs once, costs. This page explains how
planned operations are ordered, their honest limit, what a service that
runs once does through them, what happens when a site loses its majority,
and why a cluster is made smaller only by moving to a new one.

What is built is the rule by which a drain hands a replicated volume over,
part of the decision core that
[Leases, self-fencing and generations](leases-and-self-fencing.md)
describes, and proved by its model check. The ordering, the orchestration
that runs a drain and the move to a new cluster are decided and planned.

## Planned operations show no error

Updates, shutdowns and drains -- started by an administrator or by
atomos's own update orchestrator -- cause no error a user can see for
anything that runs two or more instances. atomos orders them itself, one
machine at a time, waiting for health in between:

1. **The database switches over first.** Where the machine holds a
   PostgreSQL primary, CloudNativePG hands the primary to a replica that
   has caught up, so nothing is lost, and atomos's own connection pooler,
   one on each machine, holds the queries across the switch.
2. **The workloads leave.** Each pod is withdrawn from its service's
   endpoints, finishes the requests it has, and stops, under its
   disruption budget, so that never more than the budget allows is away;
   the S3 store's gateways drain with the pods they serve.
3. **The platform's own members hand over.** etcd's leadership moves to
   another machine, and the S3 store's server on it drains before it stops.

The acceptance test runs an update and a machine's restart under sustained
load and counts the failed requests: none may fail. `atomos test` runs
the same drills on your own project and topology -- a machine killed, a
partition, a drain, a failover and a planned move, a restore, a site lost
-- each reporting the loss and the time it predicted against those it
measured. These drills are planned.

## The honest limit: a service that runs once

A service with one instance cannot be in two places at once, so it pauses
while it moves. atomos keeps the pause as short as it can, and the drain
-- and a plan command atomos does not have yet -- name every service that
pauses, and for about how long, before anything starts.

- **A volume atomos replicates** moves by a handover that loses nothing.
  The workload stops; its machine snapshots what was written since the
  last copy; the target machine pulls that final snapshot; and once the
  target reports it as its newest, the Lease is handed over in one
  compare-and-swap, raising the generation by one, with no wait for it to
  run out. The target promotes its copy and starts the workload.
- **The pause** is the workload's stop, one incremental send of at most
  one interval's changes over the site's network, the promotion and the
  workload's start.
- **Bounded.** A handover that does not finish in its time is abandoned:
  the workload starts again where it was, and the drain reports it.
- **The volume stays.** After the maintenance the volume stays on its new
  machine: moving it back would pause the workload a second time for
  nothing.
- **A single replica without a volume** is restarted on another machine; a
  virtual machine is live-migrated instead, which broke new connections for
  about three seconds in the research, as its address moved.
- **A volume on one machine alone** -- a project of one machine, or a copy
  the project did not give a second machine -- cannot move: the workload is
  away until its machine is back.

{{#diagram planned-operations-and-outages-handover}}

## When a site loses its majority

A site's Kubernetes keeps its state in etcd, whose majority must agree to
every write. With three machines, one may be lost; with two lost, the one
that remains is in the minority, and the site's control stops:

- **Every class-C workload stops.** No Lease can be renewed or taken, so
  every holder fences itself before its belief ends, and no copy can take
  over. The surviving machine could serve the volume, and still does not:
  it cannot know that the other two are not serving it.
- **The databases stop writing.** A quorum-synchronous commit needs a
  replica that answers, and a primary on the survivor reaches neither the
  API nor another instance, so CloudNativePG's isolation check shuts it
  down. The S3 store's writes, which commit in PostgreSQL, stop with it.
- **Single-active workloads stop**, their Leases unrenewable.
- **Workloads that were running keep running** where nothing makes them
  stop, but nothing is started, moved or replaced.

This is the price of deciding by a majority without a witness, and the
same price that keeps two machines from writing one volume when they lose
each other. It cannot be engineered away; it is paid only when the
majority is lost, never when one machine is. The site comes back when a
majority of its machines does.

The sites themselves are held to the same rule. A site cut off from the
majority of the sites stops its movable services when its standing runs
out, even while its local users could still reach them: otherwise the
services would run at two sites. With two sites, a broken link between
them stops nothing and switches nothing: each site goes on, and only an
administrator's command moves a service.

## A machine that does not return

The administrators state that a machine is out of service -- off, and not
returning as it was -- in a signed statement, by a command atomos does not
have yet. The statement lets Kubernetes start the machine's ordinal
members and virtual machines elsewhere, which it never does while it
cannot know that the machine is off. A wrong statement would run them
twice, so it is an act of an administrator who holds `full`, counted by
the velocity brake, and the command is to say it cannot check the machine
itself. Lost hardware is then replaced one for one by a new machine.

## Smaller only by moving

A cluster never shrinks in place: it grows, and lost hardware is
replaced one for one. A configuration that removes a machine other than by
such a replacement is refused, with the move below named as the way. To
make a project smaller -- for cost, to consolidate, to close a site --
atomos builds a new, smaller cluster and moves to it:

1. **The new cluster is built** and set up as a standby of the old one: a
   PostgreSQL replica cluster for each database, the S3 store's
   replication, and copies of every class-C volume by the same raw sends
   as a standby site's.
2. **The plan shows the cost first**: the pause each service takes at
   its switch.
3. **Each workload is switched at a planned moment**: its traffic moves to
   the new cluster once its data has caught up there.
4. **The old cluster is kept** until the move is finalised, and then
   retired with the proof that every piece of data moved.

{{#diagram planned-operations-and-outages-move}}

Shrinking in place would have to fold every shard, copy and member of
the cluster into fewer machines while it serves, each step a migration with
no tested way back; a failure halfway would leave the cluster neither old
nor new. A new cluster beside the old keeps the old whole and serving until
the new one has proved itself, and the move uses the paths that a standby
site already uses and tests. The move is tested by moving a cluster of
five machines to a new one of three under load, every row and object
compared, no write lost.

## Caveats

- **"No error" is for services of two or more.** A service that runs once
  pauses, and its users see the pause, however short.
- **A lost machine is not a planned operation.** A lost machine costs what
  [Replication and failover](replication-and-failover.md) tabulates:
  connections that fail until Kubernetes notices, and for a volume
  atomos replicates, the data written since the last copy.
- **A site's majority lost stops more than the lost machines.** A
  three-machine site that loses two stops its data services on the third.
  A project whose site must survive two lost machines needs five.
- **A move needs the hardware of two clusters for its time**, and the
  new cluster must hold everything the old one does.

## Related

- [High availability in the app](high-availability-in-the-app.md)
- [Replication and failover](replication-and-failover.md)
- [Leases, self-fencing and generations](leases-and-self-fencing.md)
- [Updates and boot assessment](updates-and-boot-assessment.md)
- [Quorum, consensus and split brain](../foundations/availability/quorum-and-consensus.md)
