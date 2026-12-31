---
type: explanation
---

# Continuity objectives

How much redundancy a service needs is not a technical question. It
depends on what an outage costs the organisation that runs it, and how
much data it can afford to lose. Business continuity management asks
exactly that, and names the answers with four terms: the maximum tolerable
period of disruption, the recovery time objective, the recovery point
objective and the minimum business continuity objective. This page
explains each of them, how they relate, where they come from in the
standards, and how a technical design is held to them.

This page builds on [Availability and failure domains](availability-and-failure-domains.md)
and [Synchronous and asynchronous replication](replication.md).

## From the business, not the machine

ISO 22301 is the international standard for business continuity
management systems; ISO 22300 defines its vocabulary, and ISO/TS 22317
describes the *business impact analysis* that produces the numbers. In
Germany the BSI's standard 200-4 applies the same ideas to public bodies
and companies. All of them start from the same place: an organisation
lists its activities, asks what happens to each when it stops, and how
the harm grows with time -- lost revenue, missed legal deadlines, harm to
people, lost trust. Only then does it ask what the technology has to
deliver.

This order matters. A team that starts from the technology asks how many
nines it can build, and gets an answer nobody can judge. A team that
starts from the business asks "how long can payroll be down before it
hurts?" and gets an answer that the technology can be measured against.

## The four terms

{{#diagram continuity-objectives}}

**Maximum tolerable period of disruption (MTPD).** The time after which
the impact of a disruption to an activity becomes unacceptable: the point
of no return. ISO 22301 asks for it per activity in the business impact
analysis. Its unit is time, and its value is the business's own: hours for
a shop's checkout, days for an archive, minutes for an emergency service.

**Recovery time objective (RTO).** The time within which an activity, or
the system it needs, is to be resumed after a disruption. It is a target
the organisation sets, and it has to be shorter than the MTPD, with room
for what can go wrong in a recovery. An RTO longer than the MTPD is a plan
to fail.

**Recovery point objective (RPO).** The point in time to which data must
be restored, which says how much data, measured as time, may be lost. An
RPO of one hour means that a recovery may lose at most the last hour's
writes. It is set by asking what it costs to enter, recreate or forgo that
much data.

**Minimum business continuity objective (MBCO).** The minimum level of
service that is acceptable during a disruption: perhaps half the
checkouts, read access without writes, or the ten most important users
only. It accepts that a recovery may start small, and it makes it possible
to plan the reduced service instead of only the full one.

The four describe two axes. MTPD and RTO are about **time**: how long the
service is down. RPO is about **data**: how far back the recovery goes.
MBCO is about **capacity**: how much of the service comes back first.

## What the terms demand of the technology

Each objective translates into a technical requirement that can be
checked:

| Objective | Met by | Checked by |
| --- | --- | --- |
| RPO of a day | a nightly backup | the age of the newest backup |
| RPO of minutes | frequent snapshots, or asynchronous replication | the measured replication lag |
| RPO of zero | synchronous replication | the replica's acknowledgement of every write |
| RTO of hours | a restore from backup onto new hardware | a timed restore test |
| RTO of minutes | a warm standby that is promoted | a timed failover test |
| RTO of seconds | a hot standby with automatic takeover | a failover drill under load |
| MBCO | capacity for the reduced service at the standby | a load test of the standby |

The RTO is the hardest to be honest about, because a recovery is more than
a restore. It includes the time to notice the failure, to decide to act,
to reach the people who act, to restore the data, to check it, and to send
the users back. A restore that takes twenty minutes on a test bench can
take five hours at night.

### Dependencies

An activity is no more available than what it depends on. If payroll needs
the database, the directory and the network, each of those needs an RTO at
least as short as payroll's. The BSI calls this the *maximum principle*:
a component inherits the highest protection need of everything that
depends on it. A continuity plan therefore follows the dependencies down to
the infrastructure, and a short RTO for an app is worthless when the
network beneath it has none.

### Cost

Each step down in RTO or RPO costs more: a second server, a second site, a
faster link, synchronous replication, people on call. Continuity
management weighs that cost against the expected harm. A measure is worth
it when the outage time it removes, multiplied by what an hour of outage
costs and by how likely the outage is, exceeds what the measure costs a
year. The objectives are the result of that weighing, not a wish list.

## Caveats

- **Objectives are only as good as their tests.** An RTO that nobody has
  timed is a guess. ISO 22301 asks for exercises and tests for that
  reason, and a restore test that fails is the cheapest discovery an
  organisation can make.
- **The numbers move.** An MTPD in the last week of the month, before a
  tax deadline or during a sales season, is shorter than in a quiet week.
  Objectives are set for the worst time, or the plan states when they
  hold.
- **An RPO of zero has a price on every write.** It requires synchronous
  replication, which slows every commit by a round trip, and stops writes
  when the replica is unreachable, as
  [Synchronous and asynchronous replication](replication.md) explains.
- **Redundancy is no recovery plan.** Replication protects against a lost
  machine; it copies a deletion or an encryption by ransomware at once.
  Every objective also needs a recovery from a copy that the failure could
  not reach.
- **People are part of the RTO.** A plan that needs a particular person at
  three in the morning has the RTO of that person's sleep.

## Where atomos uses it

- atomos's continuity model takes the standard terms as the fields of a
  workload -- the tolerable downtime, the recovery time, the recovery
  point, the minimum access and capacity, and BSI 200-2's protection needs
  -- and carries each to everything the workload depends on by the
  maximum principle, as
  [Continuity objectives in a project](../../concepts/continuity-objectives.md)
  explains. What the project can achieve against them, and which measures
  pay for themselves, are planned.
- The recovery point of a replicated volume is the interval of its copies
  and the time a send takes, which atomos shows for each service, as
  [Copies and the planned move](../../concepts/copies-and-the-planned-move.md)
  explains.
- Backups are the copy a failure of the running system cannot reach, and
  their restore is what a recovery time is measured against, as
  [Backups](../../concepts/backups.md) describes.

## Specifications

- [ISO 22301:2019](https://www.iso.org/standard/75106.html), *Security and
  resilience, business continuity management systems, requirements*
- [ISO 22300:2021](https://www.iso.org/standard/77008.html), *Security and
  resilience, vocabulary*, which defines MTPD, RTO, RPO and MBCO
- [ISO/TS 22317:2021](https://www.iso.org/standard/79000.html), *Security
  and resilience, business continuity management systems, guidelines for
  business impact analysis*

## Related

- [Availability and failure domains](availability-and-failure-domains.md),
  what an availability figure means
- [Synchronous and asynchronous replication](replication.md), what each
  recovery point costs
- [Quorum, consensus and split brain](quorum-and-consensus.md), what an
  automatic takeover needs
- [Snapshots, send and receive](../storage/snapshots-and-replication.md),
  the copies a recovery point rests on
