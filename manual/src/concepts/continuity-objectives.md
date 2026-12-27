---
type: explanation
area: projects
---

# Continuity objectives in a project

A workload says how important it is in the terms business continuity
management uses: how long it may be down, how quickly it is to be back, how
much data a recovery may lose, what it needs first, and how much harm a
leak or a change of its data does. atomos reads these as facts of the
project, carries each to everything the workload depends on, and prints
every need of every workload and entry with the line it comes from. This
page explains the fields, the standards they come from, how what is not
written is read, and why a database inherits the needs of the workload that uses it.

This page builds on [Continuity objectives](../foundations/availability/continuity-objectives.md),
which explains the four terms of ISO 22300, and on
[the configuration language](the-configuration-language.md), whose
classes of field decide what absence means.

## The fields

A workload writes them beside its other lines, in the standards' own
terms, and a site says when its people work:

```yaml
{{#include ../../listings/projects/continuity-objectives/atomos.project.yaml}}
```

The first three are about time and data, and they are the organisation's
alone: no software can know how long a shop's checkout may be down.
`minimum_access` and `minimum_capacity` say what comes back first -- its
data to be read, or its whole service; a share of its capacity.
`confidentiality` and `integrity` are BSI 200-2's protection needs, each
`normal`, `high` or `very_high`.

A site says when its people work, in `hours`: `monday-friday 07:00-19:00,
saturday 08:00-12:00`, or `always`. An outage counts in hours within them,
which the recommendations of a later part of the continuity model weigh.

## What is derived

**The recovery time** is derived from the tolerable downtime where it is
not written. The recovery begins only once the loss is acted on, and a
lost machine's workloads are replaced no sooner than 85 seconds after it
is lost -- the node-monitor grace period of Kubernetes and its period of
looking, 55 seconds, and the 30 seconds atomos lets a replaceable workload
wait on a machine that is not ready. A written recovery time that is not
shorter than the tolerable downtime is refused, naming both lines: a
recovery that ends no sooner than the harm becomes unacceptable is a plan
to fail, and BSI 200-4 and ISO 22300 ask the recovery time to be shorter.

**Availability's protection need** is never written. BSI 200-2 gives its
categories of protection need as an example an organisation adapts;
atomos fixes the bounds for availability after that example and derives
the need from the tolerable downtime by them -- more than 24 hours
tolerated is `normal`, one hour to 24 is `high`, less than one hour is
`very_high` -- so writing it as well would say one fact twice.

## What is not written

Each field is read one of three ways where it is absent, and `atomos
validate` says which:

- **No objective.** A workload that states no tolerable downtime, recovery
  time or recovery point has none, and nothing is judged against what is
  not there. atomos makes up no organisation's downtime.
- **Assumed conservatively.** The minimum level is assumed to be the whole
  service, `write` and `100%`: a recovery that brings back less than was
  needed is the failure to avoid.
- **The baseline.** The protection needs are `normal`, the category BSI
  200-2's standard protection is built for. That is the standard's own
  starting point, not a guess.

A site's `hours`, absent, are assumed to be `always`: assuming closing
hours would make an outage at night look free.

## What depends carries down

{{#diagram maximum-principle}}

A workload is no more available than what it needs. BSI 200-2 calls
the rule the *maximum principle*: a supporting resource carries the
highest need of everything that depends on it. In a project, a workload
depends on the workloads it `uses` and on the entries that keep its data
-- its database's cluster, its key-value stores, its buckets, its volumes
-- and on what they depend on in turn.

So each workload and entry has an *effective* need for every field: the
strictest of its own and of everything that depends on it. `atomos
validate` prints each with where it comes from:

```text
workload search  tolerable_downtime  4h, from workload shop, which depends on it (BSI 200-2's maximum principle) (:39)
database cluster shop-db  recovery_point  15min, from workload shop, which depends on it (BSI 200-2's maximum principle) (:41)
```

A stricter need written on what is depended on stands, and is carried on
from there. A weaker one is refused at its line, naming the line it falls
short of: a search engine cannot be allowed a day's downtime while the
shop that cannot work without it tolerates four hours. Nothing written is
changed, and nothing is read from another file: the effective need follows
from the lines, as every derivation of atomos does.

A module of atomos is to state the needs of what it ships in the workloads
it constructs -- Identity, the vault and atomos CA at `very_high` -- and
never an organisation's downtime. The rule that carries them is built; no
module constructs a workload yet.

Not yet carried either: what a project's workloads need of atomos's own
services. A shop with a login cannot work without Identity, and its need
belongs on Identity, its database cluster, DNS and the network. Those
dependencies come with the next part of this work; until then
`atomos validate` says of such a service that its need is not derived yet,
never that it is none.

## Caveats

- **Stated is not achieved.** This part reads and carries the objectives.
  What the project can achieve against them -- the recovery time and point
  its servers, sites and measured restores reach -- and what atomos
  recommends or warns of come with the next parts of the continuity model.
- **The detection time is the cluster's.** The 85 seconds are how long a
  lost machine's workloads wait before the cluster replaces them. A recovery that
  needs a person adds that person's response, which a later part derives
  from the site's `hours`.
- **The maximum principle is coarse.** A workload that only reads from
  another still passes its whole need down. Where that is too strict, the
  dependency, not the number, is what to question.

## Related

- [Continuity objectives](../foundations/availability/continuity-objectives.md),
  the four terms and where they come from
- [Copies and the planned move](copies-and-the-planned-move.md), what each kind
  of data achieves
- [Backups](backups.md), the copy a recovery point rests on
