# 0431 -- An application's copies follow its load, within the bounds the project writes

**Date:** 2026-12-28 · **Status:** accepted: copies added under load and
given back afterwards, within a bound the operator sets, by load (pg-3 (a)),
the project setting the frame and atomos doing the rest, the owner's
(dictated, 2026-12-27 15:55, D-20261227-1555-10); the copies above the
fewest giving way to another workload's fewest, the owner's answer
through the coordinator (2026-12-28 12:05); the fields, Kubernetes'
autoscaler and its figures the builder's (block morecopies); the bounds
built, in the configuration, the cluster's objects and the dashboard --
nothing has yet shown a copy added under load, which waits for k3s's
metrics server and the cluster's images (roadmap M5.9, M5.35, M5.272) ·
**Paragraphs:** §3, §5, §12 ·
**Research:** atomos-coordination `research/platform-services.md` §4.3,
§5.14 · **Amends:** [0278](0278-every-workload-observed-by-declaration.md)
(section 4's table: a section of the copies, point 7)

## Context

A workload's copies were one count the project wrote, `replicas`, and
research `platform-services.md` §5.15 listed scaling among what is
written and changes only by publishing. The owner asked what atomos, as a
small cloud of its own, should offer besides, and question pg-3 put a
case: a web shop on Black Friday, which suddenly gets many visitors -- should
atomos start more copies by itself and fewer afterwards, the operator
writing beforehand how many at most -- by load (a), not at all (b), or by
visitors too, with a further component (c). The owner answered (a), in
German, here in English: "If a web shop suddenly gets many visitors,
atomos starts more copies of the program, quite right, and ends them again
afterwards. The operator sets the upper bound, in any case ... atomos
should do a great deal automatically and bring the best defaults, so that
one can practically never shoot oneself in the foot. But exactly: the
atomos project is where the frame is set." The newest word wins over
§5.15's: the count between the bounds is a runtime consequence now, never
an act.

## Decision

1. **The project writes the frame.** `workloads.replicas` gives way to two
   choices of a workload that mounts no volume: `minimum_replicas`, the
   fewest copies that run however idle it is (2 recommended: one serves
   while the other restarts, the owner, 2026-12-20), and
   `maximum_replicas`, the most however busy it is, at least the fewest --
   the operator's bound, which nothing recommends. Both are refused
   unwritten, 0 refused, the most below the fewest refused as a
   contradiction of the two lines. Written equal, they are a fixed count.
   The removed key is no case of its own: its meaning went to the two, so
   a file that writes it is refused as a key nobody knows, offered the
   keys its block takes (decision 0082).
2. **State on one volume is refused with a sentence.** A workload that
   mounts a volume runs once, where the volume is, and copies sharing one
   volume cannot be (the owner, 2026-12-20; decision 0378): either bound
   written beside a mount is refused at its line, the mount named, saying
   it gets no more copies under load either and that the way to them is
   its state in a database, a key-value store or a bucket.
3. **Kubernetes' own means.** Every workload that mounts no volume is
   given a `HorizontalPodAutoscaler` (`autoscaling/v2`) of its Deployment,
   which k3s's controller manager runs, a fixed count included -- the
   same autoscaler, its fewest its most. Its Deployment writes no count,
   as Kubernetes asks of a scaled object's manifest, so that the applier,
   which lays the file again at every start, never sets the count back.
   And no Deployment ever writes one, because an apply against the record
   of what it laid before would set a count it laid then and lays no more
   to the default, one copy, until the autoscaler's next round raised it
   again (Kubernetes' guide to moving a Deployment under an autoscaler):
   so a fixed count that comes to follow the load loses none of its
   copies. A Deployment made anew -- a new workload, or one whose
   namespace changed -- starts as Kubernetes starts every Deployment
   without a count, with one copy, and its autoscaler raises it to the
   fewest in its first round, within fifteen seconds.
   No component beyond what k3s ships (pg-3 (c) was not chosen). What
   each copy uses comes from k3s's metrics server, which is disabled
   until the cluster's images come by digest (decision 0148, Q-550 (c):
   none of what k3s would pull runs before) and is to be enabled with
   them, as roadmap M5.272 asks of M5.9. Until then the autoscaler holds
   the count within the bounds -- raising it to the fewest, bringing it
   back to the most -- and between them changes nothing.
4. **By processor and memory use, one figure for all.** A copy asks for no
   processor time of its own, so the processor is held to an amount: on
   average 600 thousandths of a core a copy -- a copy reckoned one core's
   worth, as Cloud Run's instances are by default, kept at six tenths of
   it, the target Cloud Run and App Engine both keep their instances'
   processor use at by default. Memory is held to a share of
   what a copy asks for, which is its limit too: 80 %, so that with
   Kubernetes' tolerance of a tenth copies are added above 88 % and given
   back below 72 %, before the kernel ends a copy at its limit. A runtime
   whose steady heap stays above 72 % of its limit, whatever its load, is
   held at its most, since more copies do not shrink a heap: the
   dashboard shows it there, and its `memory` written larger gives the
   copies back. The figures are atomos's, the same for every
   workload, never settings.
5. **No flapping.** Copies are added once four of the autoscaler's
   fifteen-second rounds agree (a window of 60 s going up: a burst shorter
   than a copy takes to start adds none), doubling or four more, whichever
   is more, every fifteen seconds; they are given back after five minutes
   at the highest of the recommendations in them (Kubernetes' own window
   going down), half of them a minute at most. Each figure is written in
   the object, so that it is read where it acts and never Kubernetes'
   default by omission.
6. **Never past what the machines carry beside their reserves.** The
   scheduler starts a copy only where its memory request -- its limit too
   -- fits a node's allocatable memory: the machine's memory less what it
   keeps for itself (`system-reserved`), for k3s (`kube-reserved`) and the
   eviction threshold, each worked out per machine (decision 0148). A copy
   that fits nowhere stays pending and takes nothing from what runs; a lost
   machine's copies are started on the others as far as they have room,
   each workload's fewest before any workload's copies above them (point
   9).
   `validate` prints the memory the scheduler spreads at the most copies.
7. **The monitoring shows each change and says when a bound is reached.**
   The workload's generated dashboard (decision 0278, which this amends by
   the section) has a row of its copies wherever its autoscaler holds
   them, a fixed count too: how many run and how many the load
   asks for, between the fewest and the most, each change a step; "At its
   most", 1 while the load asks for more than `maximum_replicas` (all of
   them running, and a use the autoscaler measures above its target by
   more than Kubernetes' tolerance of a tenth, the controller's default,
   which k3s leaves as it is -- within it the autoscaler would add no copy
   even below its most; never Kubernetes' `ScalingLimited`, which a fixed
   count idling at its fewest, its most too, has as well); and "Copies
   without room", the copies the scheduler cannot place, for want of room
   or of a machine they may run on -- each from
   kube-state-metrics, with the "not assessable" companion of every panel.
   An alert of either is the alert catalogue's per workload (roadmap
   M5.99), which is not built.
8. **What a person may do by hand** stays: a scale of a workload's
   Deployment is a subresource the admission policy leaves alone; the
   autoscaler brings a count outside the bounds back in its next round,
   and once it scales by load, sets the count the load asks again. A
   scale to 0 is the exception, as Kubernetes makes it: the autoscaler
   stands aside while its Deployment runs none, so that an administrator
   may stop a workload, until a scale above 0 hands the count back. A
   `HorizontalPodAutoscaler` written by hand into a workload's namespace is
   refused as every kind the applier writes is (roadmap M5.88).
9. **The copies above the fewest give way.** Once a machine is lost and
   the others cannot carry every copy, a workload's copies above its
   fewest give way to another workload's fewest: the fewest is what a
   person asked for and must run, the copies above are extra (the owner's
   answer through the coordinator, 2026-12-28 12:05). Not built:
   Kubernetes' scheduling priority is a pod's, the same for every copy of
   one Deployment, so the copies above the fewest need a place of their
   own below the fewest, which roadmap M5.272 builds with its claim -- two
   workloads, one scaled to its most, a machine lost, both keep their
   fewest -- and the claim's breaker, the copies above the fewest placed
   as the fewest are, so that the scaled one's extra copies keep the
   room.

## Alternatives

- **Visitors (requests a second) as the measure** -- pg-3 (c): needs
  KEDA or a custom metrics adapter, a component k3s does not ship; not
  chosen by the owner.
- **A processor request per copy and a share of it as the target**: the
  common form, but a copy asks for no processor time (the project writes
  its memory alone, and a derived request would be a figure invented for
  every workload that also changes where the scheduler places it); an
  amount needs no request and says the same for a copy reckoned one core.
- **A fixed count as the Deployment's own `replicas`, an autoscaler only
  where the bounds differ**: one object fewer for a fixed workload, but
  the count leaves the applied file when the bounds come apart, and the
  apply sets it to one copy until the autoscaler's next round -- an
  outage of a workload under load at the moment its operator lets it
  grow.
- **Kubernetes' defaults by omission**: the same behaviour going down, but
  an immediate scale-up on any fifteen-second burst and every copy given
  back at once; and defaults that move with a release, read nowhere in
  the object.
- **A bound derived from the machines' memory at build time**: the project
  holds no record of a machine's hardware (Q-505); the scheduler knows
  each node's allocatable memory where it acts, which is the bound that
  holds.

## Consequences

- Every project with a workload writes two lines where it wrote one; a
  fixed count is the two equal, and carries an autoscaler too.
- The copies of a workload with its state on a volume never follow its
  load; a project that wants that moves the state into an entry that is
  shared.
- What remains: k3s's metrics server and kube-state-metrics, both with the
  cluster's images (M5.9, M7.26); the QEMU claims of load up and down, the
  bound reached under load and a machine lost meanwhile, which need pods to
  run (roadmap M5.272) -- that k3s's controller holds the copies within the
  bounds is claimed already, without a pod (`k3s:workload_bounds`); an alert
  per workload (M5.99); the copies above the fewest giving way (point 9).
  Until those, nothing has shown a copy added under load: what is built
  is the bounds.
