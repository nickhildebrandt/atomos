# 0359 -- The wave plan as data: `atomos-rollout`

**Date:** 2026-12-25 · **Status:** proposed 2026-12-25 by the updatewaves1
block (roadmap M9.20, M9.64, part 1), for the coordinator's review ·
**Paragraphs:** §5, §7, §11e · **Builds on:** Q-385, Q-383,
[0098](0098-versions-pushed-without-a-management-server.md),
[0100](0100-no-implicit-choices.md), the owner's principle of 2026-12-23
04:23 (D-20261223-0423-2, D-20261223-0423-3), M9.60 · **Amended by:**
[0449](0449-the-update-path-machines-fetch-and-the-device-judges.md)
(2026-12-30: items 6 to 9: halts from the machines' reports, the course
carried out by assignments, not pushes; no profile chosen from an intake
item and no deadline of a plan's own, the class computed per machine;
`restart_within(_exploited)` the `updates.restart` block)

## Context

Q-385 (the owner, 2026-12-12) asks for updates rolled out in waves,
"properly orchestrated, a very important feature": a representative
canary, online and in active use, never an offline client; every role
covered, a cluster's majority kept, sites in order, an observation window
and an automatic halt. M9.64 adds that the canary covers every pair of
image and hardware model the version reaches, chosen from the attested
inventory, and that the halt reads boot fall-backs, claims compared with
the cohort not yet updated, and missed arrivals; the observation window is
derived, longest after a firmware wave. The owner's principle of
2026-12-23 04:23 governs what a halt is: atomos detects and warns where
the actual state deviates from the planned one, and never repairs a
deviation by itself.

Two drivers are to carry the waves out: `atomos publish` without a
Management Server (decision 0098), which today pushes one machine hop by
hop, and the executor of `atomos-migrate` (M16.7) with one, which is not
built. The patch pipeline (M24.12) and the deadlines (M9.63) select a
profile; nothing built one.

## Decision

1. **A crate of its own, `atomos-rollout`, pure, on the administrator's
   side**: the plan's types, the function that derives it, its text and
   reader, the state machine that carries it out and the record of its
   course. It reads, pushes and waits for nothing; its drivers do, and
   tell it what they saw. Nothing on a machine links it. It depends on
   `atomos-cryptography` for the plan's SHA-256 and on `atomos-update` for
   the one grammar of a machine's name and a version -- no leaf, then:
   that link brings the updater's own dependencies (`atomos-init`,
   `atomos-vault`, `atomos-image`, `atomos-syscall` and those below them),
   which a driver links too, until the grammar stands in a crate of its
   own.

2. **The plan is one pure function** of the version (its name, whether it
   is a patch or a release, the models it brings firmware for), the fleet
   (each machine's version, image, model, site, cluster, roles, presence
   and whether it is the Management Plane's, as the inventory and the
   project say it; the project's sites in order) and the profile. Its
   text is written one way -- lines of a key and its values, every value
   one spelling -- so that the same inputs give the same plan byte for
   byte, whatever order the machines come in, and a plan read is written
   again as the bytes it was read from. Its digest is the SHA-256 of that
   text: what a signature and the version's manifest name it by.

3. **The waves.** The canary first: machines in use covering every pair
   of image and model and every role of the machines the plan reaches.
   What only machines of clusters stand for is covered first, by an exact
   search within each cluster's limit, so that a cover is found wherever
   one exists; the rest by a greedy cover -- the machine covering most of
   what is uncovered, of equals one outside a cluster, then the first by
   name -- which keeps the set small. Then each site in the project's
   order, its other machines in as many waves as its clusters need. Then
   the Management Plane's machines, last, one to a wave, in the order of
   their sites (M9.60): no canary stands for them, as each is a wave of
   its own after every other machine arrived, its own canary. A machine on
   the version already is named and taken by no wave.

4. **A cluster's majority is kept, counted over its machines online**: a
   wave takes at most as many of a cluster as leave its quorum running --
   more than half of a cluster of three or more, all but one of a pair or
   a single member. This arithmetic stands until M16.9 gives each role its
   disruption budget; the plan then takes the budget.

5. **A machine is left for a later plan, named with why** -- never a
   reason to make no plan for the rest: `newer`, as it runs a newer
   version than the plan's, and no plan takes a machine back (Q-383);
   `absent`, as it is away; `uncovered`, as no canary covers its pair or
   one of its roles -- no machine in use stands for it, and the canary is
   never an idle or offline machine (Q-385), or only machines of clusters
   do, and none within their limits beside the rest of the canary, what
   is covered first taken in order; `quorum`, as its cluster cannot spare
   one of its machines online. The
   version reaches none of them by this plan; the next plan, made when
   they are back or in use, covers them.

6. **Two profiles, as data.** `normal` observes a wave of a patch a day
   and of a release a week; `emergency`, for a version whose intake item
   was urgent, observes every wave an hour (fleet-management-complete
   §4.2.2; the patch pipeline's strand S §4). A wave that holds a model
   the version brings firmware for is observed a week in either -- the
   longest window, as firmware is rarely reversible. A profile names which
   of the project's two deadlines the version is signed with,
   `updates.restart_within` or `updates.restart_within_exploited` (M9.63),
   and holds no value of its own. What halts a rollout is no part of a
   profile: one set, written in every plan's `halts` line, the same in an
   emergency.

   The brief and strand S §4 give the emergency "a short canary window
   (1 h)". The emergency observes **every** wave an hour, not the canary
   alone (the coordinator's ruling of 2026-12-25 on the review's finding
   6): an exploited version's deadline is two days, which cannot hold a
   day for each site's wave after the canary, and the halts, the same as
   in a normal rollout, stand guard over each wave as over the canary.

7. **The halt is a state of the rollout.** Before a wave is pushed, each
   of its machines is seen running the version planned for it, so that
   the claims failing on it before are known. A machine the wave pushed to
   whose boot assessment records that it fell back from the version (M9.1,
   M9.19) -- the machine's own record, never guessed from what the driver
   happened to see; a claim failing on a machine that runs the version,
   where it held on it before or holds on a machine of its image and model
   not yet updated -- and not where every such machine fails it too, a
   fault of them all; a machine not seen before its wave within the
   plan's arrival (an hour, the time `atomos publish` already gives a
   hop); a machine not running the version, proven and marked good,
   within the arrival after the push --
   or after the moment it said it restarts into it, where it waits for its
   people (M9.63); a machine that says it restarts into the version only
   after the version's deadline, which the rollout is begun with as its
   manifest signs it; and a machine on a version the plan does not name for
   it now -- each is a deviation (§11e), and the rollout is halted at it
   before the next wave, whatever the time. A deviation is halted at once:
   there is no threshold. It goes on only by a person's act -- every
   deviation acknowledged by its machine and what deviated -- a machine
   acknowledged as unseen waited for no more until its wave is pushed,
   and awaited like the rest after it; one acknowledged as not arrived or
   fallen back, no more in its wave -- and the current wave observed a
   whole window from that act; or by a new plan.

8. **The driver has no operation to push a machine again, roll one back
   or pass one over.** The rollout hands it one step: the plan's next wave
   to push, each once and in order and only while nothing deviates; a
   wait; or nothing. Rollback is a forward publication (Q-383). The
   executor of `atomos-migrate` takes the same plan and the same steps:
   its level-triggered reconciliation takes only the plan's own next step,
   and a deviation the plan did not intend is warned of, never reconciled.

9. **The course is data.** Every input that changed a rollout -- a
   report, a push, the time, a person's act and the deviations
   acknowledged -- is an entry of its record, written in one text and read
   back as itself, and naming the plan by its digest. A driver started
   again -- `atomos publish` on a laptop through a release's week, the
   executor on another node -- takes the course up from the plan and the
   record: each entry applied again, as when it was made, gives the state
   it stood in, so a wave pushed is known as pushed and handed out no more.
   An entry that does not apply, or changes nothing, makes the record none
   of the plan's; polling that changes nothing adds nothing to it. This is
   what lets the level-triggered executor take the same steps.

> **Amended 2026-12-30** ([decision
> 0449](0449-the-update-path-machines-fetch-and-the-device-judges.md),
> items 2, 7, 8 and 12; D-20261229-2152-3, D-20261229-2152-23,
> D-20261229-2350-5; the coordinator's ruling of 2026-12-30 09:25,
> simpler-r28 point 5 (a) and (d)): **items 6 to 9.** Machines of a
> project with a plane fetch, and nothing is pushed to them: where items
> 7, 8 and 9 say a wave is pushed, its machines are handed their
> assignments (an offer, then an activation, carried on the register's
> stream), and the course's entries are assignments made, held or
> withdrawn, not pushes. A halt comes from the machines' own reports over
> the stream -- a fall-back, a claim against the cohort, a missed arrival
> -- and those failure reports stay in the project (D-20261229-2152-23).
> Item 6's two deadlines, `updates.restart_within` and
> `updates.restart_within_exploited`, become the one `updates.restart`
> block of decision 0449 item 7 (`exploited`, `security`, `ordinary`), and
> the deadline a machine is held to is the `restart_by` it computes itself
> from that block and its own class. Item 6's choice of `emergency` for a
> version whose intake item was urgent, and its profile naming "which of
> the project's two deadlines the version is signed with", are struck by
> decision 0449 item 8: the class is computed per machine from signed
> facts, so no profile is chosen from an intake item and a plan carries no
> urgency and no deadline of its own. A version's waves follow its class
> (decision 0449 item 12: a `security` or `exploited` version proven by
> the canaries' shorter frame, an `ordinary` one by natural restarts), and
> item 7's "version's deadline ... as its manifest signs it" is each
> machine's own `restart_by`; the `restart_by` an assignment carries is
> the plane's view only, which the device compares with its own.

## Consequences

- One plan, one way, for one machine as for a fleet (D-20261223-0423-3).
- The warning a halt raises -- a status item on the machine, a metric for
  Grafana -- is the status model's `Deviation` (02-statusmodel) and the
  metric names' (03-metricnames), neither on develop today: this crate's
  deviation moves onto that one type when it lands, the rollout keeping the
  halt alone. `atomos publish` driving the waves, the report carrying a
  machine's model and its claims, and the QEMU test of an update faulty on
  one model are part 2 of the row (roadmap M9.20).
- What makes two machines' images one for the canary's pairs is the
  driver's to say: the plan takes a name. Read as each machine's own build,
  every single machine is a pair of its own and is its own canary, and a
  project of single machines is one wave; read as what an image carries
  (decision 0264's composition), machines that carry the same programs
  share a canary. Which reading holds is put to the owner in the block's
  report; part 2 builds the one he chooses.

## Alternatives

- **A tolerance before a halt** -- the research's 1 % or two machines after
  the canary wave (fleet-management-complete §4.2.2) -- was not taken: the
  owner's later principle makes every deviation a warning, and a halt
  costs a person's acknowledgement, not a rollback.
- **An idle canary where no machine of a pair is in use**, for an
  emergency above all, was not taken: Q-385's words exclude it. Such
  machines are left `uncovered`; the question is put to the owner in the
  block's report.
- **No plan at all where one machine cannot be planned** -- the first
  form of this crate -- was not taken: one laptop away, or one idle model,
  would have held a whole fleet's update back. A machine left is named in
  the plan, with why.
- **The plan inside `atomos-update`** was not taken: that crate is the
  machine's updater, and a fleet's plan is no part of what a machine
  runs.
