# 0127 -- Volumes replicated by atomos

**Date:** 2026-12-20 · **Status:** amended 2026-12-28 by 0420 (below); accepted 2026-12-20: replication of the
volumes that do not replicate themselves, its failover and its drain by the
owner's voice (F10, 03:35 to 03:50), its automatic failover taken back by
him 2026-12-26 (D-20261226-1644, -1658, -1658-2); the design reviewed independently (the research report
`replication-review`, its §2.4 and §7); the mechanisms, the timing and the proof the builder's. Built:
the decisions, as a library, and their model check. Not built: the node
agent, the copy programs, the CSI driver, the configuration, the claims and
the virtual-machine tests, which wait for k3s (M5.1), the workload schema
(M5.87) and the CSI driver (M19.29) · **Amends:** [0084](0084-the-continuity-model.md)'s
synchronous option across sites, struck (roadmap M5.39 dropped) ·
**Paragraphs:** §5, §7 · **Amended by:**
[0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
(2026-12-28: rule 2's site token raised by the standing's takeover too;
rules 3 and 4 lifted to the site's standing for workloads of the project
where three or more sites vote)

> **Amended 2026-12-28** by
> [decision 0420](0420-losing-sites-the-majority-heals-a-cut-site-writes-what-it-owns-one-person-decides-the-rest.md)
> (the owner, D-20261227-1930, -1930-2 and -2253). **Rule 2's site token**
> is raised by the site's standing when it moves to the majority by itself
> (D-20261227-1930), as well as by a person's declaration where no
> majority remains. **Rules 3 and 4 hold at the site's level** for a
> workload of the project in a project of three or more sites (with two
> there is no majority without the other site, so nothing is taken over by
> itself across sites: the site that holds a workload's writer runs it on
> through a cut, and the other site starts it only after a person's
> declaration, which is the fence), the
> standing's period `T_s`, drift bound `e` and
> margin `m` in the places of `L`, `d` and `m_stop` (no `m_take` at the
> site's level): its holder at a cut site believes it holds for
> `T_s(1 - e) - m` after its last confirmed round, on its own boot clock,
> and fences itself a watchdog's interval before that (the workload's
> cgroup killed, its volume quiesced read-only, a database instance
> demoted), while no other site starts it before `T_s(1 + e)` without the
> holder's renewal; this record's arithmetic -- the belief, the margins,
> the drift bound and `2 m_stop <= w` -- is the fence's. **A volume
> this record replicates is still never started elsewhere from its copy by
> itself after an unplanned failure**, inside a site or between sites: one
> person with `full` starts it, after a preview of the copy's age and what
> would be lost (D-20261227-2253); a planned move goes by itself (rule 8).
> What rules 3 to 7 mean inside a site, rule by rule, is the removal
> block's (47-moveremoval; roadmap M5.114, M5.115) to write.

**Amended 2026-12-23** (roleout; D-20261223-0828, the owner: a kind of machine cannot be known and nothing is built on it): machines and
cluster nodes are counted as such, not as "servers".

> **Read with** (2026-12-25, roadmap M5.121): this is the record of the
> copies and the planned move of the high-availability model. The model is
> [decision 0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md),
> whose class C is the volumes this record replicates; the volumes are
> those [decision 0378](0378-a-workload-keeps-durable-state-only-in-a-platform-service-or-an-acknowledged-volume.md)
> lets a workload acknowledge, and a VM set's zvol ([decision
> 0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md));
> the site token of rule 2 is raised by the administrators' command that
> starts a workload at another site (D-20261226-1658-2; roadmap M5.30,
> [decision 0081](0081-the-site-switch-by-majority.md)).

## Context

Databases and the S3 store replicate themselves (CloudNativePG, the S3's
three copies). What does not -- a single-instance application's
acknowledged local volume, a virtual machine's zvol -- the owner decided on
2026-12-20 that atomos replicates itself: a local snapshot every 15
minutes, an incremental raw ZFS send to another machine of the site and to
other sites, automatic failover where three nodes or sites can form a
majority, manual with two, and a planned move -- stop, final snapshot,
start elsewhere -- that loses nothing. Each volume has exactly one
replication path, chosen by its storage class; across sites there is no
synchronous variant. The data movement is atomos's own code: syncoid is
Perl, which no image carries, and a second replication path beside the
backup's raw sends would be two ways of one thing.

The hard part is not the send. It is that two machines must never write
one volume, through every partition, pause, hang, clock fault and lost
answer, while a machine that merely reads the network badly must not cause
a failover. The review settled the mechanism: one Kubernetes Lease per
workload, held by the node agent rather than the pod, its
`leaseTransitions` the fencing token, every belief measured on the boot
clock. This decision fixes the rules precisely enough to prove them, and
proves them.

## Decision

1. **The decisions are a leaf crate, `atomos-replication`, that decides and
   does nothing.** No process, no file, no clock read, no Kubernetes
   client: the node agent `atomos-holder` feeds it what it reads -- the
   Lease, Kubernetes' verdict on the holder's node, the copies the machines
   report, its boot clock -- and carries out the actions it returns. So the
   agent that ships, the program a copy is pulled by and the model check
   run one function each.

2. **The fencing token is the generation**: the pair (site token, in-site
   generation), compared in that order. The in-site generation is the
   Lease's `leaseTransitions`, which a ValidatingAdmissionPolicy keeps
   rising by exactly one with every new holder and unchanged otherwise;
   the site token is the site's standing's (M5.30) and nought until it is
   built. Every snapshot carries it as the user property
   `atomos:generation`, written `<site>.<in-site>` in canonical decimal --
   no sign, no leading nought, the in-site part at most 2^31 - 1 as
   Kubernetes' `int32` holds it -- and read back by one reader, which a
   fuzz target holds to its grammar.

3. **A holder believes it holds for `L(1 - d) - m_stop` after it sent the
   renewal that confirmed it, on `CLOCK_BOOTTIME`.** A successor takes
   over only after it has itself seen the record unchanged for
   `L(1 + d) + m_take` on its own boot clock. Between the holder's stop
   and the successor's start there is then always `m_take / (1 + d)` of
   real time. The standard: Lease `L` 15 s, renewed every 5 s, margins
   `m_stop` and `m_take` 1 s, watchdog `w` 2 s, drift `d` 1000 parts per
   million -- a belief of 13.985 s, an outage of 6.985 s ridden out, a
   takeover after 16.015 s. A timing that is unsound -- a belief no longer
   than the renewal interval, a watchdog no shorter than the belief beyond
   a renewal, a stop longer than half the watchdog, a nought -- is refused
   before an agent starts.

4. **The holder holds, and pings its watchdog, only while its belief lasts
   the watchdog's interval more -- and fences itself the moment it may
   hold no more**, a watchdog's interval before the belief ends, not at
   its end. A hung agent is killed by systemd, its workload with it, no
   later than the belief ends, because it was last pinged when a whole
   watchdog interval of belief remained. A healthy one fences itself first:
   its workload killed (`cgroup.kill`) within half the watchdog's interval,
   then the volume quiesced while it pings again -- so the watchdog never
   kills a healthy agent, which the review found it always would on
   expiry when the fence waited for the belief's end. The review's rule,
   `w < m_stop`, contradicted its own standard; this one asks
   `2 m_stop <= w`, the other half for the agent's own lateness: the node
   agent ticks the decision at least twice a watchdog's interval, and on
   timers of `CLOCK_BOOTTIME` at every renewal's time and at the moment it
   may hold no more.

5. **A takeover needs four things at once**: Kubernetes declared the
   holder's node lost; the record seen unchanged for the takeover wait;
   no machine reports a newer copy than the successor's own (the holder's
   own report does not count); and a compare-and-swap on the record's
   `resourceVersion`, raising the generation by one. A record no holder
   names -- one never taken -- is taken without the verdict and the wait.
   A successor never acts on expiry alone.
   **Amended 2026-12-25** (staleleader, roadmap M5.181; the builder's
   mechanism): the copies are weighed only as the machines answer a
   question the successor asks once the first two hold -- each machine's
   own word on its pool, heard within a watchdog's interval of asking --
   never as a watch or a cache held them, and the compare-and-swap is sent
   on hearing them. The record and the verdict may be read at any age: the
   compare-and-swap fails where the record moved, and a verdict is one on
   the record it came with. The newest copy is an absence -- no machine
   reports a newer one -- which a stale read cannot vouch for and no write
   fences: rule 12's draws found a successor whose watch had stopped take
   over behind a copy reported newer by the time its compare-and-swap was
   applied. The question and its answers travel through the cluster's API,
   as the Lease does, so that a machine that cannot reach the API is
   silent to it, as it could take nothing over itself; each answer names
   the question it answers. Raft's read index orders a read the same way,
   after a round of answers to a question sent after the read arrived, but
   waits for a majority; this question waits for none, as a machine silent
   when asked is silent to the takeover (rule 11). Carrying the reports on
   the Lease, so that one compare-and-swap fences both, was weighed and
   not taken: a report kept there outlives its machine's silence, so rule
   11's takeover behind a silent newer copy would need the silence written
   to the Lease as well, each a write on the record the holder renews by
   compare-and-swap. Each answer is a promise (rule 12's amendment of
   2026-12-25).

6. **Every stop is followed by quiescing the volume, and every start
   begins with it, so that no copy is ever received by `zfs receive -F`.**
   Quiescing sets
   the volume's datasets read-only and snapshots whatever was written since
   the newest snapshot: after a fence's kill, by the agent itself; after a
   watchdog's kill, by the agent started anew, as its first step, before
   it reads the Lease. A former holder's last writes are so always in a
   snapshot of its own generation, which the new holder never had: the
   copy it becomes sets that tail aside (rule 9) and never rolls it back.
   A copy is pulled into only while its agent is a quiesced copy.
   **Amended 2026-12-25** (staleleader, roadmap M5.181; archreview-r42
   R42-16 item 4): called quiescing, the storage word for bringing a
   volume to rest at a consistent snapshot, where it was called a seal --
   which names the TPM's binding and authenticated encryption in atomos
   (the manual's terminology, *sealing*); the rule is unchanged.

7. **The agent confirms before it promotes, and only a write that moved
   the record buys belief.** A starting agent the Lease names writes the
   record again and promotes only on the answer; an answer that leaves
   less than a watchdog's interval of the belief it bought -- the machine
   frozen or its agent hung between the write and its answer -- promotes
   nothing: the agent watches again, and confirms anew where the Lease
   still names it. The API server leaves a record written as it was
   untouched and answers success with the version it had, which no
   successor sees as a change: the node agent writes the Lease's
   `renewTime` with every write, so that none is unchanged, and the
   decision takes an answer with the version the write expected for a
   conflict. A holder takes an answer only for the write it awaits,
   matched by the moment it was asked at. A renewal answered with a
   conflict or lost leaves the holder without a version, and it renews no
   more until it reads the record again; its belief runs out on its own
   clock. A record of an older generation than the holder's own is a
   stale read -- the admission policy only ever raises it -- and changes
   nothing. Every moment handed in is the boot clock's: a write's read
   before its request leaves, a read's after its response arrived, so that
   a belief starts no later and a record's age no earlier than the truth.
   **Amended 2026-12-25** (staleleader, the fix round of roadmap M5.181):
   before it writes the record again, the agent asks the machines for
   their copies -- about no holder, so that nobody promises anything -- and
   confirms only where its copy is the newest they answer; where another's
   is newer, it releases the Lease (rule 12's amendment of 2026-12-25).

8. **The drain moves a volume without loss**: the holder stops its
   workload, takes a final snapshot, asks the target to pull it, and hands
   the Lease over in one compare-and-swap only once the target reports
   that snapshot as its newest. A drain that does not reach its handover
   within its bound restarts the workload where it was. A handover whose
   answer was lost is settled by the next read -- the record names the
   target, and the holder demotes itself; another, and it fences itself;
   still itself, and it writes the handover again -- or by a renewal
   written after it, which proves it was not applied and never will be:
   the drain returns to the pull, and to its bound.
   **Amended 2026-12-25** (staleleader, roadmap M5.181): the target's
   report is its answer to a question the holder asks, as rule 5's
   amendment has the copies answer a successor's, heard within a
   watchdog's interval; a holder asks while no write of its own is out.

9. **Copies are pulled, never pushed, and only from the Lease's holder.**
   A pull is refused where the source is not the holder the Lease names,
   lists a generation below the Lease's or below the highest the copy has
   received, or contradicts itself. It is planned from both sides'
   snapshots by GUID, which a raw send keeps: incremental from the newest
   common snapshot with every snapshot between (`zfs send -w -I`), whole
   for a seed, and **diverged** where the copy holds snapshots the holder
   never had -- the dataset set aside whole as
   `atomos-diverged/<volume>-g<generation>`, never rolled back, the copy
   received anew as a clone of the common snapshot. A copy's datasets are
   received `readonly=on`, `canmount=noauto` (`volmode=none` for a zvol)
   and `primarycache=metadata`; a successor promotes its copy to
   `readonly=off`, `primarycache=all` (`volmode=dev`).
   **Amended 2026-12-30** (boundedhighest, roadmap M2.41): a pull is
   refused as well where the source lists a generation above the Lease's
   -- one no Lease gave, which a copy keeping it as the highest received
   would refuse every later holder by -- so that the highest a copy or the
   hub keeps is never above a Lease's (CONTRIBUTING §12, C-KEPT-1;
   REQ-REPLICATION-23).

10. **One thinning grid on every holder and every copy**: every snapshot of
   the last hour, the oldest of each quarter hour of the last day, the
   oldest of each UTC day of the last fourteen; the newest and any dated
   in the future always kept, and ages counted from the newest snapshot
   where the clock is later, so that a machine that took no snapshot for
   a while, or whose clock jumped forward, thins nothing before its next
   snapshot. A jump forward that a snapshot then carries is thinned by as
   though the time had passed; holding a snapshot's time to the boot clock
   is the copy programs' (M10.40).
   The buckets are aligned to the epoch, so a holder and its copies keep
   the same snapshots of the past; the newest snapshot common with each
   copy, and what a send holds, the caller keeps besides, so that an
   incremental send always finds a common one.
   **Amended 2026-12-25** (M10.40 part 1, block copypath1; the coordinator's
   ruling on its review): the grid judges a snapshot by its date only where
   the boot clock vouches for it -- no later than an earlier vouched
   snapshot of the same boot and its boot clock's time since allow, at the
   fastest the clock runs, and no earlier than the chain's newest vouched
   date -- and keeps every other snapshot, held as the grid keeps one dated
   after now, never counting ages from it, until a vouched snapshot of a
   later boot follows it (`atomos_replication::retention::kept_in_chain`).
   A date moved back to the boot clock's bound was weighed and refused: a
   boot whose clock was not yet set would date all of itself by a wrong
   anchor, and the grid would thin it by dates nobody can vouch for. The
   cost is kept snapshots: a clock that jumped forward keeps every snapshot
   of its boot after the jump until the next boot, and only a time the
   machine can trust ([decision 0207](0207-the-time-service.md)) ends that
   sooner.

11. **The interval is a central default per scope, with a per-service
    override, and each service's worst loss is shown** -- the owner's
    decision (F10). The defaults are 5 minutes to a copy in the site and
    15 to another site; the numbers are open
    ([Q-526](../QUESTIONS.md#settled)). A service overrides each scope
    apart, by a recovery point its interval is derived from: the recovery
    point less the measured transfer, in whole minutes and never below one
    minute -- a recovery point the transfer leaves no minute for is
    refused with what is achievable. One scope's override never moves the
    other's interval: a looser target across sites never stretches the
    copy in the site. The worst loss shown for a scope is its interval plus
    its transfer, where the copies keep up; a copy that lags may take over
    further behind when its newer siblings are silent, which the lag each
    copy shows and its alert (M5.38) say.

12. **The rules are proved, each one needed.** The model check runs the
    shipped agent on three machines, systemd's watchdog over every agent,
    under every single fault -- partition, freeze, a hung agent, a lagging
    copy, lost answers, a silent kubelet, stale reads, a stepped wall
    clock -- beginning at each of eight ticks and lasting every span, at
    every combination of clock rates at the drift's bound; every pair of
    faults on a coarser grid; and every drain, alone and with each fault.
    Where two machines write in one tick, every order the API may apply
    them in is followed, and a write that changes nothing is a no-op, as
    the API server makes it. It holds nine properties: one writer at every
    tick, but for a machine resumed from a freeze while its workload is
    being stopped in the tick it resumed; a takeover only of a holder whose
    node was declared lost since the record was written; no older copy
    promoted; a drain loses nothing; the token only rises; no copy pulls a
    lower generation; where every fault has ended by the tenth tick, a
    machine serving at the horizon; no healthy agent killed by its
    watchdog; and no copy received over writes no snapshot holds -- never
    `zfs receive -F`. And seventeen mutants, each one rule taken away --
    the self-fence, the fence a watchdog's time early (with the pings to
    the belief's end, or without), the quiescing at a start and at a
    fence, the verdict, the wait, the boot clock, the drift and margins
    (client-go's rule), the compare-and-swap, the admission policy with
    it, the confirmation, the token on the data path, the newest-copy
    rule, the pulled final snapshot, the `renewTime`, the check of an
    answered version with it -- each break the property it protects. The
    figures are [measurement 0113](../measurements/0113-the-replication-model-check.md).

    **Amended 2026-12-23** (faultsimulation, roadmap M0.139; the builder's
    proof): the model check runs on `atomos_testkit::simulation` and meets
    two faults more -- a partition of a majority, whose two machines are
    cut off at once, and a kill of an agent with its workload, started
    anew when the fault ends; the wall-clock mutant's clock steps back as
    well as ahead, by the kit's stepped reading -- and, beside the
    exhaustive grid, schedules of up to four faults drawn by seed, a
    failing seed named with its commit and run alone again by
    `ATOMOS_SIMULATION_SEED`. Property 6 is held as rule 9 says it: no
    copy pulls from a source that lists a generation below the highest it
    has received; a drawn drain reaches rule 9's diverged pull, where a
    copy legitimately sets aside what the new holder never had. The nine
    properties are the specification's REQ-REPLICATION-1 to 9. The draws
    found rule 5 broken under stale reads: the compare-and-swap fences the
    record, not the copies' reports weighed beside it, so a successor that
    read them before a newer copy reappeared takes over behind it (roadmap
    M5.181; mended by rule 5's amendment of 2026-12-25, whose mutant -- the
    copies weighed as the watches held them -- breaks property 3 under the
    schedules the draws found, written out, and whose shipped rules keep
    every property through four million drawn seeds). The steps are the
    wall clock's alone: the shipped agent reads the boot clock, and the
    kit's rates hold it only running -- the boot clock that stands still
    across a hypervisor's pause (rule 13) is not simulated (roadmap M0.139,
    left).

    **Amended 2026-12-25** (staleleader, the fix round of roadmap M5.181;
    the coordinator's ruling on the independent review): **an answer to a
    takeover's question is a promise**, as a vote is in Raft, which grants
    one vote a term and keeps to it so that no two leaders are elected on
    it. Between an answer and the takeover's application, the former holder
    -- fenced, its final snapshot taken -- may still serve that snapshot
    while the Lease names it; a copy that received it would be newer than
    its answer, and the takeover applied behind it. So the machine that
    answers receives nothing from the holder the question named until a
    watchdog's interval after its answer, stretched by the drift so that it
    outlasts the successor's window on any two clocks, `w/(1 - d)·(1 + d)`
    on its own (`Timing::promise`); a receive from that holder under way is
    aborted before the pool is read for the answer, and every receive is
    held to the promise as it commits. The successor promotes on its
    takeover's own answer only where it hears it within its question's
    watchdog's interval -- applied, then, while every answer binds; a
    takeover answered later or not at all is confirmed as a restart and a
    handover are (rule 7's amendment), only on the machines' answers to a
    question of its own, which weighs every copy, the former holder's among
    them, and where another's copy is newer the Lease is released -- left
    to nobody, one generation on -- for the newest to take at once, as a
    record no holder names is taken (rule 5). A node agent started anew has
    forgotten its answers and receives nothing for that span from its
    start. A copy asked again and again receives nothing of the holder
    while successors keep asking: they ask only while the Lease's own
    conditions hold and no takeover was applied, a question unanswered at
    most once a watchdog's interval and again after each refusal, and a
    round in which the newest copy hears every answer ends in its takeover,
    after which no question names the former holder. What that holder alone
    held is passed over, as its copy always is. The model pulls after the
    agents acted in a tick, before its writes are applied, so that a pull
    falls between a question's answers and the compare-and-swap; a mutant
    whose answers promise nothing breaks property 3 under four faults
    written out, and under the drawn seed 263101, beyond the gate's 20,000.
    Property 3 holds a takeover to the copies of the machines that answered
    its question, as they are when it is applied: one silent then is passed
    over (rule 11).

13. **What the model check does not prove.** Its writes are applied at a
    tick's end and answered, and seen by the others, at the next: up to a
    tick of delay that is on the safe side of both formulas. The holder's
    side of rule 3 and the successor's are therefore shown needed together
    (client-go's mutant), not each alone; each formula is held to its
    reasoning by the timing's own property test. A model whose events fall
    between ticks is a later level of it (with the site's standing,
    M5.30). And it lets a frozen machine's boot clock run on, as it does
    on hardware suspended or stopped by `SIGSTOP`; a virtual machine its
    hypervisor pauses may see no time pass across the pause, as kvmclock
    is restored on resume, and would believe on after it. Whether a
    holder may be such a machine, or how the node agent tells a pause, is
    measured and decided with the virtual-machine fault tests (RP-7).
    Property 1's exception is real: a machine resumed from a freeze that
    outlived its hold runs its workload until its agent's first tick
    stops it, and clients may have writes acknowledged there in that
    moment, which the fencing token keeps out of every copy but which are
    lost to them. **Amended 2026-12-25** (staleleader, roadmap M5.181, and
    its fix round): the machines answer a successor's question about their
    copies within the tick it asks in, as a read sees the tick's state, and
    the tick's pulls come after; its writes are applied within the tick, so
    a takeover applied after its answers' promises lapsed, and the release
    that follows, are shown by the unit tests alone; its pulls are whole
    within a tick, so a receive that spans an answer is not reached, and
    the rule that aborts it is the node agent's (roadmap M5.114). The
    successor's window of a watchdog's interval, which the promise is
    sized to, is read on its boot clock: a virtual machine paused with its
    clock stood still would hear its takeover's answer in time after the
    promises lapsed, as it would believe on, and is decided with the same
    tests. In a machine, one silent when asked and back before the
    takeover is applied is a newer copy taken over behind -- the loss rule
    11 accepts.

## What the model check found

- **The watchdog killed every healthy holder on expiry** (the second
  independent review's; the model ran the watchdog over hung agents
  alone). Pings stopped a watchdog's interval before the belief's end, the
  fence came at its end: systemd's deadline came first, the agent died
  without its fence, and its unsnapshotted writes would have needed
  `zfs receive -F` on its next pull. Rules 4 and 6 are the fix; with the
  watchdog over every agent the model now holds both, and the mutants
  that fence at the belief's end or skip either quiescing break properties 8
  and 9.
- **A late confirmation promoted a stale holder.** An agent restarted
  after a hang confirmed the Lease, was frozen before the answer arrived,
  and on resuming twenty ticks later promoted on that answer -- while its
  successor, which had waited the Lease out, held the volume. Rule 6's
  second half is the fix (now rule 7).
- **In a model whose reads are fresh, the compare-and-swap is not
  needed.** With every read fresh, the admission policy alone refuses the
  second of two takeovers. Real reads are late: a successor reading from a
  watch that stopped sees the record unchanged while the holder renews it,
  and only the compare-and-swap refuses its takeover. The fault of stale
  reads was added for that reason, and with it the compare-and-swap's
  mutant breaks property 2.
- **A write that changes nothing gave two holders** (the independent
  review's, confirmed in the model). A returning holder that confirmed a
  record written as it was got success and its old version back, and
  believed; a successor, seeing no change, took over on time. Rule 7's
  `renewTime` and its check of the answered version are the fix. The
  model's API makes a write that changes nothing the no-op it is, which
  the shipped rules never send; the mutant that writes no `renewTime`
  breaks progress, and the one that also believes an unchanged answer
  breaks property 1.
- **A drain whose handover answer was lost could stay stopped for good**
  (the review's): rule 8's renewal that proves the handover dead returns
  it to its bound. The stuck path needs a target that stops reporting the
  final snapshot for good, which no settled schedule has, so a unit test
  holds this fix, not the model. Property 7 was added so that a rule which
  stops every workload no longer passes -- the mutant that writes no
  `renewTime` breaks it.
- **A stale read of the copies took a volume over behind a newer one**
  (the drawn schedules of 2026-12-23, roadmap M5.181). A successor whose
  watch had stopped while the newest copy's machine was cut off waited the
  Lease out on that read; its compare-and-swap succeeded, as the record
  had not moved, while that machine, back by then, reported its newer
  copy. Rule 5's amendment of 2026-12-25 is the fix: the copies are
  weighed only as the machines answer the successor's own question.
- **The verdict is a property of a record, not of a moment.** A successor
  may act on a verdict its watch delivered late; what it may never do is
  take over a record whose holder's node was not declared lost since that
  record was written. Property 2 says so.

## Alternatives

- **zrepl, sanoid and syncoid.** syncoid is Perl, which no image carries;
  zrepl is a daemon of its own with a second replication path beside the
  backup's raw sends. One way: the backup's programs move the data, this
  crate decides what they move.
- **client-go's leader election.** It measures the Lease on the wall clock
  and allows for no drift; its mutant here breaks property 1.
- **stateright**, which the review named for the model check. Its
  explorer searches a state space by hashing whole states and serves a web
  interface from its own HTTP server; the agent here is a real-time state
  machine whose states hold clocks, and a search over them exploded (2.6
  million states by the seventh tick, 72 s). A deterministic explorer over
  fault schedules runs the shipped agent unchanged, follows every order of
  concurrent writes, finishes in seconds and needs no dependency.
- **Replicated block storage** (DRBD, LINSTOR, Longhorn): rejected by the
  owner on 2026-12-20; clustering is the application's job, and what does
  not cluster is copied, not mirrored.

## Consequences

- The node agent's units: the agent's `WatchdogSec=` with
  `WatchdogSignal=SIGKILL` -- systemd's default `SIGABRT` is not acted on
  by a process stopped by `SIGSTOP`, and its escalation waits
  `TimeoutAbortSec=` -- and the workloads it starts in a slice of its own
  that its `ExecStopPost=` empties by `cgroup.kill`, which kills at once,
  and sets the datasets read-only; the snapshot of what was written is the
  restarted agent's quiescing (rule 6). `BindsTo=` alone would stop the
  workloads by their ordinary stop, within `TimeoutStopSec=`, far beyond
  the holder's margin. That the kill lands within the margin is measured
  in the virtual-machine fault tests.

- What is built is the decision core. The node agent (`atomos-holder`:
  the Kubernetes client, `cgroup.kill`, the watchdog unit, the units it
  starts over D-Bus, the quiescing, the scheduling gate), the copy programs
  (the endpoint's `copy` scope, `pull-a-copy`, the hub's volume-centric
  layout, the resumable inter-site receive), the CSI driver, the
  configuration (`volumes.machines`, the derived class, the continuity
  table in `plan` and `validate` -- **amended 2026-12-30**
  (D-20261229-2331): there is no command `plan`, the build's plan is
  `validate --plan`, the rule unchanged), the site's standing and its model
  level, the claims and the virtual-machine fault tests follow as their
  rows; none can be built before k3s, the workload schema and the CSI
  driver are.

- **The hub's place of a volume** (amended 2026-12-25, M10.40 part 1; the
  coordinator's ruling): `atomos-volume-backups/<volume>` of its holding
  pool, beside the machines' `atomos-backups` and never within it --
  replication-review §3.2's `atomos-backups/volumes/<volume>` would be the
  place of a machine named `volumes`, whose receive account is delegated
  below its part of `atomos-backups` and would reach every volume's
  backups. The level below it is the hub's **chain** of the volume, as a
  machine's is, never "generation", which is the fencing token's word.
- **Not built, and not designed: the manual failover with two nodes.**
  The owner decided that failover is automatic from three nodes or sites
  and manual with two. With two nodes, etcd loses its quorum when one
  fails, so no Lease can be written and no generation raised: the
  operator's forced takeover has no record to write, and the data-path
  token cannot advance. How it raises the generation without etcd --
  fenced by the token on the data path alone -- is the design question
  of roadmap M5.30, with the site's standing.
- The model's timing is the standard's shape at a scale the explorer
  covers: a Lease of 6 s, margins of 500 ms, a drift of 5 %. The real
  values are measured under the virtual-machine fault tests.
- A recovery point of nought survives a machine, not a site.
