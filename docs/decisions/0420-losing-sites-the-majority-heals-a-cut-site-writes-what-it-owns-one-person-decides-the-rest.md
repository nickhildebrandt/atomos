# 0420 -- Losing sites: where a majority of the sites remains, atomos heals by itself what proves its one writer, a cut site writes only what it owns, and one person decides the rest

**Date:** 2026-12-28 · **Status:** accepted; the owner's decisions
D-20261227-1930, -1930-2 and -1930-3 (voice, 2026-12-27 19:30),
D-20261227-1912, -1912-4 and -1912-9 (voice, 19:12) and D-20261227-2253
(dictated, 22:53; it amends D-20261227-1930 for workloads with data of
their own), on the study siteconcept3 (2026-12-27), with the coordinator's
rulings at its intake (2026-12-27 21:00: SC-3 to SC-6, C20-b4 and the
register's reading D-20261227-2119-2, each marked below as the
coordinator's; SC-3 told to the owner on his page) and the coordinator's
ruling of 2026-12-29 R7-1 (item 3: which copies count for a workload's
kind, and a project of two sites); not built (roadmap
M5.30, M5.118, M10.22, M4.53) · **Paragraphs:** §11d, §11e, §12, §14 ·
**Amends:** [0081](0081-the-site-switch-by-majority.md) (the switch: by
itself where a majority of the sites remains, by one person's declaration
where none does; the restore material opened by the project's backup key,
no longer by parts), [0084](0084-the-continuity-model.md) (the objectives
order the healing; `recovery_point` measured, warned of and shown, never a
ground for starting by itself), [0127](0127-volumes-replicated-by-atomos.md)
(rule 2's site token raised by the standing's takeover as well as by a
person's declaration; rules 3 and 4 lifted to the site's standing for
workloads of the project where three or more sites vote),
[0376](0376-high-availability-in-the-application-one-replication-path-per-data-class.md)
(between sites: by itself where a majority of three or more sites remains
for what proves its one writer, by one person's declaration where none
does and always with two sites; a cut site runs what it owns),
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(item 4: the acceptor on the site's router; item 12: a declaration against
a continued line, the fork rule, and two declarations, the choice; item 13:
the owner's answer where the majority is lost for good) · **Supersedes in
part:** D-20261226-1658-2, where a majority of the sites remains (the
owner's D-20261227-1930); where none remains it stays in force ·
**Research:** the coordination's study reports `siteconcept3-report.md`
(its concept `siteconcept3-concept.md`), `siteslostforever-report.md`,
`siteconcept2-report.md`; the intake `intake-20261227-2100.md` part 6

## Context

The owner decided on 2026-12-27 at 19:30 (his words translated; the
register's readings in brackets): with three sites, one of which fails,
the system heals itself and no person is needed; only with two must a
person do it (D-20261227-1930: "Where a majority of the sites remains (one
of three lost), the system heals itself wholly, the applications of the
lost site included"). A site whose line is cut "may write nothing that
would affect the others" -- shared cluster data and whatever needs a
majority or reconciliation -- and what it alone owns and hosts it may go
on running, with a warning, since its backups among others are affected
(D-20261227-1930-2). Where two sides were declared by hand and both wrote,
the valid state must be chosen; merging changes across is not supported,
"because that ends in chaos" (D-20261227-1930-3). At 19:12 he ended every
approval by a second administrator (D-20261227-1912), said who opens a lost
site's data -- "Also nur die Administratoren wie bei Sicherungen. Ja, na,
das ist halt eine Sicherung" (D-20261227-1912-9) -- and asked for one
concept "by standards and best practice", automated as far as it safely
can be, after which the matter is closed (D-20261227-1912-4).

The study siteconcept3 drafted that concept with one rule: atomos acts by
itself where a majority stands behind the step and the copy taken over is
no older than the workload's `recovery_point`. Two questions went to the
owner: the study's, whether an application should also move by itself
inside a site (three servers at Bremen, the one with the merchandise
system fails), and the coordinator's sc3-2, whether a workload is started
by itself from a copy older than it may be. He answered the first at
22:53: inside a site too, but in planned situations; after an unplanned
failure an application that depends on ordinary storage and cannot
replicate itself cannot be moved -- "Auch von einem Backup zu starten
macht da keinen Sinn, weil man ja dann eben Sachen verliert" -- while
containerised applications built for it, on atomos's PostgreSQL or S3 for
example, run on with zero downtime, across sites too where that is wanted.
The register reads the same words as the answer to sc3-2, option (a)
(D-20261227-2253: such an application "is never started from an older copy
or a backup by itself: it waits for a person"); they answer both
questions.

No machine can tell a destroyed site from a cut-off one: every system
siteslostforever read (etcd, Ceph, Galera, PostgreSQL, Azure, AWS,
Pacemaker, Kubernetes, MongoDB and others) leaves that to a person or to a
majority.

## Decision

1. **The one rule, at both levels.** After a failure atomos acts by itself
   exactly where **no second writer can arise**: between sites, a majority
   of the sites stands behind the step by the standing's grant; inside a
   site, within one cluster, the store's own mechanism keeps its one writer
   (CloudNativePG's, the S3 store's) and Kubernetes starts again what keeps
   no data. On that ground three kinds run on or start elsewhere by
   themselves, between sites and inside a site (D-20261227-1930, -2253): a
   workload with no data of its own; one whose data are in atomos's
   platform services that replicate themselves and keep one writer -- its
   PostgreSQL (`database`) and S3 (`buckets`); and a planned move, whose
   last state is copied after its writer stopped and so loses nothing (item
   8, D-20261226-1658). Between sites those services copy asynchronously
   (0084, 0127): a takeover there loses what the old writer committed after
   the copy's last point, which is measured against the workload's
   `recovery_point`, warned of at half and shown, and set aside on the old
   writer's return. **After an unplanned failure a workload whose own data
   sit on ordinary storage -- a volume, or a key-value store that keeps its
   keys without copies of its own (one that does not evict, held on one
   machine's pool) -- is never started elsewhere from an older copy or a
   backup by itself**: it waits for one person with `full`, who sees
   before the act the copy that would be taken, its age, and what would be
   lost; or for its machine or site to return (D-20261227-2253). A
   workload with any of its data on ordinary storage is of this kind; a
   key-value store that evicts keeps nothing and counts as no data.
   `recovery_point` (0084) is what is measured -- each copy's age against
   it, warned of at half as 0084 warns, and shown in every preview -- and
   never a ground for starting by itself. Where no second writer can be
   proven, one person with `full` decides after a preview (items 9 to 12),
   and what follows that one act runs by itself. No act needs a second
   administrator's approval (D-20261227-1912).
2. **Global records** (the configuration's history, administrators,
   persons, devices, images) are written only where a majority of the
   sites certifies them (D-20261225-0432, -0437;
   [0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
   item 4); their writers move to the majority by themselves. **Each
   site's acceptor -- its one vote -- sits on the site's router** (the
   coordinator's ruling SC-5, on siteconcept2 §1.5). **The global logs have
   a copy outside every site** (the coordinator's ruling SC-6; carried by
   47-sitecopies), so that a project whose every site is lost can be
   restored whole.
3. **A workload with data at several sites belongs to the project, or to a
   site.** *Of the project*: one writer, at the site that holds the
   workload's standing. **With three or more sites the majority decides,
   and a site cut off from it stops writing**: at a cut site the writer
   stops within the holder's belief, `T_s(1 - e) - m` after its last
   confirmed round, a watchdog's interval early, before any other site may
   start it after `T_s(1 + e)`
   ([0127](0127-volumes-replicated-by-atomos.md) rules 3 and 4 at the
   site's level). The majority then starts it by itself where item 1
   allows it -- its data in atomos's PostgreSQL or S3; one with data on
   ordinary storage stays down until its holder's site returns or one
   person starts it at the majority from its copy, after the preview of
   item 1. **With two sites there is no majority without the other site**,
   so nothing is taken over by itself across sites: the site that holds
   the workload's writer -- for its database, the site that owns and hosts
   the primary -- runs it on through a cut of the line, and the other site
   starts it only after a person has declared that site out of service
   (item 9; D-20261227-2253; the coordinator's ruling R7-1). *Of a site*
   (`stays_at:` on the workload): it runs on at its site through every
   cut. Absent `stays_at:`, a workload whose own data entries (its
   database, key-value stores and volumes, the hubs' backups not; a standby
   copy the plan derives counts for its database alone, never for a volume
   or a key-value store) lie at one site belongs to that site, and one
   whose data lie at several sites belongs to the project; one with no data
   entry on a machine (buckets only, or nothing) has no kind and is started
   at the rest by itself where a majority of the sites remains. A workload
   of a site is started elsewhere only by a person, after its site is
   declared out of service; the declaration is its fence
   (D-20261227-2253). `validate` prints each workload's kind and what a
   cut of each site and each single loss do to it -- in a project of two
   sites, that a cut stops no workload at the site that holds its writer
   and that a site's loss waits for a person's declaration -- refuses
   `stays_at:` where it is a consequence or names a site the workload has
   no machine at, and warns in 0084's feasibility form where an objective
   needs healing the workload's kind and storage cannot give.
4. **A cut-off site** reads global records and the project's workloads in
   their last certified state (with two sites, the workloads of the project
   whose writer it holds run and write on, item 3), and runs and writes
   what it owns, with a warning that its own data's backups no longer leave
   the site (D-20261227-1930-2). **Where the site has no management plane, its
   warnings show in `atomos status` and on the seat** (the coordinator's
   ruling C20-b4).
5. **Order and room.** The healing starts workloads by `recovery_time`,
   shortest first, each first at its `minimum_capacity`, along `uses`; what
   does not fit stays down and is named; nothing healthy is stopped to make
   room (D-20261223-0423-2); `validate` says ahead what each single loss
   would leave down.
6. **Waiting and stopping.** Nothing moves while the holder's rounds are
   confirmed; nothing moves back by itself; a workload that fails to start
   three times within an hour where it was moved stays down and alarms;
   every step is fenced by the site token, and a second loss leaves the
   steps where the then majority remains.
7. **The voter set narrows by itself** (the coordinator's ruling SC-4): a
   site silent for one hour is set aside by a change the majority
   certifies, never below three voters, and given its vote back by itself
   when it returns with its acceptor's state intact. So a project of three
   or more sites that loses sites one at a time, each at least an hour
   after the last, heals by itself until a single site is left; the loss
   that leaves one site needs a person's declaration (item 9).
   47-sitestanding's model in Rust proves the narrowing and the hand-over
   of item 8 before either is built.
8. **A planned shutdown**: a site switched off by `atomos site
   maintenance` or by its whole UPS drains its workloads of the project
   without loss and stops its own; a restart or a router's button moves
   nothing (D-20261226-1658). It hands over its vote, by a change certified
   while it answers, only in a project of two sites, where the other would
   otherwise hold no majority (the coordinator's ruling SC-4); it returns
   by readmission.
9. **Where no majority remains**, one person with `full` -- where no
   administrator is left, the one the emergency sheet or a gone
   administrator's recovery key entered first (D-20261229-2152-17, -18; a
   recovery key itself gives no power in the register, D-20261229-2334-2)
   -- declares the gone sites out of service, after the preview of item 10; every remaining site's
   acceptor countersigns only while it has heard none of them for
   `T_s(1 + e)`. Then what item 1 lets heal by itself does so as in items 2
   to 5; a workload on ordinary storage is started from its copy only by
   that person's act, after a preview that names it with its copy's age
   and what would be lost (D-20261227-2253). Whether the declaration names
   such workloads in the same act, or the person starts each, is
   47-sitestart's to build.
10. **The preview and warning before any declaration**: every path is
    asked (site links over third sites, the sites' internet endpoints, the
    update relay, administrators' devices); the newest backup each named
    site delivered, read from the hubs' and the off-site store's
    catalogues; another declaration of the same voter set; what will be
    lost, workload by workload; who else could declare. A named site that
    answers on any path makes the declaration refused; a sign of life
    without an answer is warned of by name (D-20261227-1930-3: atomos warns
    before such a declaration).
11. **A declaration against live sites**: at contact the fork rule compares
    the lines at their last common voter set. **A line that its majority
    certified after the closing point is kept, and the declaration's line
    is set aside** (the coordinator's ruling SC-3); where the named sites
    certified nothing after it, the declaration's line is kept. The losing
    side's shared writes are set aside whole, readable for their retention,
    never merged; its restrictions stay in force -- every party that holds
    one offers it to the kept line's writer, which logs it on its own
    signatures -- and its growths are listed. **Two declarations**
    (D-20261227-1930-3): global writes and workloads of the project stop at
    first contact, each site's own workloads run on; one person chooses the
    line that is kept, whole (`atomos site choose`), as one decision of the
    acceptors by ballots, so that two choosers converge; nothing is taken
    over; relying parties keep the restrictions they applied, and the
    choice lists the other line's restrictions for re-signing as new acts.
12. **The restore of a lost site** is `atomos site out-of-service`: one
    command, one person with `full`, the restore material opened by the
    project's backup key (Q-397; siteslostforever F2 (b); D-20261227-1912-9:
    "as with backups"), its preview and plan first; a site comes back only
    by `atomos site in-service` (a new acceptor key born in the router's
    TPM, its machines confirmed by their TPM keys and a fresh quote,
    re-synchronised by themselves).
13. **Drills**: every case of the concept's table marked so is a scenario
    of the project's own `atomos test` (D-20261225-0427-3); the people's
    part is an exercise
    ([0083](0083-the-incident-assistant.md), Q-438: in the simulation
    alone; roadmap M4.53, 54-siteexercise) whose record measures the time
    from the alarm to the declaration, which `validate`'s warnings use; a
    project of several sites without an exercise record younger than a
    year is warned.
14. **The register's rows read with this record.** D-20261226-1658-2 is
    replaced by D-20261227-1930 where a majority of the sites remains and
    stays in force where none remains; D-20261227-1526-36 is amended by
    D-20261227-1912: one person declares, its count of administrators
    ended (both the coordinator's reading, D-20261227-2119-2). Inside a
    site D-20261226-1644 and -1658 are amended by D-20261227-2253 (the
    coordinator's reading of the 22:53 answer, which confirms the rest of
    them): a workload on ordinary storage waits for one person, who sees its
    copy's age and the loss before the act, and a planned move goes by
    itself. The guard service (atomos-holder), which moved a workload
    between the machines of a site, stays dropped (D-20261226-1644); the
    fence of item 3, with three or more sites, is the site's standing's,
    carried out by 47-primarysite1's agent; with two sites, and for a
    workload of a site, the person's declaration is the fence.

## Alternatives

- **A workload started by itself from a copy no older than its
  `recovery_point`** (the study's draft; sc3-2 (b) where the copy is
  older): faster, and it loses without a word whatever the holder wrote
  after the copy; the owner chose to wait for a person (D-20261227-2253).
- **The same automatic start inside a site, with the guard service back**
  (the study's §4 (A)): the owner's answer of 22:53 moves nothing on
  ordinary storage by itself at either level.
- **Everything by itself, a site's own workloads included** (the chat
  concept's first reading): a cut site alive would run its own workloads
  twice; refused by D-20261227-1930-2 and -1930-3.
- **Nothing by itself between sites** (D-20261226-1658-2): replaced by the
  owner where a majority remains.
- **Every standby copy the plan derives counted for a workload's kind**
  (this record's first text): with the standby warm by default (Q-441)
  almost every workload of a project of several sites became the
  project's, so a mere cut of its site's line stopped it there, and since
  the majority starts nothing on ordinary storage by itself, everywhere --
  against D-20261227-1930-2. **No standby copy counted**: a workload on
  atomos's PostgreSQL became its site's and healed elsewhere only after a
  person's declaration, against D-20261227-2253's "across sites". The
  coordinator chose the database's copy alone (R7-1).
- **The standing's fence with two sites as with three**: a cut of the
  line would stop a workload of the project at both sites, while no
  second writer can arise there without a person's declaration.
- **A quorum of administrators for the declaration** (siteslostforever
  F1): ended by D-20261227-1912; the hazard of two declarations is the
  owner's accepted price, met by the warning and the choice.
- **A site's restore key split among the other sites** (0081): wherever a
  majority is lost, the lost site's key opens nowhere (siteslostforever §4
  part 3); the backup key gives the administrators nothing they do not
  hold already.
- **A declaration that always wins at contact** (siteslostforever F3 (a)):
  one person at a cut-off minority could set aside a majority's automatic
  work of hours.
- **No narrowing of the voter set**: projects of four or more sites would
  need a person at the second loss one after another; never narrowing below
  three keeps a returning third site able to restore a majority.

## Consequences

- People read one sentence: where the majority remains, atomos heals
  itself wherever one writer is proven; else one person decides, once, and
  sees first what it costs.
- **A workload that is to heal by itself keeps its data in atomos's
  PostgreSQL or S3, in a project of three or more sites.** There a
  workload of the project whose data sit on a volume or a key-value store
  that keeps its keys, written at several sites, stops writing when its
  holder's site is cut off, and since the majority starts nothing on
  ordinary storage by itself, it is then down at every site until the cut
  heals or a person acts -- a mere cut of the holder's line included. Who
  needs it to run on at its own site through a cut writes `stays_at:`. A
  workload whose volume lies at one site, its standby copy at another, is
  of that site and runs on there through every cut; one whose database has
  a standby copy at another site is of the project. In a project of two
  sites nothing is taken over by itself across sites, and a cut stops no
  workload at the site that holds its writer. `validate` prints each case;
  the manual says it with the principle behind it.
- What a cut-off writer wrote after its copy's last point and before its
  fence is set aside on its return and shown apart from what is lost; a
  fence hung past its belief writes only its own copy's tail; its outside
  effects in that time are not bounded by atomos, which names such a fence;
  no machine resets itself for it (D-20261220-0215).
- A workload of a site is the operator's way to keep a site's work running
  through cuts; its price, that it never moves by itself, is printed.
- The person's time counts where a person acts: the site exercises measure
  it, and the feasibility statement (0084) uses the measurement.
