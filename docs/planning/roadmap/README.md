# Roadmap to 1.0

Every planned item, from round 15 ([V0 ... V12](../round-15.md)), round 14's
leftovers, the old status page, and [round 16](../round-16.md), in one place.
1.0 ships when every row is done (round 16): nothing is cut to meet a date.

- **The pages.** Each milestone is a page of its own, `M<n>.md`, opened
  by its heading and holding its one table of rows, `| ID | Item | Days |
  Source |`; [what was dropped or changed](dropped-or-changed.md) is a
  table of its own; and each row's share done stands in the ledger
  [`done.tsv`](done.tsv), never in the row (roadmapsplit, 2026-12-31). The
  milestones: [M0](M0.md), [M1](M1.md), [M2](M2.md), [M3](M3.md),
  [M4](M4.md), [M5](M5.md), [M6](M6.md), [M7](M7.md), [M8](M8.md),
  [M9](M9.md), [M10](M10.md), [M11](M11.md), [M12](M12.md),
  [M13](M13.md), [M14](M14.md), [M15](M15.md), [M16](M16.md),
  [M17](M17.md), [M18](M18.md), [M19](M19.md), [M20](M20.md),
  [M21](M21.md), [M22](M22.md), [M23](M23.md), [M24](M24.md).
- **A row** is its item -- what it delivers, in its scope of today -- and
  at most one dated line of state in bold: its closing mark, or
  `**State <YYYY-MM-DD>:**` and what is built, what is left and what it
  waits for. A change of scope is written into the item; the history of a
  row -- who built which part when, its reviews, its rounds -- stays in Git
  and in the decision records it cites. The records' rule C-RECORDS-1 holds
  every row to one dated mark and to a bound in bytes, so that no row grows
  into a diary again. A lane touches a milestone's page only to add a row
  or to change a row's scope.
- **Days** are the builder's estimate of autonomous work.
- An item that is dropped or changed keeps its row with the reason, so
  nothing planned disappears, and a merge carries the source's left items
  into the target, word for word. A row closed unbuilt says so by one
  mark, a word and its day in bold, `**Dropped <YYYY-MM-DD>**`, or
  `**Merged`, `**Superseded`, `**Replaced`, `**Folded` or `**Absorbed`
  with its day and then the rows its work went to (`into` or `by`), its
  reason after it; the lists' rule C-LISTS-1 reads the mark, and a debt
  tied to a row so closed fails. A row whose work other rows took over is
  closed by the mark that names them (M4.84). A row whose own work goes on
  has no mark, even while another row holds its days until it is split or
  its days count from 1.0: what changed in part is said in words. A row of
  Days 0 and no share done without a mark is named by the reader's test,
  `the_rows_the_plan_counts_no_days_for_are_closed_or_named`, so that the
  next one is seen.
- The status page is generated from these pages: the total is the
  days-weighted share done, a milestone's bar likewise, and the end date is
  the days left divided by the measured pace. Its bars run side by side as
  the work does: the measured pace split by the milestone each row's growth
  fell in, a milestone's capacity passed on as it ends to the next one in
  the owner's order below, so that the end is the longest bar
  (plancomplete, 2026-12-24).

## The share done

A row's **share done** is the part of its work finished and landed on
`develop` after QA's stage 2 in a clean tree, in whole per cent. A row
built and landed waits at 90 % or less until stage 3 -- the QEMU
acceptance on the build VMs, the release lane on `atomos-build4` (M2.14),
hardware on the test laptop -- has passed, and reaches 100 % then; a row
of documents alone is done when it lands. (Restated 2026-12-20,
reconciliation R-57: this said "merge-green on `main`", but `main` has
not moved since 2026-12-08; M0.5 is the row that moves it again.)

The share is a fact of what landed, so the landing states it, never a
lane (CONTRIBUTING §9): the pipeline writes the share commit on `develop`
after the block's stage 2, a commit of its own that states each row the
block moved, `Roadmap-Done: M22.5 60`, and writes [the ledger](done.tsv)
from its statements, one line a row with a share above nought, in the
order of the rows' numbers; a row the ledger has no line for has none
done. The commit stage holds that commit's ledger to its statements --
judged as `develop`'s, HEAD a commit of `develop` -- and refuses a
`Roadmap-Done` trailer and any change of the ledger in a block's own
commits and in its staged change, HEAD on a branch that parts from
`develop` (roadmapsplit-review finding 1, its recommended option (a));
the records' rule holds the ledger to the pages' rows.
The lane says in its report how far its row came. Every reader asks the
one reader of the roadmap, `atomos-roadmap`, for a row's share; the
status page reads the same ledger.

Order (the owner, voice, 2026-12-24 05:57, D-20261224-0557; earlier
2026-12-23 04:01, D-20261223-0401): two main streams side by side, the
desktop (M22, M12: compositor, shell, apps) and the move off Debian (M24,
M15, M0, M20: build engine, compiling, CI, optimisation, modules, cleanup,
build order); server, network and infrastructure fill the gaps, with as
much in parallel as the machines carry. Blocked items are interleaved while
a block waits. This replaces round 16's order (the foundation first, then
the language and releases, the cluster core, the installer and the build
service).

## Order and lanes (replan of 2026-12-20, M1.11)

Re-planned against every decision of 2026-12-18 to 2026-12-20 (the owner,
voice, 2026-12-20). Totals: 1,934 days before, 3,848 after; 1,600 days
left before, 3,509 after. Dropped: Ceph with Rook, rbd-mirror and its
backup, synchronous replication across sites, classical fencing, the
guest vault in two halves, the directory without Identity, the live installer image, and others (each row kept,
the closing table names them). Added: M21 the atomos Network Manager, M22
the atomos Desktop, M23 atomos S3, atomos Migrations (M16.7 to M16.17),
replication and planned operations (M5, M10, M11), the platform services
and the mail relay (M5), the Management Plane, the build VM and
per-service restore (M9, M10, M15), the complete fleet (M17), the storage
design with atomos Setup (M8, M19), and the repository's standards (M3).

**What bounds the date.** At the measured pace the days left, not a chain
of dependencies, set the end: 3,509 days at 17.4 builder-days a calendar
day are about 202 calendar days. The longest chain by the rows' own
dependencies is the desktop's -- M22.1, M22.5 (the compositor's
protocols), M22.10 (the portals), M22.12 (the top bar), M22.20
(Bluetooth), M22.18 (Settings): 245 days in series, about 49 calendar
days for one lane at about five days of work a calendar day (a block of
five days lands within about a day, review and QA's stage 2 included).
Next on the desktop: M12.9, M22.31, M22.6, M22.9 (KMS), M22.33 (the
laptop), 151.5 days; M4.77 (`atomos-syscall`), M22.2, M22.16 (the login
daemon), then the lock and the greeter (M22.11, M22.17). Outside the
desktop no chain by the rows' edges exceeds about 76 days: the network
manager's M21.1 to M21.4, M21.6, M21.8, M21.12, M21.31, M21.30; S3's
M23.1, M23.3, M23.6, M23.10, M23.20, M23.13, M23.14, M23.21 (57.5 days).
The managed project's order -- M5.1, M5.9, M5.29, Identity (M6), the CA
(M18), the plane's parts (M9.23, M9.24, M9.33, M9.32, M9.50 to M9.55),
the fleet (M17) -- would be about 370 days if whole milestones ran in
series, but the rows inside M6, M18 and M17 mostly do not depend on one
another and run as parallel blocks. Rows that name no dependency count as
free here, so these chains are lower bounds. The date moves earlier with
every lane added until the desktop's chain binds -- at about 72
builder-days a calendar day, some fourteen lanes of five.

**The landing constraint.** Every landing passes QA's stage 2 in a clean
tree (about 50 minutes on a build VM) before `develop`. At blocks of about
five days, twelve lanes land about twelve times a calendar day, within
what QA and the three gate VMs (`atomos-build`, `-build2`, `-build3`)
carry -- since the owner's decision of 2026-12-20 ~06:50 (reconciliation
R-42) four gate VMs, `atomos-build5` the fourth, and fourteen lanes kept
up at all times. `atomos-build4` holds the release lane alone (M2.14); the router's
VM runs the long fuzzing and the mutants (M0.28); this machine runs
stages 1 and 2 of small changes.

**Order.**
1. Now, already in flight: M2.15 (gix out), M12.14 and M12.16 (unification
   step 1 and Help through the manual), M3.76 and M3.77 (the proprietary
   consent), M12.11 (input), M12.13 (the Text Editor), and the fix blocks of
   the release lane.
2. The repository's standards (M3.78 to M3.81 and M3.84 to M3.102 as
   ordinary blocks); only the move and its follow-up (M3.82, M3.83) need a
   quiet window, of about two days, once the work in flight has landed and
   before the next crates are made, agreed with QA; then the records
   (M1.10).
3. Then the lanes below at once, each in files the others do not touch;
   rows of about twenty days or more are cut into blocks by their parts
   when they start.

**Lanes** (every row is in one; days left in brackets).
- *Desktop shell* (the critical lane; `atomos-syscall`, `atomos-wayland`,
  `atomos-compositor`, the shell's crates): M4.77, M22.1 to M22.17,
  M22.31 to M22.34, M12.1 (about 560).
- *Desktop apps* (one block per app, each its own crate pair): M22.18 to
  M22.30 and the rest of M12 (about 480).
- *Network manager* (`atomos-network-manager`, `atomos-firewall`, the
  engines): M21, from M21.19 and M21.24, which ship before the switch
  (186).
- *Cluster core and platform* (`atomos-config`'s workload schema, the k3s
  and CloudNativePG modules, `atomos-db`): M5 apart from M5.114 to
  M5.121, and M0.66 to M0.71 (about 375).
- *Identity and CA* (`atomos-identity`, `atomos-pki`, `atomos-tpm`,
  `atomos-acme`): M6, M18 (about 225).
- *Plane, builds and fleet* (`atomos-ms`, `atomos-engine`, `atomos-node`):
  M9, M15.45 and M15.46, M17 (about 275; about 290 with M15.42 to M15.47 until
  2026-12-30, when no build runs in a VM any more and M15.42, M15.43,
  M15.44 and M15.47 were dropped: the owner's D-20261230-0015 and D-20261230-0055-4, [decision 0056](../../decisions/0056-the-build-sandbox-a-central-facility.md) as amended 2026-12-30).
- *Data* (the backup programs, the CSI driver, `atomos-holder`,
  `atomos-s3`): M10, M19.29, M5.114 to M5.121, M23, then M16 (345). **Note 2026-12-30** (moveremoval; D-20261226-1644): `atomos-holder` is dropped with M5.114; the lane keeps the planned move (M5.286).
- *Storage and installer* (atomos Setup, `atomos-pools`): M8, M19
  (about 160).
- *Security, tests and releases* (`ci/`, the testkit,
  `atomos-cryptography`, the release tooling): M0, M4, M1, M2, M15 apart
  from M15.45 and M15.46, M20 (about 400).
- *Language and command line* (`atomos-cli`, `atomos-template`,
  `atomos-jinja`, `atomos-modulekit`): M3 and M13 (about 140).
- *Observability and virtual machines* (`atomos-journal`, the monitoring
  and KubeVirt modules): M7, M11 (about 160).
- *Documentation* (`manual/`, `docs/`): M14, after each feature (136).

Every row that changes `crates/atomos-config`'s schema runs one at a time
with the others, never in parallel blocks -- for example M3.76, M5.11,
M5.12, M5.87, M5.116, M5.117, M9.56, M9.63, M10.9, M10.29, M19.30,
M19.34 and M23.17; the lanes take turns at the schema.

## Reconciliation of every plan (2026-12-22, planreconcile)

Every source of planned work since the project began was read against these
rows (the owner, voice, 2026-12-22 ~13:20: every plan, however old, in the
roadmap, current, or recorded as dropped): the decision records with their
amendments, QUESTIONS.md, decided.md and its history, the master prompt,
rounds 14 to 16, the design pages, the old status page, the coordination's
follow-ups, questions and answers, and the owner's recorded answers. No row
had vanished from the table's history but M15.19, restored. 78 rows were
added (370.5 days), each marked **Added 2026-12-22**, the largest the
Calculator's feature set and views (M12.83 to M12.87, 167 days, Q-601,
Q-627), the operations service and Files' operations (M12.88, M22.159,
M22.160) and peripheral security (M4.98 to M4.100, M8.40, M21.40, M22.163,
M22.164, M22.169; M4.84 keeps the decision). Rows were amended to newer
decisions; 23 rows that planned the same work as another were merged into
it with days 0, the kept row naming what it absorbs and its done-days
unchanged; six were dropped; the closing table gained a line for each, and
for every plan found dropped or replaced without one. Totals, counted as
the dashboard counts them: 4,833.8 days, 4,142.2 left (4,461.6 and 3,770.8
before) on the tree it was read against (b653c876f); brought onto develop
at 73472ece6, with the 25 rows added on develop in between and M18.45
re-estimated from 0.5 to 0.75 days, 4,893.6 days, 4,143.0 left (4,521.1 and
3,771.4 before); recounted on the stack it lands in, atop the joint landing of
2026-12-22 (e596247da) and with the rows of the blocks landing beside it,
5,105.8 days, 4,266.2 left. The figures of 2026-12-20 above are M1.11's replan. Work
a lane already has in flight or in the queue (its own rows and changes) was
left to that lane.

## Reconciliation of 2026-12-23 (plancurrent)

The owner, 2026-12-23 (D-20261223-0841): the plan and the dashboard say
today's truth -- rows fell away with the plugins, and much new work came.
Every decision of `decided.tsv` from 2026-12-21 to 2026-12-23 08:52 (274)
was read against these rows, with its context in the coordination's
follow-ups; so were roadmapsync's items (the conformance audit and
archreview-r7 and r8), the rows of landed lanes still at 0 %, and every
queued brief without a row. Each change is a dated note at the end of its
row; no row was removed and no other block's text rewritten. 15 rows were
dropped (M2.20; M3.66, M3.68 and M3.70 to M3.74, `atomos run` keeping no
state between starts; M22.146; M21.37; M0.107, M15.15, M15.58, M15.61 and
M15.64 with the Debian exit), two merged (M3.91 into M0.154, M19.11 into
M19.41), and 266 more amended. A decision whose rows a queued or running
lane amends when it lands has its dated note here already, naming that
lane (188 rows); where that lane's brief has no row of its own, the first
row it carries was raised by the brief's size. 271 rows were added, each
marked **Added 2026-12-23** (plancurrent): 178 under the numbers already
claimed for queued briefs (their lanes amend them), 88 for queued briefs
that had no number, and five for decisions only a brief carries --
formatnumbers' among them (M3.243). Where a brief gave no size, the Source
cell says the days are plancurrent's estimate. The Debian exit's 64 claimed
numbers (M24) are not written here: their heading and rows come with
00-exitrecord, which is in flight; 55 queued briefs with about 1,459 days
wait on them, and the dashboard counts them by their sizes meanwhile. The
dashboard counts a row struck by a decision neither as work nor as done.
Totals of the rows alone, struck rows left out as the dashboard leaves them
out (it adds the work of briefs still without a row beside them), on
refs/qa/line-j-6bb33c927: 5,160.5 days, 4,244.9 left before; 6,026.6 days,
5,080.8 left after.

## What left 1.0 (2026-12-27, scopecut)

The owner, 2026-12-27 23:10 (the brief scopecut): keep the dashboard
current, there may be much less work now. Every decision of
`decided.tsv` from 2026-12-23 to 2026-12-27 23:10 that takes something
out of 1.0, or puts a program taken as it is where atomos planned its
own, was read against these rows: util-linux taken as it is
(D-20261227-1045-3, D-20261227-2310), the screen keyboard
(D-20261227-2253-8), iPhones and camera protocols (D-20261227-2253-9),
manual pages (D-20261227-2253-5, D-20261227-1912-7), firmware from
Microsoft's catalogue and hardware keys for administrators
(D-20261227-2310-3, D-20261227-2310-2), Bluetooth, hostapd and Wi-Fi
access points, L2TP, IPsec and OpenConnect, NVIDIA, the guest drivers of
VirtualBox, Hyper-V and Xen, Surface, Chromebooks and F2FS, drawing by
the processor (D-20261224-1343), fixed releases (D-20261227-1936-4), the
approval of a second administrator (D-20261227-1912), accessibility
(D-20261226-1638), HDR output (D-20261225-0414-6, D-20261227-1526-28),
the browser's extensions, atomos's own run0, `validate --explain` and
foreign projects' source test suites. Each change is a dated note at the
end of its row; a row that goes carries the roadmap's own mark,
`**Dropped 2026-12-27**`, with the decision; a row that shrinks has its
new days, its share done kept in days; and the closing table has a line
for each subject, those that never had a row among them. 8 rows were
dropped, 9 shrunk and 6 amended in words alone. A row another block
amends was left to that block and is named in the report of the block
scopecut, with what its fold changes: Bluetooth's rows (the lane
bluetoothout), NVIDIA's (nvidiaout), the accessibility rows and their
closing lines (accessremoval), util-linux's in M24.19, M24.39 and M24.76
(train F, from utillinuxkept), the administrators' hardware keys in
M4.19, M18.24 and M6.32 (trains B and D), the rows that name four eyes
(00-onepermrecord) and the manual pages already built (05-manpagesout).
Totals over the milestones' rows, a struck row counted neither as work
nor as done, on develop 2f720c3710: 9,549.7 days, 7,781.3 left before;
9,441.7 days, 7,673.5 left after -- 108.0 days out of the plan, the days
left fewer by 107.9.
