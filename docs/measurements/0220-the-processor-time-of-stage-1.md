# 0220 -- The processor time of stage 1

**Date:** 2026-12-23
**Question:** The coordinator's decision 12.2 of 2026-12-22, on the
owner's "one minute", bounds stage 1 by the processor time its jobs spend
together: 60 s, the clock's time said beside it ([decision
0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md),
section 4; CONTRIBUTING §5d rule 45). What does stage 1 spend on develop,
stage by stage, and does it hold the bound?
**Answer:** **Not yet: on the base where the rules of cirust5a to 5c
joined the driver's own jobs of stage 1 (f86514ceb), stage 1 spends 98.4
to 116.2 s of the processor on a build VM as it is and 146.7 to 159.1 s
with every processor busy** -- `lint/rules`, which now judges the rules of
errors, tests, structure and metadata the shell script judged in stage 1
and the contract stage, 46 to 55 s and 74 to 82 s, `format/rustfmt` 11 to
20 s, `deps/shipped` and `deps/machete` 7 to 11 s each, `unsafe/rules` 6
to 9 s, `secrets/scan` 6 to 9 s, the eleven others 0.8 to 3 s each. The
bound is set at their level and three spreads, **230 s**
(`ci/stage-one.tsv`, below, "On the rules of cirust5a to 5c"), and stepped
down to 60 s as each check comes to read what the commit changed (roadmap
M0.213, the owner's grant of 2026-12-23) -- `lint/rules`' parse of the
whole index first, now half of the whole. Since that step (block
oneparse, 2026-12-24), in which the rules that judge file by file read
what a change touched, stage 1 spends 81.4 to 110.8 s as the build VM is
and 121.1 to 126.3 s with every processor busy, and the bound was **155 s**
("One reading, and what a change touched"); on line H with the blocks laid
on it, 90.6 to 116.1 s, and the bound was 140 s ("On line H, with the
blocks laid on it"). Over a train's change of 2,394 paths those two
lowerings did not hold: 104.3 to 105.4 s as the VM was and 155.0 to
157.6 s with every processor busy, so the train withdrew them and the
bound stays develop's **230 s** ("On a train's change, two loads apart").
Since block rulescost (2026-12-27), whose mends left every rule's
findings as they were, `lint/rules` spends 14 to 27 % less over a small
change and 17 to 22 % less over a train's, paired with the base on one
loaded VM: 37.0 to 44.3 s and 65.2 to 81.7 s, still above 35 s, and 34.6
to 35.9 s over a small change at a load of 0.4 to 0.8 a core; by the figure
over every build VM's 1,277 whole runs since the bound last stepped, 228.3
s, stage 1 is under its bound by 0.8 % ("The reading's cost").
Since block stage1clock (2026-12-28), the lint set's rules that read no
Rust, and the change's reading and judging, run beside the rules that do,
at no further processor time: on an idle build VM `lint/rules` came from
37 to 41 s to about 31 s of the clock over a small change, its processor
time the base's within 0.3 s at the median of five pairs. Splitting the rules that read Rust over
threads halves the job's clock, to about 21 s, but every thread lexes
every file again, 4 to 12 s more of the processor a run. That split
waits for one reading that every thread can share ("The rules on several
threads").
Since block rulescost2 (2026-12-29), over a change that touches four
crates, the commit tier spends 145.2 to 150.4 s where the base spent
199.3 to 224.9 s, paired on one build VM loaded 1.6 to 2.7 a core: rustfmt
and cargo-machete judge the packages the change touched, the deps jobs
share one copy of the index's files, and each file's tokens are read once
into one flat reading every thread shares ("One reading of each file's
tokens, and the packages a change touched").
On line J (dc72c38ca), before
those rules joined, stage 1 spent 55.6 to 86.9 s and the bound was 115 s
("On the driver's own jobs"). Before the stages became the driver's
own, stage 1 spent about 204 s on develop 0442d3ba5, three and a half
times the goal: `unsafe` 69 s (30 s of it in the kernel), `deps` 58 s,
`lint` 42 s, `format` 16.5 s, `docs` 14.6 s and `commit` 3.4 s; every
stage of the shell script then read the whole tree for every commit,
whatever the commit changed. The clock measures the machine's processors,
the processor time the work: the driver's own account, each job's
processor time as it reaps it (roadmap M0.212), said 218.6 s of the
processor in 89.0 s of the clock for a whole commit tier then.

## Input

develop 0442d3ba5 on atomos-build8 (64 processors, a load of 0.51 a
processor when it started), its tree copied into a Git repository of one
commit -- the work tree the gates sync holds no `.git` of its own -- and
each stage run alone, one after another, by `ci/run-all.sh <stage>`,
measured by the processor time the kernel accounted to the children the
measuring process reaped (`getrusage(RUSAGE_CHILDREN)` before and after
each), on 2026-12-23 at 05:10 UTC:

```python
import resource, subprocess, time
def run(args):
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN); t0 = time.monotonic()
    p = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN); t1 = time.monotonic()
    u = r1.ru_utime - r0.ru_utime; s = r1.ru_stime - r0.ru_stime
    print(" ".join(args[1:]), p.returncode, round(t1 - t0, 1), round(u + s, 1), round(u, 1), round(s, 1))
for stage in ["commit", "format", "lint", "unsafe", "deps", "secrets", "docs"]:
    run(["ci/run-all.sh", stage])
```

The driver was built before (`ci/run-all.sh --plan`), so that no stage's
number holds its build.

## Results

| Stage | Exit | Clock | Processor | User | Kernel |
|---|---:|---:|---:|---:|---:|
| commit | 0 | 3.6 s | 3.4 s | 1.7 s | 1.7 s |
| format | 0 | 16.6 s | 16.5 s | 15.9 s | 0.6 s |
| lint | 0 | 24.2 s | 42.0 s | 39.9 s | 2.0 s |
| unsafe | 0 | 64.8 s | 69.0 s | 39.5 s | 29.5 s |
| deps | 0 | 32.1 s | 57.9 s | 41.2 s | 16.6 s |
| secrets | 1 | 1.0 s | 0.9 s | 0.6 s | 0.3 s |
| docs | 0 | 13.4 s | 14.6 s | 7.0 s | 7.6 s |
| **together** | | 155.7 s | **204.3 s** | | |

`secrets` failed in the copy, a repository of one commit, before it had
scanned much: its share is a lower bound. The `commit` stage checked the
copy's one commit, as a commit's hook checks one.

The driver's account of a whole commit tier (`ci/run-all.sh --tier
commit`, its jobs side by side), this block's tree on develop 0442d3ba5,
on atomos-build2 at a load of 0.49 a processor, 2026-12-23 05:45 UTC, each
job's `seconds` and `processor` from the run's `events.jsonl`: every job
passed, and the summary said "the commit tier spent 218.6 s of the
processor, its bound 60 s, in 89.0 s of the clock".

| Job | Clock | Processor |
|---|---:|---:|
| secrets/legacy | 1.8 s | 1.8 s |
| commit/legacy | 2.0 s | 2.2 s |
| docs/legacy | 14.1 s | 15.6 s |
| format/legacy | 14.7 s | 14.3 s |
| lint/rules | 16.3 s | 15.6 s |
| lint/legacy | 23.8 s | 22.9 s |
| deps/legacy | 42.2 s | 69.5 s |
| unsafe/legacy | 88.8 s | 76.6 s |
| **together** | 89.0 s, side by side | **218.6 s** |

`lint` is two jobs, the shell script's two checks of order and the rules
the driver's own program reads from the index (38.5 s together; 42.0 s
measured from outside above). `secrets` scanned the 34 files and versions
since develop here, 1.8 s, against its failure in the copy.

## Idle and loaded

The owner's grant of 2026-12-23 sets the bound "at today's value", minding
the VMs' load: processor time also rises when a core's sibling thread,
caches and clock are shared. Stage 1 (`vm-gate.sh <block> -- --tier
commit`, this block's tree) was run six times on atomos-build12 (64
processors) on 2026-12-23 between 06:55 and 07:20 UTC: three times as it
was -- a load of 0.17 a processor when the first started, other lanes'
work coming and going -- and three times with every logical processor
busy, a loop of `bash` on each at nice 19 started by `vm-run.sh` (a load
of 97 on 64 processors), each run's processor time from the driver's
note:

| Run | Load | Clock | Processor |
|---|---|---:|---:|
| 1 | as it was | 54.7 s | 136.0 s |
| 2 | as it was | 87.6 s | 194.2 s |
| 3 | as it was | 83.9 s | 184.7 s |
| 4 | every processor busy | 119.3 s | 200.1 s |
| 5 | every processor busy | 190.8 s | 181.6 s |
| 6 | every processor busy | 120.3 s | 190.1 s |

Load stretched the clock -- by up to 118 % against the runs as it was --
and not the processor time beyond the spread of the runs without it. With
the five runs before (126.1, 133.9 and 176.6 s on atomos-build12 and
atomos-build14, 199.1 s on atomos-build5, 218.6 s on atomos-build2), eleven
runs spent 126.1 to 218.6 s: their level, the median, 184.7 s; one robust
spread (1.4826 times the median distance from the level) 21.3 s. The
first bound was the level and three spreads, 248.6 s, written as 250 s:
above the most any run spent, idle or loaded, so that a red caused by load
alone is excluded by this measurement, never by a retry. The rebase onto
the driver's own jobs measured again and set 115 s the same way, the
rebase onto the rules of cirust5a to 5c 230 s (both below); each step of
roadmap M0.213 sets the next bound so.

## On the driver's own jobs

The same block rebased onto line J (dc72c38ca), which made stage 1's
stages the driver's own -- `commit/messages`, `format/rustfmt`,
`lint/rules`, `unsafe/rules`, `secrets/scan`, `docs/rules`, `docs/style`
and seven jobs of `deps` beside its adopted crates' part of the shell
script -- each a program of the driver's own (`cargo xtask job
<stage>/<name>`), whose processor time the driver reaps. Stage 1
(`vm-gate.sh <block> -- --tier commit`, the rebased tree) was run six
times on 2026-12-23 between 12:49 and 12:56 UTC: three times as the VMs
were, which other lanes kept busy (a load of 1.14 to 1.46 a processor when
each was picked), twice on atomos-build12 and once on atomos-build14; and
three times on atomos-build12 with every logical processor busy besides,
a loop of `bash` on each of its 64 at nice 19 started by `vm-run.sh`. Each
run's processor time is the driver's note, each job's from the run's
`events.jsonl`:

| Run | VM | Load | Clock | Processor |
|---|---|---|---:|---:|
| 1 | build12 | as it was | 21.8 s | 74.8 s |
| 2 | build12 | as it was | 15.9 s | 55.6 s |
| 3 | build14 | as it was | 15.0 s | 58.1 s |
| 4 | build12 | every processor busy | 46.7 s | 86.7 s |
| 5 | build12 | every processor busy | 44.0 s | 86.9 s |
| 6 | build12 | every processor busy | 32.6 s | 82.9 s |

| Job | As it was (runs 1-3) | Every processor busy (runs 4-6) |
|---|---:|---:|
| lint/rules | 15.0-21.7 s | 25.8-28.7 s |
| format/rustfmt | 8.7-13.9 s | 15.1-16.4 s |
| deps/shipped | 5.9-8.9 s | 8.9-9.4 s |
| deps/machete | 8.2-8.5 s | 8.7 s |
| unsafe/rules | 4.9-7.3 s | 8.4-8.6 s |
| secrets/scan | 2.5-3.5 s | 3.7-3.8 s |
| docs/rules | 1.5-2.0 s | 2.3-2.4 s |
| deps/deny, deps/deny-fuzz | 1.5-1.9 s each | 1.8-2.1 s each |
| docs/style | 1.4-1.5 s | 1.4 s |
| deps/graph | 0.9-1.2 s | 1.3-1.4 s |
| deps/rules, deps/audit, deps/legacy | 0.6-0.9 s each | 0.8-1.1 s each |
| commit/messages | 0.4-0.5 s | 0.5-0.6 s |

Here load raised the processor time too, by up to 56 % over the least run
-- a thread that shares its core with a busy sibling does less in a
second of the processor -- the driver's parse of the whole index most
(`lint/rules`), which the earlier runs' spread of the shell script's
stages hid. Their level, the median, 78.85 s; one robust spread 11.79 s.
**The bound is the level and three spreads, 114.2 s, written as 115 s**,
the next 5 s up: above the most any run spent, idle or loaded. Two runs as
the VMs were already spent less than the goal of 60 s; the steps of
M0.213 are what holds every run below it.

## On the rules of cirust5a to 5c

The same block rebased onto cirust5c (f86514ceb), on cirust5b and 5a,
which moved the rules of errors and tests, of the contract stage's
structure, and of the metadata and the schema from the shell script into
the driver's rules -- most of them into the lint set, which `lint/rules`
judges over the whole index in stage 1. Stage 1 (`gate-record.sh <block>
stage1` for the first run, `vm-gate.sh <block> -- --tier commit` for the
others, the rebased tree) was run six times on 2026-12-23 between 21:31
and 21:56 UTC: three times as the VMs were (a load of 0.55 to 0.89 a
processor when each was picked), twice on atomos-build14 and once on
atomos-build, its target cold; and three times on atomos-build14 with
every logical processor busy besides, a loop of `bash` on each at nice 19
started by `vm-run.sh` (a load of 76). Each run's processor
time is the driver's note, each job's from the run's `events.jsonl`:

| Run | VM | Load | Clock | Processor |
|---|---|---|---:|---:|
| 1 | build14 | as it was | 45.9 s | 98.4 s |
| 2 | build14 | as it was | 55.0 s | 116.2 s |
| 3 | build | as it was | 47.3 s | 105.4 s |
| 4 | build14 | every processor busy | 152.9 s | 159.1 s |
| 5 | build14 | every processor busy | 84.7 s | 147.8 s |
| 6 | build14 | every processor busy | 86.5 s | 146.7 s |

| Job | As it was (runs 1-3) | Every processor busy (runs 4-6) |
|---|---:|---:|
| lint/rules | 45.9-54.9 s | 73.6-81.8 s |
| format/rustfmt | 10.9-13.2 s | 18.2-19.8 s |
| deps/shipped | 7.0-8.6 s | 9.9-11.0 s |
| deps/machete | 9.3-10.0 s | 9.9-10.0 s |
| unsafe/rules | 5.7-6.8 s | 8.9-9.2 s |
| secrets/scan | 5.5-6.3 s | 8.1-8.6 s |
| docs/rules | 1.9-2.3 s | 2.6-2.7 s |
| deps/features, deps/deny, deps/deny-fuzz | 1.7-2.2 s each | 2.2-2.5 s each |
| docs/style | 1.4-1.6 s | 1.3-1.6 s |
| deps/graph | 1.2-1.4 s | 1.6 s |
| commit/messages | 1.0-1.2 s | 1.3-1.4 s |
| deps/binding, deps/rules, deps/audit, deps/legacy | 0.8-1.1 s each | 1.0-1.3 s each |

`lint/rules` spends three times what it spent on line J, and with it half
of the whole: the rules that joined it each read the whole index, as the
shell script's checks they replace did, and load raises its time most.
Four runs, 2 as the VMs were and 4 to 6 busy, were above the 115 s of line
J -- its bound failed them, as the gate is to. Their level, the median,
131.45 s; one robust spread 31.43 s, the runs as the VMs were and the
busy ones apart. **The bound is the level and three spreads, 225.7 s,
written as 230 s**, the next 5 s up: above the most any run spent, idle or
loaded. Step 4 of M0.213, `lint/rules` reading the files the commit
touched, is now the larger part of the way to 60 s.

## One reading, and what a change touched

The block oneparse (roadmap M0.213, step 4; 2026-12-24) made stage 1's
rules read what a change touched: each rule declares whether its findings
in a file rest on that file and the lists it judges by, or on the tree as
a whole, and in the commit tier the 29 of the first kind (28 of the lint
set, the gtk-rs macros' rule of the unsafe set) read only the files the
change touched against its base, the 33 others every file (36 on develop
247899385a, whose three new rules read the tree whole); each Rust file
is lexed once a run and its syntax tree built from those tokens; and syn
and proc-macro2, the parser the rules read Rust with, are optimised fully
in the `tooling` profile, the rules' own crate not (below).

**Before**, on the base d338ac313 (line K with stage1cpugate), on
atomos-build10 at a load of 3.4 a processor, the rules timed one by one
in one process (a scratch program over the files `git ls-files` names,
the driver's own sets): the lint set spent 70.8 s of the processor over
25,366 files, 4,412 of them Rust (68.6 MB) -- 14.0 s of it parsing every
Rust file, 3.2 s lexing it, once each for every rule already (cirust5c's
memo, 40a239265), the rest the 59 rules' own walks over the whole tree,
0.3 to 4 s each; the unsafe set 6.4 s. Both sets in one process spent
79.8 s, no less than the two apart (77.2 s), and peaked at 3.24 GiB, so
the two jobs stay apart and run side by side. Every rule reading for itself,
as before cirust5c, the lint set spent 266.6 s.

**The optimisation, measured** (atomos-build11, 2026-12-24 00:00 UTC,
three rounds of opt-level 1 and 3 in turn, the load 14 to 180 on 64
processors; each the median of three runs, processor seconds):

| Run of the rules | opt-level 1 | syn, proc-macro2, the rules at 3 |
|---|---:|---:|
| lint, the whole tree | 48.6 | 46.7 |
| lint, a change of 1 file | 18.4 | 16.4 |
| lint, 45 files (23 Rust) | 20.6 | 17.1 |
| lint, 377 files (306 Rust) | 31.1 | 22.2 |
| unsafe, the whole tree | 6.7 | 3.9 |
| unsafe, 45 files | 4.7 | 3.0 |

A cold build of the rules' crate and what it links took 42.0 s against
24.2 s, once a build directory.

**The optimisation, warm** (the review of oneparse, finding 1, and the
coordinator's ruling: keep it only if a lane that edits a rule is not
worse beyond the noise and a lane that edits none gains). On
atomos-build3, 2026-12-24 01:05 to 01:50 UTC, the load 3 to 310 on 64
processors, nine rounds, each running the three settings in turn in build
directories of their own, warm: one line of a rule changed (the format of
the derive rule's finding, in its `check`), the driver built in `tooling`
(`cargo build -p atomos-xtask`), then stage 1's two rules jobs run as the
run starts them (`atomos-xtask job lint/rules`, `job unsafe/rules`, the
commit tier), against the lane's own base -- this block's 83 paths -- and
against develop's merge base, as the gates read. Processor seconds, the
medians of nine, and the sums' differences to opt-level 1 paired by
round:

| Run | opt-level 1 | syn, proc-macro2 at 3 | the rules' crate too |
|---|---:|---:|---:|
| the driver's build after a rule's line changed | 33.9 | 38.0 | 51.7 |
| the driver's build, nothing changed | 0.1 | 0.1 | 0.1 |
| lint/rules, the lane's base | 19.8 | 17.9 | 16.8 |
| lint/rules, develop's merge base | 35.3 | 31.5 | 29.9 |
| unsafe/rules, the lane's base | 4.7 | 3.8 | 3.8 |
| unsafe/rules, develop's merge base | 5.7 | 4.7 | 4.6 |
| a lane that edits a rule, the sum against 1 | -- | +0.9 (spread 2.9) | +15.4 (0.5) |
| the same, develop's merge base | -- | -0.3 (10.2) | +12.9 (0.5) |
| a lane that edits no rule, the sum against 1 | -- | -2.8 (1.3) | -3.5 (0.7) |
| the same, develop's merge base | -- | -4.1 (7.7) | -6.7 (0.8) |

The rules' crate at opt-level 3 costs a lane that edits a rule 13 to 15 s
of the processor at every gate, more than any lane gains, so it stays at
the profile's 1. syn and proc-macro2, which a lane rebuilds only when
they change, at 3: a lane that edits a rule is no worse beyond the noise,
one that edits none gains 2.8 s (4.1 s against develop's merge base),
lower in eight of the nine rounds. Chosen, and decision 0200 amended with
it. The warm build's clock: 8.7 s at 1, 12.5 s with the parser at 3,
22.4 s with the rules' crate too.

**Peak memory** (the same run, after the nine rounds; the largest
resident set of the job's process, three runs each; before, the base
d338ac313 built from its own tree):

| Run of the rules | Before | After |
|---|---:|---:|
| lint, the whole tree (the feature tier) | 3.25 GiB | 3.07 GiB |
| lint, the lane's 83 paths (the commit tier) | -- | 2.85 to 2.86 GiB |
| unsafe, the whole tree | 1.15 GiB | 1.19 to 1.20 GiB |
| unsafe, the lane's 83 paths | -- | 1.19 to 1.20 GiB |

The memo keeps every file's bytes beside its reading, 68.6 MB of Rust,
where it kept a digest, and a part of the tree a rule of a file's reach
reads copies its files. The unsafe set peaks 0.05 GiB higher; the lint set
0.18 GiB lower, which this measurement did not take apart (the syntax trees
are now built from the run's tokens, the one other change to what the
reading holds); over a change the commit tier peaks below the whole read.

**Stage 1**, the block's final tree (`vm-gate.sh <block> -- --tier
commit`) six times on atomos-build10 on 2026-12-24 between 02:07 and 02:22
UTC, after the review's fix round (the parser at opt-level 3, the rules'
crate at 1): three times as the VM was, busy with other lanes' work, and
three times with every logical processor busy besides, a loop of `bash` on
each of its 64 at nice 19 started by `vm-run.sh`. The gates hand stage 1
no base, so the driver's is the merge base with develop, 7f8c2a9a2 (line
J): the change it read was line K and the block, 17,828 paths, 1,709 of
them Rust.

| Run | Load | Clock | Processor | lint/rules | unsafe/rules | format/rustfmt |
|---|---|---:|---:|---:|---:|---:|
| 1 | as it was | 46.9 s | 110.8 s | 45.2 s | 6.3 s | 16.6 s |
| 2 | as it was | 30.0 s | 81.4 s | 30.0 s | 4.8 s | 10.5 s |
| 3 | as it was | 35.8 s | 106.7 s | 35.1 s | 7.2 s | 17.0 s |
| 4 | every processor busy | 95.2 s | 126.3 s | 52.9 s | 7.0 s | 19.5 s |
| 5 | every processor busy | 66.8 s | 123.9 s | 49.2 s | 7.4 s | 19.2 s |
| 6 | every processor busy | 61.1 s | 121.1 s | 48.3 s | 7.1 s | 18.9 s |

`lint/rules` 30 to 53 s against 46 to 82 s before the block,
`unsafe/rules` 4.8 to 7.4 s against 5.7 to 9.2 s. Their level, the median
of the six, 115.95 s; one robust spread (1.4826 times the median distance
from it) 12.75 s. **The bound is the level and three spreads, 154.2 s,
written as 155 s**, the next 5 s up: above the most any run spent, idle or
loaded. The block's first six runs, the rules' crate then at opt-level 3
and the VM quieter, spent 80.5 to 82.7 s as it was and 114.9 to 121.8 s
busy, level 98.8 s and spread 26.0 s, 176.9 s; the bound is set on the
tree that lands.

What is left is the rules of the tree's reach and the reading they need:
over a change of one file the lint set still spends 16 to 18 s, the
whole tree's parse and lex among it, which the rules that read the tree
as a whole need -- the stale rows of the foreign words (3.1 s whole), the
owner table (2.6 s), the four rules that know test code by the crates'
module graph (`panics`, and the errors' names, impls and strings; 3.9 s
together), the test kinds' table (2.2 s), the secret causes (1.5 s), a
test's one module (1.4 s), a module's docs where another file includes it
(1.3 s), and `unsafe` (3.7 s, the unsafe set). And a lane's change, read
against develop's merge base, holds every commit of its line not yet on
develop: once line K is on develop, a change is the lane's own.

## On line H, with the blocks laid on it

The bound measured again on the top of the line laid on line H
(f7db3ad593) by the lane foldy on 2026-12-24 -- the rules of H's own
that read the tree whole among them (the cryptography's fences, the
specification's levels, pages and sources), and the eight blocks laid on
it, oneparse the seventh. Stage 1 (`vm-gate.sh <block> -- --tier
commit`, the change read against f7db3ad593: 366 paths, the 28 rules of
a file's reach reading them, 3 every file) six times on atomos-build10
between 12:04 and 12:10 UTC: three times as the VM was, and three
times with every logical processor busy besides, a loop of `bash` on each
of its 64 at nice 19 started by `vm-run.sh`, the load 120 on 64 when
it started.

| Run | Load | Clock | Processor | lint/rules | unsafe/rules | format/rustfmt |
|---|---|---:|---:|---:|---:|---:|
| 1 | as it was | 37.3 s | 101.9 s | 35.3 s | 5.7 s | 17.1 s |
| 2 | as it was | 39.3 s | 104.5 s | 36.7 s | 5.7 s | 18.2 s |
| 3 | as it was | 29.8 s | 90.6 s | 28.8 s | 5.4 s | 16.5 s |
| 4 | every processor busy | 53.7 s | 116.1 s | 40.3 s | 6.5 s | 21.2 s |
| 5 | every processor busy | 50.3 s | 113.2 s | 40.4 s | 6.5 s | 21.0 s |
| 6 | every processor busy | 55.6 s | 113.7 s | 40.8 s | 6.4 s | 20.7 s |

Their level, the median of the six, 108.85 s; one robust spread 8.75 s.
The bound was the level and three spreads, 135.1 s, written as 140 s,
the next 5 s up: above the most any run spent, idle or loaded. It was
measured over a change of 366 paths, and was withdrawn (below).

## On a train's change, two loads apart

The train that carried line H's bound, foldtrain4, laid on foldv
(900a90cc4d) on 2026-12-25, ran over 140 s in four stage 1 runs of five on
loaded build VMs (145.3 and 155.6 s among them). Its tree (598051cd3e),
stage 1 by the driver itself (`ci/run-all.sh --tier commit` through
`vm-run.sh`, the change read against 23bfd9a950 as the gate reads it:
2,394 paths, 30 rules of a file's reach reading them, 7 of them every file,
the change having touched what they judge by -- 366 paths and 3 on line H),
six times on atomos-build10 between 08:13 and 08:37 CET after one run to
warm it (105.2 s): three times as the VM was, at a load of 46 to 70 on
its 64 processors, and three times with every logical processor busy
besides, a loop of `bash` on each of its 64 at nice 19 started by
`vm-run.sh`, the load 70 to 90 as each run began. `vm-gate.sh` refused the
tree, based below a commit QA had refolded: the runs are a measurement, no
verdict, they count for the bound alone, and no gate of the train cites
them.

| Run | Load | Clock | Processor | lint/rules | unsafe/rules | format/rustfmt |
|---|---|---:|---:|---:|---:|---:|
| 1 | as it was | 39.7 s | 105.4 s | 39.7 s | 5.3 s | 13.8 s |
| 2 | as it was | 39.0 s | 104.3 s | 38.9 s | 5.4 s | 14.0 s |
| 3 | as it was | 39.0 s | 105.0 s | 39.0 s | 5.4 s | 14.0 s |
| 4 | every processor busy | 81.2 s | 157.6 s | 62 s | 8.2 s | 24.1 s |
| 5 | every processor busy | 85.5 s | 157.3 s | 63 s | 8.1 s | 24.0 s |
| 6 | every processor busy | 69.2 s | 155.0 s | 62 s | 8.1 s | 23.3 s |

The job's columns are its processor time. The runs fall in two groups,
each within 1.5 s: the job did not vary, the load did. Their median,
130.2 s, lies between the groups, and the median distance from it, 25.55 s,
is half the distance between them: one robust spread 37.9 s, the level
and three spreads 243.8 s. Over two loads the method measures the
distance between the loads, not the job. The two lowerings to 155 s and
140 s were measured over small changes, and a large stack broke them
under load by its size alone, so the train withdrew them and the bound
stays develop's 230 s. The next lowering is its own step of M0.213, on one
load, the busy one, as QA's machines run: by these runs about 160 to
175 s.

Where the time went, by the line `lint/rules` says since this train (the
rules' sum on their thread and the costliest eight; the first rule to
parse a file pays for it): 35.2 to 36.0 s as the VM was, 61.7 to 78.7 s
busy; `C-OWNERS-1` 3.5 s (6.0 to 9.1 s busy), `C-PROCESS-3` 2.7 s (4.4 to
6.5 s), `C-NAMES-1` 2.5 s (5.0 to 6.1 s), `C-DATA-1` 2.1 s, `C-DIGEST-1`
and `C-PROCESS-2` 1.7 to 1.8 s each. No rule dominates, and no file is
read twice since the fold: the shared reading lexes and parses each once,
the change rule of makeshifts the one parse beside it, of a few files.
`C-PROCESS-3`, a rule of the tree's reach though what it finds in a file
rests on the file and the Shell's, was made one of a file's reach; over
this change it still read every file, the change having touched the
Shell's.

## The reading's cost

The block rulescost (2026-12-27, roadmap M0.520) profiled `lint/rules`
rule by rule and mended what each rule spent of its own. The profile was a
build of the driver with a timer around each rule and around each first
lexing and parsing of a file (a scratch build, not kept): for each rule
the clock, its own part -- what it spent less the files it lexed or
parsed first for the others -- the files it was handed, lexed and parsed.
Two changes were read against develop 9cf6fc58702: a small one, its last
three commits (56 paths), and a train's, its last 150 (3,012 paths, 312,241
lines added), `ATOMOS_CI_TIER=commit cargo xtask job lint/rules` with the
base named, three runs each, on build VMs at a load of 30 to 190 on their
64 processors, under `nice -n 19` as the gates run.

Where the time went, on the base. Over the small change the job spent 55.6
to 58.4 s of the processor: the index read 2.0 s, the change 1.6 s, the
rules 48 to 54 s -- the lexing of 6,045 Rust files once, 3.4 s; their
parse once, 9.6 to 10.5 s; the rules' own walks, 32 to 36 s; and 4 s in
freeing what the run had read, a file's tokens and syntax tree at a time,
as the job ended. Over the train's change it spent 92 to 98 s: the change
read 11 to 15 s, the rules' own walks 52 to 61 s, the rules over a change
3.7 to 5.2 s. The five dearest rules, by their own part over the small
change, and why:

| Rule | Own | Why |
|---|---:|---|
| C-NAMES-1 | 5.2 s | every identifier of every Rust file judged anew against the foreign words, the same few thousand words again and again |
| C-ORACLES-2 | 4.0 s | an index of every item and call of the crates, each identifier written out as a new string |
| C-PANIC-1 | 3.2 s | every attribute's body parsed as a `syn::Meta` to find a lint level, every line of documentation among them |
| C-INVENTORY-3 | 2.9 s | the crates' test code derived anew (four rules derived it, 0.45 s each), each file searched for its words a window at a time |
| C-OWNERS-1 | 2.9 s | every file's tokens walked to the owners' table; the first reader of most files, it paid 3.4 s of lexing and 1.1 s of parsing for the others besides |

Over the train's change the dearest were the change's reading -- for each
of the 150 commits Git listed the whole tree to find its symbolic links,
28,450 entries, and each entry was written out as four strings -- and the
rules that judge file by file reading the 1,505 Rust files it touched,
eight of them (C-HELPERS-2 to 5, C-DIGEST-1, C-HARDENING-2 and 3,
R22.61) each lexing the same files into the same lexemes anew.

What was mended, no rule thinned, none moved, none dropped:

- What more than one rule derives from the whole tree is derived once a
  run (`atomos_conformance::syntax::derived`): the crates' test code.
- What more than one rule derives from a file's tokens is derived once a
  run, for the bytes first read at its path (`syntax::from_tokens`): the
  lexemes, of every token and of the code outside the tests, which eight
  rules read.
- C-NAMES-1 judges each identifier once a run for the files that have no
  rows of their own; C-ORACLES-2 writes each identifier into one buffer;
  C-PANIC-1 and the readers of a test's attributes pass over a
  `name = value` attribute, documentation among them, which is no list and
  no path, without parsing it; the search for a rule's word in a file is
  `memchr`'s, as search's (decision 0205); the place of a token is asked
  of its file only where a bound is passed; R22.61, the lock's names,
  judges a file by the file alone, as its findings rest on it, and so
  reads only the files a change touched; a part of the tree is found by
  its paths' order, not by a filter over every path.
- The job leaves what the run read to the process, which ends with the
  run and gives the system its memory back whole
  (`syntax::Ending::WithTheProcess`): 4 s of freeing, a twelfth of the
  job. Every other caller frees it as before.
- The change's reading reads each entry of Git's listing where it lies and
  writes out only the links, as the whole tree's listing is read for its
  links alone.

**Every rule kept its findings.** Every rule's findings over its own
breakers and passers, read whole and as a change touching their files,
and every set's over one tree with planted breaks -- the base's tree with
every breaker's files laid over it, read whole and as the change of those
files -- were written out by the base's code and by the change's: 9,953
lines each, identical (MD5 757529cd89671cf4fe3a1cba7a4b840c both; the
planted tree's lint set 1,972 findings, unsafe 285, docs 165, deps 56).
The job's own findings over the two changes were identical too.

After, the base's driver and the change's, each built in `tooling`, run
in turn on one VM (atomos-build13, 64 processors, a load of 88 to 156 as
the runs began and ended), so that each pair shares its load -- the job's
processor time, its own and its children's (`/usr/bin/time`):

| Pair | Change | Base | This block | Less |
|---|---|---:|---:|---:|
| 1 | small, 56 paths | 52.4 s | 38.8 s | 26 % |
| 2 | small | 51.5 s | 44.3 s | 14 % |
| 3 | small | 50.4 s | 37.0 s | 27 % |
| 1 | a train's, 3,012 paths | 98.0 s | 81.7 s | 17 % |
| 2 | a train's | 91.9 s | 71.8 s | 22 % |
| 3 | a train's | 81.4 s | 65.2 s | 20 % |

At that load `lint/rules` is not under 35 s: 37.0 to 44.3 s over the small
change and 65.2 to 81.7 s over the train's. Its costliest rules now, by
the line the job says (the first reader of a file pays for it): C-OWNERS-1
5.2 to 6.9 s, C-ORACLES-2 3.2 to 3.6 s, C-JOURNAL-1, C-SURFACE-1,
C-PROCESS-2 and C-DIGEST-1 1.9 to 3.2 s each.

What is left. The train's change still costs `lint/rules` more than 35 s:
its rules of a file's reach walk 1,505 files each, and a walk of a file's
tokens copies every token -- proc-macro2's own tokens, outside a compiler,
are copied whenever a stream that another holds is read, an allocation
for every identifier and literal -- so each such rule pays for the copy as
much as for its own question. The next step is the lexemes' way for the
rest: one flat reading of each file's tokens a run, which every rule
walks by reference. Peak memory is the run's whole reading kept: 4.9 GiB
over the small change, as before, and 6.7 GiB over the train's, against
5.1 GiB, the lexemes of the files it touched kept beside the tokens. glibc's
allocator, held to a large heap step (`GLIBC_TUNABLES` with `top_pad` and
no trimming), spent 2 to 5 s less in the kernel in some pairs and more in
others; it was not taken.

**Rule by rule, after** (the review's fix round). The same timer, now
around each first derivation of a file's lexemes too, built on a copy of
the block's tree on the VM alone, ran `lint/rules` three times in a row on
atomos-build19 (64 processors) on 2026-12-27 from 17:44 to 17:46 UTC, over
a small change: develop 4d6b2d724d2's last three commits and the block's
own files, 165 paths, 62 of them Rust, read against `HEAD~3`. The load a
core, `/proc/loadavg`'s first figure over the 64 processors, was 0.79 at
the first run's start and 0.60 at its end, 0.60 and 0.41 about the second,
0.41 and 0.37 about the third. The job spent 35.9, 34.6 and 35.5 s of the
processor (its own and its children's, `/usr/bin/time`): the index read
1.2 to 1.8 s, the change 1.0 to 1.6 s, the rules 31.5 to 32.4 s of the
clock on their thread -- 2.4 to 2.7 s of it lexing 6,313 Rust files once,
6.2 to 7.7 s parsing them once, 1.1 to 1.3 s deriving 4,141 files' lexemes
once, and 21.0 to 21.6 s the rules' own walks. Each rule, by the median
clock of the three runs: its own part (the clock less the files it was the
first to lex, parse or derive lexemes of, which every later rule reads
shared); the files it was handed, the index's 28,935 or the part a change
touched; the files it lexed and parsed first; and how many syntax trees,
token streams and lexemes it walked, first or shared -- a parse reads the
file's tokens, and is counted among the streams. The counts were the same
in the three runs; every run found nothing.

| Rule | Clock | Least to most | Own | Handed | Lexed first | Parsed first | Trees walked | Streams walked | Lexemes read |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| C-OWNERS-1 | 5.04 s | 4.88 to 5.42 s | 1.87 s | 28,935 | 6,251 | 751 | 753 | 7,064 | 0 |
| the compositor's one delegation (gone) | 4.09 s | 4.02 to 5.28 s | 0.15 s | 28,935 | 0 | 3,891 | 4,098 | 3,891 | 0 |
| C-ORACLES-2 | 2.72 s | 2.54 to 2.75 s | 2.62 s | 28,935 | 0 | 270 | 5,831 | 270 | 0 |
| C-DATA-1 | 2.44 s | 2.42 to 2.44 s | 2.44 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-NAMES-1 | 1.59 s | 1.44 to 1.70 s | 1.59 s | 28,935 | 0 | 0 | 0 | 6,312 | 0 |
| C-BUDGETS-3 | 1.50 s | 1.49 to 1.50 s | 1.50 s | 28,935 | 0 | 0 | 0 | 5,836 | 0 |
| C-INVENTORY-3 | 1.29 s | 1.16 to 2.01 s | 1.29 s | 28,935 | 0 | 0 | 0 | 5,093 | 0 |
| C-RUSTDOC-1 | 1.22 s | 1.18 to 1.32 s | 1.22 s | 28,935 | 0 | 0 | 0 | 5,838 | 0 |
| C-HARDENING-2 | 1.08 s | 1.06 to 1.24 s | 0.02 s | 28,935 | 0 | 0 | 0 | 4,036 | 4,077 |
| C-JOURNAL-1 | 1.08 s | 1.04 to 1.21 s | 0.61 s | 28,935 | 0 | 320 | 1,514 | 320 | 0 |
| C-ERROR-8 | 0.93 s | 0.81 to 1.56 s | 0.93 s | 28,935 | 0 | 0 | 0 | 1,423 | 0 |
| C-PORTS-1 | 0.87 s | 0.86 to 0.95 s | 0.69 s | 28,935 | 0 | 145 | 751 | 4,243 | 0 |
| C-PANIC-1 | 0.86 s | 0.72 to 0.90 s | 0.86 s | 28,935 | 0 | 0 | 0 | 4,065 | 0 |
| C-TESTCODE-2 | 0.78 s | 0.74 to 0.80 s | 0.78 s | 28,935 | 0 | 0 | 0 | 4,091 | 0 |
| C-ERROR-1 | 0.44 s | 0.41 to 0.50 s | 0.44 s | 28,935 | 0 | 0 | 4,098 | 0 | 0 |
| C-FORMATS-3 | 0.39 s | 0.38 to 0.41 s | 0.39 s | 28,935 | 0 | 0 | 4,098 | 0 | 0 |
| C-TESTCODE-5 | 0.38 s | 0.37 to 0.48 s | 0.11 s | 28,935 | 0 | 279 | 1,018 | 279 | 0 |
| C-FORM-2 | 0.34 s | 0.31 to 0.40 s | 0.01 s | 28,935 | 0 | 460 | 1,458 | 460 | 0 |
| C-TESTCODE-7 | 0.30 s | 0.28 to 0.36 s | 0.15 s | 28,935 | 0 | 123 | 225 | 123 | 0 |
| C-SHIPPING-1 | 0.29 s | 0.28 to 0.30 s | 0.29 s | 28,935 | 0 | 0 | 4,098 | 0 | 0 |
| C-RECORDS-1 | 0.26 s | 0.26 to 0.32 s | 0.26 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-ERROR-3 | 0.22 s | 0.21 to 0.24 s | 0.22 s | 28,935 | 0 | 0 | 4,058 | 0 | 0 |
| C-ERROR-5 | 0.22 s | 0.21 to 0.29 s | 0.22 s | 28,935 | 0 | 0 | 4,142 | 0 | 0 |
| C-ERROR-4 | 0.22 s | 0.21 to 0.23 s | 0.22 s | 28,935 | 0 | 0 | 4,058 | 0 | 0 |
| C-TEST-44 | 0.21 s | 0.21 to 0.22 s | 0.21 s | 28,935 | 0 | 0 | 101 | 0 | 0 |
| C-CODE-44 | 0.19 s | 0.19 to 0.20 s | 0.19 s | 28,935 | 0 | 0 | 32 | 0 | 0 |
| C-RULES-1 | 0.16 s | 0.15 to 0.19 s | 0.16 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-INVENTORY-1 | 0.15 s | 0.13 to 0.34 s | 0.15 s | 28,935 | 0 | 0 | 0 | 176 | 0 |
| C-SURFACE-1 | 0.13 s | 0.12 to 0.18 s | 0.13 s | 28,935 | 0 | 0 | 4,057 | 0 | 0 |
| C-PROCESS-2 | 0.12 s | 0.12 to 0.16 s | 0.01 s | 62 | 0 | 58 | 62 | 58 | 0 |
| C-LICENCE-2 | 0.08 s | 0.08 to 0.08 s | 0.08 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-TESTCODE-3 | 0.07 s | 0.06 to 0.08 s | 0.07 s | 28,935 | 0 | 0 | 0 | 1,515 | 0 |
| C-FORM-3 | 0.07 s | 0.07 to 0.08 s | 0.02 s | 62 | 62 | 0 | 0 | 62 | 0 |
| C-ERROR-7 | 0.06 s | 0.05 to 0.10 s | 0.06 s | 62 | 0 | 0 | 0 | 62 | 0 |
| R15.3 | 0.06 s | 0.06 to 0.06 s | 0.06 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-HELPERS-3 | 0.06 s | 0.05 to 0.06 s | 0.00 s | 62 | 0 | 0 | 0 | 61 | 61 |
| C-TESTCODE-4 | 0.04 s | 0.04 to 0.04 s | 0.04 s | 64 | 0 | 0 | 0 | 62 | 0 |
| C-GENERATED-1 | 0.04 s | 0.04 to 0.04 s | 0.04 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-WAITS-1 | 0.04 s | 0.04 to 0.06 s | 0.01 s | 28,935 | 0 | 14 | 16 | 14 | 0 |
| C-LINTS-1 | 0.03 s | 0.03 to 0.04 s | 0.03 s | 62 | 0 | 0 | 0 | 62 | 0 |
| C-LANGUAGE-1 | 0.03 s | 0.03 to 0.03 s | 0.03 s | 165 | 0 | 0 | 0 | 0 | 0 |
| R22.61 | 0.03 s | 0.03 to 0.03 s | 0.00 s | 128 | 0 | 0 | 0 | 42 | 42 |
| C-FORM-4 | 0.03 s | 0.03 to 0.03 s | 0.03 s | 62 | 0 | 0 | 0 | 62 | 0 |
| C-TESTCODE-1 | 0.03 s | 0.03 to 0.03 s | 0.03 s | 62 | 0 | 0 | 0 | 62 | 0 |
| C-FORM-5 | 0.03 s | 0.03 to 0.03 s | 0.03 s | 62 | 0 | 0 | 0 | 62 | 0 |
| C-NAMES-3 | 0.03 s | 0.02 to 0.03 s | 0.03 s | 62 | 0 | 0 | 3 | 62 | 0 |
| C-BINARIES-1 | 0.03 s | 0.02 to 0.03 s | 0.03 s | 63 | 0 | 0 | 0 | 62 | 0 |
| C-ERROR-2 | 0.03 s | 0.02 to 0.04 s | 0.03 s | 62 | 0 | 0 | 0 | 62 | 0 |
| C-MACROS-1 | 0.03 s | 0.03 to 0.03 s | 0.03 s | 64 | 0 | 0 | 0 | 62 | 0 |
| C-TECHNOLOGIES-1 | 0.02 s | 0.02 to 0.03 s | 0.02 s | 28,935 | 0 | 0 | 0 | 1 | 0 |
| C-PROTECTION-1 | 0.02 s | 0.02 to 0.03 s | 0.02 s | 28,935 | 0 | 0 | 0 | 62 | 0 |
| C-GOLDEN-1 | 0.02 s | 0.02 to 0.03 s | 0.02 s | 62 | 0 | 0 | 48 | 0 | 0 |
| C-SPEC-1 | 0.02 s | 0.02 to 0.04 s | 0.02 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-SPEC-2 | 0.02 s | 0.02 to 0.04 s | 0.02 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-TESTCODE-6 | 0.02 s | 0.02 to 0.03 s | 0.02 s | 62 | 0 | 0 | 28 | 0 | 0 |
| C-SPEC-3 | 0.02 s | 0.02 to 0.04 s | 0.02 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-MOTION-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 62 | 0 | 0 | 43 | 0 | 0 |
| C-PROCESS-3 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 63 | 0 | 1 | 43 | 1 | 0 |
| C-COMMIT-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 165 | 0 | 0 | 0 | 0 | 0 |
| R9.5 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-ERROR-6 | 0.01 s | 0.01 to 0.02 s | 0.01 s | 62 | 0 | 0 | 62 | 0 | 0 |
| R1.8 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| R23.4 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 62 | 0 | 0 | 43 | 0 | 0 |
| C-HELPERS-4 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 62 | 0 | 0 | 0 | 0 | 61 |
| C-CHECKSUMS-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 28,935 | 0 | 0 | 474 | 0 | 0 |
| C-NAMES-2 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 63 | 0 | 0 | 43 | 0 | 0 |
| C-RUSTDOC-2 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 62 | 0 | 0 | 43 | 0 | 0 |
| C-UNICODE-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-FORM-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-SECRET-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 62 | 0 | 0 | 43 | 0 | 0 |
| C-EXAMPLES-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 28,935 | 0 | 0 | 189 | 0 | 0 |
| the hardening switches (gone) | 0.01 s | 0.01 to 0.01 s | 0.01 s | 62 | 0 | 0 | 0 | 0 | 43 |
| C-BEHAVIOUR-1 | 0.01 s | 0.01 to 0.01 s | 0.01 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-DIGEST-1 | 0.01 s | 0.01 to 0.01 s | 0.00 s | 63 | 0 | 0 | 0 | 1 | 63 |
| C-ACCURACY-1 | 0.00 s | 0.00 to 0.01 s | 0.00 s | 28,935 | 0 | 0 | 53 | 0 | 0 |
| C-NAMES-4 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-HELPERS-5 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 62 | 0 | 0 | 0 | 0 | 61 |
| the YAML differential's places (gone) | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 1 | 1 | 1 | 0 |
| C-FORMATS-2 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 57 | 0 |
| C-LENGTH-1 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 63 | 0 | 0 | 0 | 0 | 0 |
| C-MODULES-2 | 0.00 s | 0.00 to 0.01 s | 0.00 s | 28,935 | 0 | 0 | 0 | 82 | 0 |
| C-HELPERS-1 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 7 | 0 | 0 |
| C-HELPERS-2 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 62 | 0 | 0 | 0 | 1 | 43 |
| C-BUDGETS-2 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 1 | 0 | 0 |
| C-GENERATED-2 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-HARDENING-1 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 1 | 0 | 0 |
| C-INVENTORY-2 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-MODULES-1 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-ORACLES-1 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-PROCESSOR-1 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 0 | 0 |
| C-REFUSALS-1 | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 10 | 0 | 0 |
| the temporary code's rule (since 2026-12-29 part of C-LISTS-3) | 0.00 s | 0.00 to 0.00 s | 0.00 s | 28,935 | 0 | 0 | 0 | 0 | 0 |

The rows C-BUDGETS-3 and C-BUDGETS-2 carry the ids the one table of
budgets gave the rules of processor time and of accepted slowdowns, and
the row C-TECHNOLOGIES-1 the id the one table of core technologies gave
the rule of one owner per data format; they were measured under the
ids those rules had before. Three rows name rules gone since: the
compositor's one delegation, withdrawn with the delegation itself when the
compositor came to serve its windows by a Wayland server of its own
(2026-12-28); on 2026-12-29 (decision 0412 point 10, the block
ruleclasses), the switches a unit's hardening was relaxed by, whose cases
C-HARDENING-2 holds; and the YAML differential's places, withdrawn when
the differential came to read the texts it froze (M0.674, 2026-12-30).

**What each set's job holds.** The largest resident set of each set's
job, the same build without the timer, on the same VM just before: over
the whole tree (the feature tier) and over the small change and a train's
(develop's last 150 commits, the commit tier), one run each at a load a
core of 2.05 to 0.66:

| Set | Whole tree | Small change | Train's change |
|---|---:|---:|---:|
| lint | 6.95 GiB | 5.74 GiB | 7.05 GiB |
| unsafe | 1.88 GiB | 1.88 GiB | 1.88 GiB |
| docs | 1.90 GiB | 1.90 GiB | 1.90 GiB |
| deps | 0.45 GiB | 0.45 GiB | 0.45 GiB |

A run keeps every file's tokens and syntax tree it read to its end, for
every rule reads them shared; the driver allots each set's job the most it
held, to the quarter gibibyte above (`atomos_ci::plan::rules_need`): 7.25
GiB the lint set's, 2 GiB the unsafe and docs sets', half a gibibyte the
deps set's, which the driver's other jobs of its own are allotted.

**Stage 1's room over every build VM.** By the figure its bound's steps are
written with, `cargo xtask stage-one` (`docs/ci.md`), over every build VM's
histories as they stood on 2026-12-27 at 17:35 UTC: 827 histories on 21
VMs, a history a lane under `/srv/work/history/<lane>/<machine>/` (one VM
did not answer); four of them hold no whole run since the bound last
stepped (fe56331966f, 2026-12-26). The histories of a VM hold copies of one
another's runs -- the same row, field for field, in up to 75 of them --
which counted 27,974 runs where there were 1,277; the command now counts a
run once on its machine. The 1,277 runs, each another lane's gate on its
own tree before this block's mends, by machine:

| VM | Runs | VM | Runs | VM | Runs |
|---|---:|---|---:|---|---:|
| atomos-build2 | 70 | atomos-build11 | 125 | atomos-build17 | 10 |
| atomos-build3 | 89 | atomos-build12 | 107 | atomos-build18 | 77 |
| atomos-build5 | 106 | atomos-build13 | 63 | atomos-build19 | 95 |
| atomos-build7 | 27 | atomos-build14 | 101 | atomos-build20 | 86 |
| atomos-build8 | 37 | atomos-build15 | 75 | atomos-build21 | 68 |
| atomos-build10 | 100 | atomos-build16 | 41 | atomos-build4, 22, 23, 24 | 0 |

They spent 81.8 to 1,046.4 s, five of them above 230 s; their level 143.3
s, one spread 28.3 s, the level and three spreads 228.3 s -- under the
bound of 230 s by 0.8 %, no 20 % of room. None of these rows keeps its
load: a whole run's row keeps the load a core at its start and end since
this fix round, and the figure is said in each band of the start's as
well (below 0.5 a core, 0.5 to 1, above 1), so that the next step is read
by the load its runs were made under; the end's counts the run's own jobs
too. With this block's mends a run spends 7 to 20 s
less in `lint/rules` at a load like theirs; the rest of the way to 35 s and
to 20 % of room is the shared walk of each file's tokens, roadmap M0.524.

## The rules on several threads

The block stage1clock (2026-12-28, roadmap M0.576) asked whether
`lint/rules`, stage 1's longest job, could run on several cores and come
down from about 40 s of the clock to about 20 s, without spending more of
the processor than the job does since rulescost. Base: develop
3b033c2131a, which holds rulescost's mends. All runs were on build VMs of
64 processors under `nice -n 19`. The small change was the base's last 3
commits (8 paths); the train's was its last 150.

**Where the job's time is.** A scratch program, not kept, ran the lint
set's 95 rules over the index with the job's own calls
(`check_costed` over the touched paths). On atomos-build2, at a load of
0.3 to 1 a core, two runs took 35.3 and 41.1 s, all on one thread. The
test build's count of each rule's readings, each rule alone on a thread of
its own over the whole tree, sorted the rules into three kinds:

- 38 rules parse Rust;
- 33 lex it and parse nothing;
- 24 read no file's tokens or syntax tree: they read their files as text,
  Rust's too (the lengths of files, licence headers, conflict markers,
  the language), and lists, pages and manifests.

By what each rule spent in the run on one thread, the three kinds took
21.3 s, 12.9 s and 4.0 s. The first kind's time includes lexing every Rust
file once (about 3.5 to 4 s) and parsing it once (about 5 s).

**A thread's reading is its own.** proc-macro2's tokens and syn's syntax
trees are not `Send`: whatever a thread reads, only that thread can use.
A second thread whose rules read Rust lexes every file again, and builds
the crates' test code again.

- Rules dealt out to two to four threads by their cost: with every thread
  parsing for itself, the job spent 41.8 to 68 s of the processor where
  one thread spent 37 s, and held 10.9 to 19.5 GB where one held 5.9.
- The rules that parse on one thread, all the others on further threads
  (atomos-build21, the scratch program, four rounds, threads in turn):

  | Threads | Clock | Processor | Against one thread |
  |---:|---:|---:|---:|
  | 1 | 37.2–57.3 s | 37.2–56.6 s | — |
  | 2 | 21.3–32.5 s | 41.8–62.8 s | +4.3 to +11.5 s |
  | 3 | 21.9–32.9 s | 47.0–70.6 s | +4.4 to +19.3 s |

  The first thread, holding the parse and its rules, is the floor at about
  21 s on a quiet VM, so a third thread is no faster and lexes everything a
  third time.
- The same with three threads in the real job, paired with the base's
  driver on atomos-build8 (`cargo xtask ci lint`):
  - At a load of 0.1 to 0.5 a core, over the small change, the job took
    21.0 to 22.5 s where the base took 37.3 to 38.8 s, and spent 45.9 to
    51.1 s of the processor where the base spent 37.7 to 39.1 s.
  - Over the train's change it took 23.7 s against 61 s, and 69 s of the
    processor against 60 s.
  - It held 10.5 GB against 6.4 GB.

So halving the clock this way costs 4 to 12 s of the processor a run.
Stage 1 has 0.8 % of room under its bound of 230 s ("The reading's cost"),
and the bound only steps down to 60 s (D-20261223-0802-3). That way is
not taken.

**What is taken.** No file is lexed or parsed twice:

- Every rule says whether it reads Rust (`Rule::reads`).
- The rules that do run on the first thread, in their order.
- The 24 that read none are taken by whichever thread is free.
- Beside the rules, on the job's own thread, the change is read from Git's
  objects and judged by the rules over a change. That reading took 1.6 s
  over a small change and 9 to 15 s over a train's ("The reading's cost"),
  and it shares nothing with the rules.

The job is allotted two cores. No file is read twice, and the
conformance crate's tests fail any thread but the first that lexes or
parses, so the processor time is the base's by construction; the paired
runs below measure it. Each pair ran `cargo xtask ci lint` with the base's
driver and then this block's, over the small change, the train's, and the
whole tree (`--tier feature`); the load is the minute's average a core
before each of the two runs.

Quiet, on atomos-build15 at a load of 0.02 to 0.12 a core, five rounds:

| Change | Round | Load (base, new) | Clock, base → new | Processor, base → new |
|---|---:|---|---|---|
| small | 1 | 0.05, 0.03 | 38.4 → 30.9 s | 38.7 → 37.2 s |
| small | 2 | 0.02, 0.02 | 40.8 → 31.2 s | 41.2 → 37.5 s |
| small | 3 | 0.02, 0.02 | 36.8 → 30.9 s | 37.1 → 37.1 s |
| small | 4 | 0.02, 0.02 | 37.2 → 31.0 s | 37.5 → 37.2 s |
| small | 5 | 0.03, 0.02 | 37.9 → 31.6 s | 38.2 → 38.1 s |
| train | 1 | 0.02, 0.02 | 68 → 47.2 s | 67 → 64 s |
| train | 2 | 0.02, 0.02 | 61 → 43.4 s | 59.7 → 59.9 s |
| train | 3 | 0.02, 0.02 | 61 → 46.3 s | 59.7 → 63 s |
| train | 4 | 0.02, 0.02 | 61 → 43.7 s | 60 → 60 s |
| train | 5 | 0.02, 0.02 | 61 → 43.6 s | 59.8 → 60 s |
| whole | 1 | 0.02, 0.02 | 65 → 57.7 s | 66 → 64 s |
| whole | 2 | 0.02, 0.02 | 62 → 56.3 s | 63 → 62 s |
| whole | 3 | 0.12, 0.05 | 62 → 56.2 s | 63 → 62 s |
| whole | 4 | 0.02, 0.08 | 62 → 57.8 s | 63 → 64 s |
| whole | 5 | 0.02, 0.02 | 62 → 56.8 s | 63 → 63 s |

The median paired difference of the clock is −6.3 s over the small change,
−17.4 s over the train's and −5.7 s over the whole tree; of the processor
−0.3 s, +0.2 s and −1.0 s, every pair within −3.7 to +3.3 s. The peak
resident set of the run's largest process, the job's, was 6.19 GiB
against 6.17 GiB over the small change, 7.47 against 7.45 GiB over the
train's and 8.12 against 8.10 GiB over the whole tree: the block adds
about 0.02 GiB. Over the whole tree the base's peak is above the lint
set's allotment of 7.25 GiB (`atomos_ci::plan::rules_need`, set from 7.05
GiB), a matter of the base that this block neither makes nor mends. Over
the small change the rules took 32.8 to 33.6 s together and 29.1 to 29.7 s
of the clock on their two threads: the first thread is the job's floor.

Loaded, on atomos-build20 at a load of 0.65 to 3.57 a core, five rounds
taken earlier the same way:

| Change | Round | Load (base, new) | Clock, base → new | Processor, base → new |
|---|---:|---|---|---|
| small | 1 | 2.60, 2.39 | 72 → 54.7 s | 72 → 63 s |
| small | 2 | 1.50, 0.84 | 48.7 → 61 s | 48.8 → 71 s |
| small | 3 | 0.87, 1.28 | 54.8 → 46.0 s | 54.8 → 54.6 s |
| small | 4 | 2.29, 2.04 | 60 → 47.3 s | 60 → 55.5 s |
| small | 5 | 0.70, 0.65 | 42.5 → 39.7 s | 43.0 → 47.5 s |
| train | 1 | 2.41, 2.41 | 102 → 48.4 s | 99 → 68 s |
| train | 2 | 1.95, 1.55 | 120 → 84 s | 116 → 115 s |
| train | 3 | 1.37, 3.57 | 105 → 70 s | 102 → 92 s (not comparable: the base's run said the rules twice, 125.7 s with C-ORACLES-2 at 55.7 s, then 75.9 s, in 325 s of the run's wall time) |
| train | 4 | 1.41, 1.77 | 109 → 83 s | 105 → 112 s |
| train | 5 | 0.71, 1.81 | 114 → 77 s | 111 → 108 s |
| whole | 1 | 0.86, 0.95 | 93 → 110 s | 93 → 118 s |
| whole | 2 | 1.44, 1.66 | 117 → 93 s | 118 → 101 s |
| whole | 3 | 1.95, 2.09 | 124 → 115 s | 123 → 125 s |
| whole | 4 | 1.81, 1.58 | 104 → 75 s | 104 → 83 s |
| whole | 5 | 1.38, 2.12 | 126 → 101 s | 125 → 110 s |

There the pairs went both ways with the load: the processor's paired
difference had a median of −0.2 s over the small change, −3 s over the
train's and −15 s over the whole tree, but single pairs swung from −31 to
+25 s, and in two of them (small round 2, whole round 1) the block's run
took more of the clock than the base's. A loaded VM measures the load
first; the quiet rounds above are the measure of the policy.

In stage 1 itself (`--tier commit`, base develop 3b033c2131a), every gate
of the block, the load a core at its start:

| Gate | Load | `lint/rules`: clock, processor | The rules: together, clock on two threads | Commit tier: clock, processor (bound 230 s) |
|---|---:|---|---|---|
| atomos-build2 | 0.81 | 33.1 s, 39.8 s | 34.7 s, 30.8 s | 33.2 s, 125.7 s |
| atomos-build19 | 0.56 | 38.6 s, 45.7 s | 40.5 s, 36.1 s | 38.8 s, 143.8 s |
| atomos-build19 | 1.99 | 52.5 s, 60 s | 54.2 s, 49.0 s | 52.7 s, 176.7 s |

So the block brings `lint/rules` from 37 to 41 s to about 31 s of the
clock on an idle VM, and to 33 to 39 s in stage 1 at a load below one a
core: a step of the way, not the brief's 20 s.

**What the clock of 20 s needs.** One reading of each file that every
thread can read: the tokens in a form of atomos's own that is `Sync`,
which is roadmap M0.524's flat reading of each file's tokens, made shared.
With it, the 33 rules that only lex would be free to run on any thread.
The clock would come to about the first thread's parse and its 38 rules,
about 21 s on a quiet VM, at no further processor time. That is the brief
onewalk, carried as roadmap M0.524 (the coordinator's ruling of
2026-12-28).

## One reading of each file's tokens, and the packages a change touched

Block rulescost2 (2026-12-29; roadmap M0.524, the brief onewalk; the
coordinator's rulings of 2026-12-29). The commit tier was measured at 230
to 236 s over trains' changes against its bound of 230 s. The brief: find
what costs most, mend it at its cause, and bring the tier under 160 s on
the machine where it spends 230 s. No bound is moved, and no rule is
thinned, dropped or moved.

**What it spent.** On develop 0812144e646 (atomos-build10 at a load of
1.2 to 1.4 a core and atomos-build7 at 1.5 to 1.9, three runs each over a
small change and a train's), the medians of the jobs' processor time
were `lint/rules` 62 s, `format/rustfmt` 31 s,
`deps/shipped` 22 s, `deps/machete` 22 s, `docs/rules` 11.7 s and
`unsafe/rules` 9.1 s; the rest took 1 to 5 s each. The dearest rules of
the lint set are in the table below. The repository had grown from
3,844 Rust files when the bound was set to 7,563. Git took 29 s of a 210 s
tier (atomos-build16, every git the tier started, timed):
- each of the eight deps jobs wrote the index out for itself, 0.9 to
  1.3 s each;
- reads of the index's objects took 8.5 s;
- about 10 s were diffs and `add --all` over an index whose stat data the
  VM's copy had left stale. That is shared, and the coordinator gave it
  out as its own brief (00-indexrefresh).

The lint set's ten dearest rules, one run on stage1clock's tree
de62c0cb586 (atomos-build7, a load of 1.5 to 1.6 a core, the rules on two
threads, 75.0 s of the processor together). Every one of them reaches
the whole tree, its 7,563 Rust files, whatever the change: none is a rule
of a file's reach. The runs counted no file a rule read nor tree it
walked, only its time; what each reads is its `reads` word.

| Rule | Processor | Reads | Why it costs |
|---|---|---|---|
| C-OWNERS-1 | 14.4 s | syntax trees | every place in every file that lifts a refusal of Clippy's, in an attribute or a macro's tokens, held to `ci/owners.tsv`'s grants, and what each lift names |
| the rule on the Wayland dispatch (since taken out, 20eef637946) | 9.6 s | syntax trees | walked every file of the server it judged |
| C-DATA-1 | 5.1 s | text | every file of every crate placed, and every literal of each crate's Rust read for a path into another crate's `src/` or `tests/` |
| C-TESTCODE-19 | 5.0 s | tokens | every test body of the workspace read without its comments and compared with every other |
| C-INVENTORY-3 | 4.2 s | tokens | the inventory of test kinds, read from every file's tokens |
| C-ORACLES-2 | 4.1 s | syntax trees | the call graph of the crates' syntax trees, from each oracle test to the pinned environment |
| C-NAMES-1 | 3.4 s | tokens | every identifier split into its words and each word judged |
| C-BUDGETS-3 | 2.8 s | tokens | every absolute budget of the crates held to `ci/budgets.tsv` |
| C-JOURNAL-1 | 2.7 s | syntax trees | every literal, format string and array of the crates read for a journal read that selects a short-lived unit by its unit |
| C-RUSTDOC-1 | 2.5 s | tokens | every file's first token and every `include!` of the crates |

**What changed.**
- **One reading of each file's tokens.** Each Rust file a rule asks for is
  lexed once a run, into a flat reading of its tokens that every thread
  shares (`atomos_conformance::flat`). A rule that reads tokens alone says
  so (`Reads::Tokens`) and runs on any thread. A file a parsing rule may
  read belongs to the first thread until it has run those rules, and the
  parse takes the same lexing. A token's place comes from the file's own
  lines: proc-macro2's own way kept a map entry per token, and perf
  (measure5) put a quarter of the reading's processor time there.
- **The index written out once a run.** It is made read-only and handed
  to the deps jobs (`atomos_ci::repository::shared`,
  `ATOMOS_CI_EXPORTED`).
- **rustfmt and cargo-machete judge the packages the change touched** since
  its newest ancestor on `develop`, where the tree has a staged or changed
  file, as a block's has. A clean tree, HEAD as it stands, is a commit
  judged, as a train's or a landing's tip is; it is judged whole by
  itself, so no caller has to remember a variable for it. So is a change
  that touches a file the job reads for every package
  (`atomos_ci::touched`, CONTRIBUTING's stage table).

**Verdicts kept on the machine, measured and dropped.** The first way built
kept each package's verdict in the lane's history on the machine. A
package then stood while every input of its verdict was unchanged: its
files, the toolchain's pin, the workspace's manifest and lock, and the
driver's own code. The build VMs' histories say how often that would
have held. They held 5,573 whole runs of the commit tier, counted once
each, since every slot's history on a machine holds a copy of each run;
510 of them fell in the last day and 1,681 in the last three. Each run's
tree was read from Git and compared with the machine's run before it.

| | Last day | Last three days |
|---|---:|---:|
| Runs, both trees known | 448 | 1,590 |
| A slot's first run on its machine | 0.7 % | 0.5 % |
| The workspace's manifest or lock, or the driver's code, changed since the machine's run before | 93.5 % | 90.0 % |
| The same, kept on every slot of the machine, every key | 76 % | 59 % |
| The same, shared by every build VM | 42 % | 30 % |

So "later runs" were the rare case, and first runs were not the cause:
the inputs every package shares move with nearly every run. The
coordinator ruled the base's verdict instead. `develop` passes stage 1
before anything lands on it, so only the packages the change touched
need judging. The kept verdicts were removed.

**What it spends now.** Below, the whole commit tier with the base's
driver (de62c0cb586) and the block's, in turn, ABBA twice, `--tier
commit`. The processor time is that of all jobs together; the load is
per core at each run's start.

Over a change of the shape a block gates (atomos-build3, load 1.6 to 2.7
a core): HEAD on develop e0e9fcec1cc, with the change of aacf6bf6804
staged on it (43 paths over four crates and two pages):

| Run | Driver | Load | Processor | Peak memory |
|---:|---|---:|---:|---:|
| 1 | base | 2.30 | 224.9 s | 6.80 GiB |
| 2 | block | 2.55 | 149.4 s | 6.43 GiB |
| 3 | block | 1.92 | 150.2 s | 6.43 GiB |
| 4 | base | 2.22 | 210.5 s | 6.79 GiB |
| 5 | base | 2.24 | 214.1 s | 6.79 GiB |
| 6 | block | 2.67 | 150.4 s | 6.43 GiB |
| 7 | block | 2.35 | 145.2 s | 6.42 GiB |
| 8 | base | 1.97 | 199.3 s | 6.80 GiB |
| 9 | block, every package | 1.59 | 201.7 s | 6.43 GiB |
| 10 | block, every package | 2.08 | 152.5 s | 6.43 GiB |

By job, the block's runs against the base's (processor):

| Job | Base | Block |
|---|---:|---:|
| format/rustfmt | 39.8, 42.1 s | 7.4, 7.4 s |
| deps/machete | 23.0, 22.6 s | 5.0, 5.1 s |
| lint/rules | 77, 81 s | 65, 66 s |
| deps/graph, deny, deny-fuzz, audit, derived | 18.2, 18.1 s | 9.4, 9.6 s |
| deps/shipped | 23.8, 26.0 s | 22.8, 23.3 s |
| docs/rules | 13.3, 14.4 s | 16.9, 16.7 s |
| unsafe/rules | 9.9, 11.2 s | 14.6, 14.4 s |

Over the block's own tree, which touches the driver's code and so judges
every package as before (atomos-build10, load 1.1 to 4.6 a core), the
block spent 158.6, 167.1, 195.1 and 196.7 s against the base's 178.7,
191.3, 200.9 and 217.2 s:
- `lint/rules` 52.8 to 65 s against 59.4 to 79 s;
- the deps jobs that read the shared copy 7.8 to 9.1 s against 15.8 to
  17.6 s;
- `unsafe/rules` 10.7 to 13.7 s against 9.0 to 10.4 s;
- `docs/rules` 12.4 to 16.0 s against 11.4 to 13.3 s.

The one reading costs the sets that run on one thread 1.5 to 4.5 s each.
Each of them read the base's way through one token rule, where it now
reads through the flat reading. It gives `lint/rules` 7 to 14 s. So it
stays, by the coordinator's condition: its loss is less than its gain in
every tier it runs in, and memory peaked lower, at 6.42 to 6.58 GiB
against 6.79 to 6.86 GiB.

**The findings are the same.** Every rule's findings were dumped over its
cases, whole and as touched, and each set's over the repository with
every breaker planted, whole and touched, on one thread and on three. The
dump was the base's line for line (atomos-build15, 267,731 lines; lint
62,385, unsafe 786, docs 2,660, deps 303 findings).

**Weighing the load: no reference piece, a run again.** No build VM's
processor counts the instructions a program retires: no `cpu` event
source on atomos-build2 to atomos-build21, AMD EPYC under Azure. The
coordinator's reference piece was tried: lexing, parsing and walking a
frozen copy of the conformance crate's sources, on one thread, timed by
that thread's processor time, median of three, before and after each
whole run (atomos-build17). It moved from 268 to 470 ms within one run.
The tier divided by it spread by plus or minus 9 %, no narrower than the
tier itself at plus or minus 9.5 % (157.5 to 194.3 s over seven runs of
one tree, atomos-build3). So it weighs nothing out of the load. By the
coordinator's rule, a whole commit tier above its bound that started on a
machine loaded above one a core is run once more by the driver, once the
machine's load is at most one a core within twenty minutes. The second
run's verdict counts, with the first's figure said beside it
(`atomos_ci::times::again_quiet`).

**What is left to 160 s.** Nothing, for a change of a block's shape: 145
to 150 s at loads where the base spent 199 to 225 s. A run that judges
every package is a clean tree -- a train's, a landing's tip -- or a
change to the workspace's manifest or the driver's code; runs 9 and 10
were asked so by the driver's own switch while it was built, since
removed.
It spent 152.5 and 201.7 s in two runs (load 2.08 and 1.59 a core),
`lint/rules` 49.8 and 66 s and rustfmt 29.5 and 41.6 s in them. So it
stays up to 40 s above 160 s on a loaded VM, and the next largest costs
are:
- `lint/rules`, 65 s;
- rustfmt over every package, 40 s;
- `deps/shipped`, 23 s;
- `deps/machete` over every crate, 21 s;
- `docs/rules`, 17 s;
- `unsafe/rules`, 14.5 s.

## Limitations

- One run of each stage, on one VM, a measuring process's account of its
  reaped children: it counts what each stage's processes waited for, as the
  driver's `wait4(2)` does for each job since this block (roadmap M0.212),
  and not what a process left behind spent after its parent ended.
- Processor time still moves with what shares a core with the work, and
  with what a run finds cached, and, on the driver's own jobs, with the
  load: six runs on two VMs spread from 56 to 87 s on line J, and from 98
  to 159 s on the rules of cirust5a to 5c. The bound sits three robust
  spreads above their level; the gates' runs, kept in each machine's
  `stages.tsv` from now on, say whether that holds, and a bound crossed by load alone is a defect of this measurement,
  answered by measuring again -- and, since block rulescost2, by the
  driver's one run again on the machine quiet, the first's figure said
  beside the second's, where the machine was loaded above one a core.
