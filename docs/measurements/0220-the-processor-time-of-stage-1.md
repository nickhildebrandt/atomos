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
  answered by measuring again, never by a retry.
