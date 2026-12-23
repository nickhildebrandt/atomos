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
whole index first, now half of the whole. On line J (dc72c38ca), before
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
