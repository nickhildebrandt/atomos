# 0346 -- The synthetic heavy user project

**Date:** 2026-12-24
**Question:** How does what atomos spends on a project grow with the
project ([decision 0279](../decisions/0279-the-rules-and-checks-of-the-test-strategy.md)
section 4, STD-PERF-03)? The synthetic heavy user project
(`atomos_synthetic::project`, written by `cargo xtask bench --synthetic
<scale>` and measured by `--measure-synthetic`)
is planned at scales 1, 2, 4 and 8 -- 16 to 128 machines -- and the
exponent of each quantity's growth fitted: the steps of its plan, and the
processor time `atomos validate --plan` spends on it.
**Answer:** **The plan grows linearly, 2,636 steps a scale, exponent
1.000; the processor time nearly quadratically, exponent 1.87** -- 0.66 s
at scale 1, 2.35 s at 2, 8.76 s at 4 and 32.1 s at 8, each doubling
costing 3.6 to 3.7 times as much, measured with the scales interleaved
round by round so that the machine's load weighs on each alike (series
3, below; the scales measured one after another, series 2, gave 1.90).
The cause is read in the code: `atomos validate` checks a project's
machines in turn (`crates/atomos-cli/src/validate.rs`, `every`), and each
machine's check reads, renders, parses and assembles every machine of
the project again and keeps the one asked for (`reading.rs`, `assembled`
and `every_machine`), so the work is the machines squared. Roadmap
M15.118 assembles the project once; until then the processor time's
exponent is a row of `ci/budgets.tsv`, `synthetic-processor-exponent`,
recorded as a measurement, and the steps' exponent beside it,
`synthetic-steps-exponent`, a count gate, `<= 1`, which atomos-cli's
test of `validate` holds at scales 1 and 2.

## Input

The tree of this block (standardsbudgets, on develop 247899385a), built
as a release builds it (`cargo build --release -p atomos-cli --bin
atomos`; the driver `-p atomos-xtask` in its `tooling` profile) on a
build VM of 64 logical processors.

**Series 3** (the row's; fix round 1, atomos-build15, 2026-12-24 17:57
to 18:10 CET): `cargo xtask bench --measure-synthetic <atomos> --into
<dir> --rounds 8` (`atomos_ci::bench::synthetic::measured`) writes the
scales 1, 2, 4 and 8, and in each of eight rounds plans every scale once
with `atomos validate <scale> --plan`, in turn and the next round in the
reverse order, so that a load that rises or falls over the measurement
falls on every scale alike; it reads each run's processor time, user and
kernel, of the process and the children it waited for (the usage
`wait4` reaps it with), and
the steps its plans hold, which must be the same in every round; and says
each scale's median, its range and the exponents:

```sh
atomos-xtask bench --measure-synthetic target/release/atomos \
  --into target/synthetic-20261224T165742 --rounds 8
```

**Series 1 and 2** (the block's first run, atomos-build, 12:08 to 12:22
CET): each scale written by `cargo xtask bench --synthetic <scale> --into
<dir>`, planned once to warm the page cache and then seven times, the
scales one after another, each run timed by bash's `time`, the load
average before it read from `/proc/loadavg`:

```sh
for s in 1 2 4 8; do
  atomos-xtask bench --synthetic $s --into $S; cd $S
  atomos validate . --plan > /dev/null 2>&1
  for r in 1 2 3 4 5 6 7; do
    cut -d' ' -f1 /proc/loadavg; time atomos validate . --plan > /dev/null 2>&1
  done
done
```

The project at scale 1 (its tree's fingerprint 8f3e5a34beb02af1, the
generator's golden test, `crates/atomos-synthetic`): 16 machines, a group
of four kinds four times -- `files-NNN`, `services-NNN`, `desk-NNN` (a
class, many instances) and `runner-NNN` (a virtual machine) -- on one
network the internet is reached from; 2,000 files to ship, 125 a machine,
each its own file of the tree; 300 services of the operator's, 75 on each
`services` machine; ten variables run as commands, the first ten
machines' -- 2,017 files in all. It raises no finding to acknowledge: an
acknowledgement names its finding's digest, which only `atomos validate`
gives and no generator copies (roadmap M0.288). Series 1 and 2 planned
the project as first written, its runners each with a pool and the
acknowledgement of the finding a pool without a backup raises, copied --
eight steps more a scale; the steps' exponent is 1 in both. Every scale
validates (exit 0) and is planned whole.

## Results

Series 3, the scales interleaved, the medians of eight rounds, the load
average 106 at its start and 72 at its end on 64 processors:

| Scale | Machines | Steps | Processor | Range |
|---:|---:|---:|---:|---:|
| 1 | 16 | 2,636 | 0.66 s | 0.44-0.71 s |
| 2 | 32 | 5,272 | 2.35 s | 1.49-2.52 s |
| 4 | 64 | 10,544 | 8.76 s | 6.82-9.08 s |
| 8 | 128 | 21,088 | 32.10 s | 25.64-34.91 s |

The exponent, the slope of the least-squares line through the logarithms
of the medians against the logarithm of the scale: **1.000** for the
steps (each doubling doubles them exactly), **1.87** for the processor
time (1.83 from scale 1 to 2, 1.90 from 2 to 4, 1.87 from 4 to 8). The
whole measurement took 12 min 36 s on the clock.

Series 2, the scales one after another, the medians of seven runs (the
project as first written, 2,644 steps a scale):

| Scale | Machines | Steps | Processor | User | Kernel | Range | Wall | Load average |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 16 | 2,644 | 0.62 s | 0.47 s | 0.14 s | 0.59-0.64 s | 1.26 s | 68-73 |
| 2 | 32 | 5,288 | 2.20 s | 1.69 s | 0.52 s | 2.16-2.29 s | 4.71 s | 65-99 |
| 4 | 64 | 10,576 | 8.12 s | 6.34 s | 1.81 s | 8.07-8.44 s | 17.49 s | 139-234 |
| 8 | 128 | 21,152 | 32.58 s | 24.39 s | 7.74 s | 30.81-36.91 s | 71.00 s | 49-216 |

Its exponent, 1.90 for the processor time (1.82, 1.89 and 2.00 a
doubling) and 1.93 for the wall time, mixed the load with the growth:
scale 1 ran at a load of 68 to 73 and scale 4 at 139 to 234, and series
1, on the same VM an hour before at a load of 110 to 400 -- six times its
processors -- gave the same steps and medians of 0.98, 3.78, 14.31 and
37.00 s of the processor, an exponent of 1.76: the machine's load
inflates the processor time of a run by up to twice (scale 4's last two
runs, as the load fell, took 6.8 s against 14.8 s before). Series 3
interleaves the scales so that the load cannot fall on one more than
another; its fit is the row's. The exponent stays a measurement until
M15.118 brings it near 1 on a quiet machine.

## Reading

- **The steps**: 145 a `files` machine (its 125 copies and the steps
  every machine has), and so on for each kind, the same at every scale;
  the plan is a function of each machine alone, which the count gate
  holds.
- **The wall time** (series 2) is twice the processor time at every scale: the
  command waits as long again as it works, a share that does not change
  with scale; on what, this measurement does not say -- the run's own
  timeline (`ATOMOS_TIMINGS`) would.
- **What is not measured**: the resolver's iterations, which no instrument
  counts yet; the project's container images, source recipes and base
  components fetched finished from the central store, which the
  configuration does not say yet (record 0300), and every module enabled
  once -- roadmap M0.323; and a build of the project, which needs Debian's
  archive and hours.
