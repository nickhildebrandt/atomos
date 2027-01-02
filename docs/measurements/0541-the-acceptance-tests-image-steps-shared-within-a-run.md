# 0541 -- The acceptance tests' image steps shared within a run

**Date:** 2026-12-29, the final tree's runs and the guard's on 2026-12-30
**Question:** How much of the effect stage, and of a lane's QEMU run, is
saved when the QEMU acceptance tests of one run share the results of
image steps with the same key (D-20261229-1656, amending Q-081; roadmap
M0.640)? How many steps does a run run, how many are distinct, how many
are served? Does holding a step's key while a test runs it cost more than
it saves? And should the nightly guard compare the steps' raw layers, or
a normal form of them?
**Answer:** **Sharing serves about half of a part's image steps and runs
each distinct step once: on the final tree, part 1/2 served 2,286 to
2,310 of its 4,763 to 4,846 steps (48 %) and part 2/2 2,723 to 2,775 of 5,073 to 5,323 (52 to 54 %),
none of them run twice. Its minutes are within the noise of these hosts:
three runs a side gave part 1/2 105 min 41 s shared against 120 min 57 s unshared on the mean (81 min 27 s to 124 min 20 s against 113 min 16 s to 127 min 36 s) and part 2/2
109 min 35 s against 121 min 53 s (96 min 42 s to 134 min 50 s against 87 min 36 s to 147 min 29 s), each run's host shared with other runs' machines in
none to nine tenths of its looks and each run losing 4 to 35 tests to
their time. The lock saves what it is for and costs nothing these runs
can see: without it (round 1's first lock) 228 of 2,756 steps ran twice;
with it none did, and no shared run took longer than the longest
unshared run of its part. The guard, run once whole as build22 runs it, compared
5,225 later runs of steps, every one alike, and kept its run; its check
passed. A lane's `ranked::` (7 machine tests) ran its tests in 210 s
against 316 s (-34 %), 21 steps run and 147 served.** A layer holds no
time of a file's, so the raw layer is the normal form: the guard
compares digests.
**Consequence:** the effect stage shares by default, and a lane's QEMU
run shares once the coordinator installs its sharing form; the lock
stays; the guard `steps-compared` compares raw layers' digests, and its
check reads its last run. What sharing saves of a part's minutes is not
resolved by runs on shared hosts: a quiet host's three runs a side would
resolve it, and none is to be had while the lanes run.

The runs' whole outputs -- each part's and the guard's log (28 MB in all), the
`ranked::` runs' logs, and a few comparisons and lost runs' logs -- are not in
the repository: they name the build machines' account and its home. The rest of
the raw numbers lies beside the record.

## Hardware

Azure build VMs, each an AMD EPYC with 64 threads and 251.6 GiB of memory,
Debian's 6.12 cloud kernel, `/srv/work` on local NVMe; five of them were
restarted under a run on 2026-12-30 (Azure's eviction of a spot VM, as the gate
reads a restart under a run). Each run lost was run again from the start, as
were one whose host (`atomos-build7`) could not make the run's directory, one
whose host (`atomos-build12`) built no QEMU test program and said no reason in
the part's log, one that waited for another's host and one that stopped because
the tree was staged while it was copied. Every host was shared with other runs:
the driver's half-minute looks counted other runs' machines beside the part's
tests in the share the tables give. No host was warm for the tree's first run on
it: each laid the sysroot and built OpenZFS's recipe first.

## Method

**The final tree** (2026-12-30): the block stepshare after fix round 1,
staged as index tree `dc8b8d29ba5e` at 01:07 CET; the part 2/2 runs
started again after 02:07 ran tree `99c1af1ae2e6`, which differs from it
in how the driver holds the share's place while it makes a share -- a
`flock(2)` on the directory itself rather than on a file in it -- in a
test and in the guard's naming of its tree: nothing a part run does or
costs. The tree that lands differs from both in this record, in
documentation and in a list of the tests' literal durations. Each part
three times a side, all at once from 01:07 CET, each run on a host of its
own, from the root of a checkout of the tree:

```text
cargo xtask ci --part 1/2 effect
ATOMOS_TEST_STEPS_COMPARED=$PWD/target/steps-compared-final-off-p1-r1 cargo xtask ci --part 1/2 --part 1/2 --part 1/2 --part 1/2 effect
```

The tool that started the runs stopped an older run of the same tree and
arguments, so the six runs of a part differ in how many times they name
it -- once to six times; the driver reads the last, and runs the same
part. A shared
run shares as the effect stage does by default: the driver made
`target/steps-shared/run-*`, named it in `ATOMOS_TEST_STEPS_SHARED` and
said its counts as the job ended. An unshared run names a comparison, as
the guard does: nothing is shared, every test keeps its own, each result
is held to the first kept under its key; its directory was read on its
host after the run and removed by its name.

**The guard** ran once, whole, as build22's unit runs it, from 01:17 CET
on the final tree, on `atomos-build11` from a checkout of it -- a host it
shared with part 1/2's third unshared run --, its machine's history a
directory of its own, which its check read back:

```text
ATOMOS_CI_HISTORY=<dir> cargo --locked xtask schedule run steps-compared
ATOMOS_CI_HISTORY=<dir> cargo --locked xtask schedule check steps-compared
```

**Rounds 1 to 3** (2026-12-29) ran part 1/2 on earlier trees, one run a
side a round: round 1 under the first lock, which held a step's key while
a build ran it but not once a package step had run in that build (so a
few steps ran twice); round 2 under the second, which held every key hand
over hand, a served step's too, so that the tests behind the one that
ran a step put its result back one after another; round 3, shared alone,
under the third, the final tree's, which lets the key go once the result
is found there (`run::from_the_cache`).

The lane's QEMU run is `ranked::`, the module of atomos-cli's `qemu`
target that builds most often (7 tests, 7 builds), run once unshared, as
a lane's QEMU run then ran it, and once sharing, its run naming an empty
directory of its own in `ATOMOS_TEST_STEPS_SHARED`, at the same time on
`atomos-build14` and `atomos-build7`, from 19:45 CET on 2026-12-29, each
[as a QEMU test is run](README.md#running-a-records-commands):

```text
cargo test --locked -p atomos-cli --features qemu --test qemu -- ranked::
ATOMOS_TEST_STEPS_SHARED=<an empty directory> cargo test --locked -p atomos-cli --features qemu --test qemu -- ranked::
```

## Results

The final tree, a run a row: the part's job (`effect/legacy`), its
processor time, the image steps the run ran -- each distinct, none run
twice, in a shared run -- and served, the tests its time failed, and the
host with the share of its looks that saw other runs' machines beside
the part's tests.

| Part, run | Shared | Part's time | Processor | Steps run | Served | Distinct (compared) | Later runs alike | Reds | Host, others beside |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1/2, 1 | yes | 81 min 27 s | 939 min | 2,477 | 2,286 | 2,477 | -- | 25 | `atomos-build16`, none said |
| 1/2, 2 | yes | 111 min 15 s | 1,005 min | 2,536 | 2,310 | 2,536 | -- | 19 | `atomos-build10`, 66 of 149 |
| 1/2, 3 | yes | 124 min 20 s | 1,118 min | 2,536 | 2,310 | 2,536 | -- | 20 | `atomos-build16`, 98 of 168 |
| 1/2, 1 | no | 121 min 59 s | 1,069 min | 4,749 | 0 | 2,536 | 2,213 | 10 | `atomos-build14`, 166 of 182 |
| 1/2, 2 | no | 113 min 16 s | 1,054 min | 4,749 | 0 | 2,536 | 2,213 | 12 | `atomos-build19`, 47 of 167 |
| 1/2, 3 | no | 127 min 36 s | 854 min | 4,540 | 0 | 2,481 | 2,059 | 35 | `atomos-build11`, beside the guard's run, 161 of 184 |
| 2/2, 1 | yes | 96 min 42 s | 1,009 min | 2,548 | 2,775 | 2,548 | -- | 4 | `atomos-build14`, 18 of 148 |
| 2/2, 2 | yes | 134 min 50 s | 940 min | 2,350 | 2,723 | 2,350 | -- | 28 | `atomos-build13`, 92 of 205 |
| 2/2, 3 | yes | 97 min 13 s | 925 min | 2,447 | 2,749 | 2,447 | -- | 10 | `atomos-build21`, 109 of 150 |
| 2/2, 1 | no | 87 min 36 s | 1,077 min | 5,197 | 0 | 2,445 | 2,752 | 7 | `atomos-build17`, 29 of 124 |
| 2/2, 2 | no | 130 min 35 s | 1,112 min | 5,121 | 0 | 2,408 | 2,713 | 10 | `atomos-build2`, 121 of 210 |
| 2/2, 3 | no | 147 min 29 s | 1,111 min | 5,088 | 0 | 2,377 | 2,711 | 9 | `atomos-build12`, its load at 280 on 64 threads at one look, 177 of 242 |

| Part | Shared: part's time, mean (range) | Unshared: part's time, mean (range) |
| --- | --- | --- |
| 1/2 | 105 min 41 s (81 min 27 s to 124 min 20 s) | 120 min 57 s (113 min 16 s to 127 min 36 s) |
| 2/2 | 109 min 35 s (96 min 42 s to 134 min 50 s) | 121 min 53 s (87 min 36 s to 147 min 29 s) |

The guard, the whole stage unshared and compared: 9,804 steps run, 4,579
distinct, 5,225 later runs of a step, every one noted alike and none
written down as differing; its kept run reads `compared` on the tree it
ran on, and `cargo xtask schedule check steps-compared` passed, exit 0,
saying the last run 0 h old. Its job took 207 min 27 s and 1,971 min of
the processor, the whole run 12,449 s; it ended with exit 1, its stage
red by 35 tests of timing that fell on a host that also ran part 1/2's
third unshared run -- a stage that failed is said first, and keeps its
run as far as it compared.

Earlier trees, part 1/2:

| Round, lock | Shared | Part's time | Steps run | Distinct | Run twice or more | Served | Reds | Host |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1, first | yes | 96 min 26 s | 2,756 | 2,528 | 228 | 1,754 | 5 | `atomos-build11`, 54 of 140 |
| 1, first | no | 122 min 21 s | 4,399 | 2,528 | 1,871 | 0 | 17 | `atomos-build12`, 74 of 186 |
| 2, second | yes | 120 min 44 s | 2,528 | 2,528 | 0 | 2,310 | 14 | `atomos-build7`, 16 of 180 |
| 2, second | no | 110 min 55 s | 4,741 | 2,528 | 2,213 | 0 | 7 | `atomos-build2`, 1 of 2 |
| 3, third (the final tree's) | yes | 106 min 22 s | 2,665 | 2,665 | 0 | 2,090 | 23 | `atomos-build7`, 135 of 152 |

| Run | Tests | Their time | The whole run | Image steps run | Served |
| --- | --- | --- | --- | ---: | ---: |
| `ranked::`, unshared | 7 passed | 316.4 s | 1,601 s | (not counted) | 0 |
| `ranked::`, shared | 7 passed | 210.4 s | 1,542 s | 21 | 147 |

Each unshared run kept 24 to 26 GiB of first results in its directory
and wrote no difference; each noted as many later runs alike as it ran
beyond the first. The runs' step counts differ by the tests that failed:
a failed test builds nothing after it, so a run that lost more tests ran
and served fewer steps.

**Does the lock cost more than it saves** (the brief's item 3)? What it
saves is exact: under the first lock, which let go of a step's key once
a package step had run in the build, 228 of part 1/2's 2,756 steps ran
twice or more; under the final lock, in four shared runs, none did. What
it costs is the time a test waits for a step another test of the run is
running, and then -- under the second lock alone -- for its turn to put
the result back: that convoy cost round 2's shared run its minutes, and
the third lock removed it. No shared run of the final tree took longer
than the longest unshared run of its part (the table above), so no cost of waiting
shows beside the host's own; the lock stays.

## What the figures do not say

Three runs a side, each on its own host, each host shared with other
runs to a degree that varied from none to nine tenths of its looks,
and each run losing a different set of 4 to 35 tests to their time, are
no interval: a failed test ends early and builds nothing after it, so a
run that loses more tests is shorter, and the part's minutes say as much
of the host as of the share. The step counts are exact, and so is what
is served. A quiet host's runs would say what sharing saves of the
minutes; none is to be had while the lanes run.

The raw numbers, beside this record in
[0541-the-acceptance-tests-image-steps-shared-within-a-run/](0541-the-acceptance-tests-image-steps-shared-within-a-run/):
`stepshare-measure/final-*` (each run's arguments, start and end, and an
unshared run's comparison as read on its host; the guard's in
`final-guard/`; the runs a spot eviction or a host's setup lost, kept
beside under their reason), rounds 1 to 3 in `{on,off}-p1-r{1,2}/` and
`on-p1-r3/`, the comparison of round 1 in
`stepshare-evidence/off-p1-r1-comparison.log`, and the two `ranked::`
runs' start, end and exit in `stepshare-qemu/` (`plain.*` unshared,
`stepshare.*` shared).
