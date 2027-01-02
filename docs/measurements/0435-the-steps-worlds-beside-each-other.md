# 0435 -- The steps test's worlds beside each other

**Date:** 2026-12-26; the review's runs on build16 and build21 2026-12-27;
amended 2026-12-28, the admission moved onto the broker of M0.493; the
final tree's runs of `stepped::` 2026-12-29 (the second review)
**Question:** How long does the gateway's test of the threat feed's steps
(`a_router_keeps_the_version_before_where_its_threat_feed_fails`) take once
its eight worlds of tests of steps boot beside each other, as many at once
as the host has room for (roadmap M0.491), against one after the other --
alone on a build VM and beside a full load of other QEMU tests -- and how
long does each world take beside its neighbours? What does a world need of
the host, and what does the room have to count so that a world started
beside others still comes up in time? What would M0.13's snapshot still
win? And on the final tree -- under the CI's broker and without one --
how long do `stepped::`'s tests of steps take against one after the other?
**Answer:** **Where the host has processors to spare, the eight worlds take
a fraction of the time they took one after the other: 668 s at eight at
once on a build VM idle as the worlds began (build18), 1,145 and 1,724 s at
five and three at once on build16, 2,034 s at two at once beside seven
other QEMU tests on build21 -- against 3,863 to 3,893 s one after the other
in the same kinds of load, 2.2 to 5.8 times faster alone and 1.9 times
beside the load.** No run on build16 or build21 was quiet: other lanes kept
them 77 to 100 % busy, and every row says its host's load. Admitted by
every processor the host has, eight worlds on a VM 100 % busy each booted
at a quarter of its speed and every one failed: the prober stopped waiting
before the image came up. So the room counts the processors no other
program kept busy while the main world ran, with the run's own time; a
world needs its machines' memory with what QEMU holds beside each (17.75
GiB for the gateway's as measured, 128 MiB each; 17.6 GiB as the broker
now reserves them, 64 MiB each) and their processors (2). That room is the host's as
the worlds start, and nothing holds it for them after: on build16 eight
worlds admitted on 22 spare processors failed the same way when other lanes
took the host to 99 % busy (load up to 234) a minute later; and beside
seven other tests, whose machines no admission counts outside the CI, one
run's machines together outgrew the run's memory bound and were killed
(216.5 GiB). **Amended 2026-12-28:** the measured tree took the less of
that room and a grant the CI's acceptance stage handed the test, the most
it held in its last runs; neither stands now. Where the run names the
broker of the host's memory (M0.493), each world's boot reserves its
machines' memory there in one request and waits until it fits, and the
processors alone size the worlds; where it names none, the room is the
memory the host has available, no longer less four gibibytes the driver
kept, which develop dropped. And the gateway's eight tests of steps are
eight tests of their own on develop, each one world, which the CI's
acceptance runner starts beside each other (e215689c98): this sizing now
serves a run of several tests of steps, as `stepped::` asks.
The brief expected 900 to 1,200 s for the whole test; with the breaking run
after the worlds, which this test runs and which is unchanged, the whole
test took 2,365 to 4,487 s where it passed against 3,950 to 5,113 s before
(foldtrainn) and over 6,200 s on build16. M0.13's snapshot would still win
~145 s a wave and sixteen boots' processor time.
**Amended 2026-12-29 (the final tree):** `stepped::`'s test of three
worlds took 784 to 884 s through the CI's acceptance runner and its
broker, its three worlds at once, against 919 to 1,056 s one after the
other on the base -- about 165 s, two worlds' time, less -- and 790 s
without a broker; its three worlds' reservations, 54,144 MiB under one
account, were held at once and none was refused (the mark of the second
review's finding 1). Its test of one world took as long as before (650 to
743 s against 674 to 730 s). Beside the seven other tests the three
worlds again began at once and passed, the test in 910.6 s against 979.1
s on the base, every one of the nine green; a run before it failed in its
main world's `exhaustion:fork_bomb`, before any world began, a claim the
base fails on a starved host too.

---

## Input

- **The test:** `crates/atomos-cli/tests/qemu.rs`'s
  `a_router_keeps_the_version_before_where_its_threat_feed_fails`, the
  guarding gateway (`-m 16384 -smp 1`) beside the prober (`-m 1536 -smp
  1`): a main world, its first round and the operator's tests, then one
  world for each of the eight tests of steps of its configuration, each
  asked one round of every claim the main world held after its boot and
  one after its act.
- **Before:** the brief's base, 42a0954470 (foldtrainn's pin): the worlds
  one after the other (`steps::each`, a plain loop).
- **After:** the worktree of the brief worldsbeside on that base: the
  worlds beside each other (`testing::admission`, `steps::beside_each_other`).
  The first run below admitted by every processor the host has; the
  second and third by the share of them idle while the main world ran;
  the fourth and fifth as built, the run's own time counted as spare too.
- **After the review** (2026-12-27): the same, and the images made once
  in a run -- the gateway's, which opens a copy of its vault, was made
  again in each world before (`kept::MadeOnce`) -- and the memory a CI
  granted the run, which no run here was granted (a QEMU test run outside
  the CI is no acceptance stage) and which the broker's reservation has
  since replaced.
- **A full load:** the steps test beside seven other heavy QEMU tests of the
  same target in one `cargo test` (`--test-threads=8`): the flagship, the
  project's machines beside each other, the router serving its network, the
  protection matrix's topologies, the application asked and broken, the
  threat feed's listing, and `atomos test`'s own claims test.

## Hardware

Azure `Standard_D64alds_v7` build VMs (AMD EPYC 9V45, 64 processors, 252
GiB, no swap, Debian 13, kernel `6.12.122+deb13-cloud-amd64`), shared with
other lanes' runs: atomos-build8, -build11, -build12, -build16, -build18,
-build20 and -build21 (and foldtrainn's on -build3 and -build21). Each
run's host and its load are named with it.

## Method

- Each run is one run of the test target on the named VM,
  [as a QEMU test is run](README.md#running-a-records-commands), its
  output stamped line by line with the local clock as it arrived; a run's
  time is libtest's "finished in" for the target.
- After the change the run says how many worlds it took at once and by
  what (`note: 8 worlds of tests of steps, N at once at the most: ...`) and
  each world's own time -- when it began after the first, and how long it
  took. From the review's runs on, the QEMU test says them in its own
  output too (`--nocapture`), so that a passing run keeps them.
- Beside each run after the change, the host's `/proc/stat` first line,
  `/proc/loadavg`, `MemAvailable` and `/proc/pressure/{cpu,memory}` every
  ten seconds, read over ssh; a host's busy share is the busy ticks
  (`user`, `nice`, `system`, `irq`, `softirq`, `steal`) over all of them
  between two readings.
- **What a world needs:** QEMU's and the TPM emulator's resident memory
  above the guest's, read from `ps -o rss` of the main world's machines on
  build21 on 2026-12-26: QEMU held 45 to 56 MiB above its guest's memory
  (the gateway's 16 GiB and the prober's 1.5 GiB), swtpm about 8 MiB --
  the measured admission counted 128 MiB, twice that, for what these
  machines have none of (a display's video memory); it now counts what the
  broker reserves (`atomos_qemu::reservation::needed`, 64 MiB without a
  display, measurement 0436).
- **Before, alone:** foldtrainn's runs on the same base and the one before
  it (its report, "The steps test's time": `foldtrainn-report.md`, a lane's
  report of 170,139 bytes, SHA-256
  `6ff45cd6970120d232ebef55afe66c7cada04511251165b5f81083d313f87d94`, not
  in the repository), with its split of one run into worlds, boots and
  rounds; and this lane's own on build16.

## Raw numbers

Times in seconds; a host's load and busy share over the window of the main
world and of the worlds. A world's time is the run's own line for it where
it said one, else from its directory's first file to its image's console's
last line, as is a main world's; the steps' span from the first world's
start to the last world's end; "busy" is the host's share of busy ticks
over the run, from the samplers.

**Before -- one world after the other (base 42a0954470 and its parent).**

| run | host, load | main world | each world | the eight worlds | whole test |
|---|---|---|---|---|---|
| foldtrainn `mends-qemu-threats-4` (91705b2325) | build3, beside both `stepped::` tests | 579.6 | 348.0, 435.1, 404.7, 425.3, 402.3, 401.3, 403.2, 406.5 | 3,226.6 (sum), 3,818.1 with the gaps | 3,950.35 |
| foldtrainn `mends-qemu-threats-6` (e32bd194e2) | -- | -- | -- | -- | 5,113 |
| foldtrainn `mends-qemu-threats-7` (42a0954470) | build21, load 14 to 45 | -- | -- | -- | 5,040.98 |
| this lane, alone (42a0954470) | build16, load 88 to 157 | 660 | 488, 527, 506, 502, 548, 484, 444, 352 | 3,863 | over 6,200: cut by the run's limit in its breaking run |
| this lane, beside seven (42a0954470) | build11, eight tests, load 70 to 120 | 591 | 582, 445, 468, 521, 403, 388, 527, 546 | 3,893 | over 4,500: cut by the run's limit in its breaking run |

foldtrainn's split of its first run: each step world's prober boots in
about 72 s and its image in about 22 s; the world's one round of every
claim the main world held takes 244 to 321 s; its act and its own checks
under 15 s.

**After -- the worlds beside each other.**

| run | admission | host, load, busy | at once | main world | each world | the eight worlds | whole test |
|---|---|---|---|---|---|---|---|
| 1 | every processor | build21, load 156 to 526, 100 % busy | 8 | 556 | 295 to 312 (the run's own lines), each failed: the prober stopped waiting before the image came up | 312 | 1,023.30, red |
| 2 | idle share | build12, load 30 to 475, 75 % busy | 4 | 570 | first four 568, 578, 579, 625 | -- (the run was abandoned at 18:46 UTC, its follower lost) | -- |
| 3 | idle share | build8, load 46 to 278, 87 % busy | 2 | 755 | 570, 577, 469, 526, 459, 476, 361, 387 | 1,971 | 4,439.24, green |
| 4 | as built | build18, 2 % busy as it began, 73 to 78 % (load 42 to 172) once other lanes came | 8 | 560 | 529, 553, 560, 580, 594, 603, 605, 668 | 668 | 3,150.45, green (its breaking run under the load that came) |
| 5 | as built | build12, idle as it began, 47 % busy over the run (load 2 to 200) | -- | -- | -- | -- | 2,365.36, green (a passing run keeps no workspace, and libtest shows a passing test's notes to nobody: the QEMU test held its sizing and its worlds' times, which were not kept) |
| beside seven | idle share | build20, eight tests, load 8 to 209, 70 % busy | -- | red at 600: the image did not answer the prober's round within the kit's bound (89 of 177 answered), as base's main world did alone on build21 at load 87 | -- | -- | -- |

Run 1's worlds, read from their consoles and captures: the image's guest
reached its DHCP server about 65 s into its boot, some 270 s after QEMU
started -- a quarter of its speed -- by when the prober had stopped waiting
for it on its LAN; `ip route replace 198.18.0.0/24 via 192.168.10.1`
then failed, the address not yet the prober's.

**After the review -- on build16 and build21, none of them quiet.** The
tree of the review's round (images made once). "Alone": the steps test
by itself; "beside seven": in one `cargo test` with the seven others of
the full load above (`--test-threads=8`).

| run | host, load, busy | at once (spare of 64) | each world | the eight worlds | whole test |
|---|---|---|---|---|---|
| alone 1 | build16, 77 % busy over the run, 99 % (load 122 to 234) over the worlds -- **not quiet** | 8 (22) | 496 to 510, each failed: the prober stopped waiting before the image came up, as run 1 above | 510 | 1,215.75, red |
| alone 2 | build16, 82 % busy, load 21 to 452 -- **not quiet** | 5 (10) | 648, 723, 637, 754, 663, then 443, 457, 482 | 1,145 | 3,921.81, green |
| alone 3 | build16, 88 % busy, load 45 to 699 (its sampler's first 41 minutes) -- **not quiet** | 3 (7) | 589, 528, 607, then 588, 479, 501, then 564, 616 | 1,724 | 4,368.77, green |
| beside seven 1 | build21, 100 % busy -- **not quiet** | -- | -- (the main world did not answer within the kit's 10 minutes, as the base's did on build21 at load 87) | -- | red in its main world |
| beside seven 2 | build21, 83 % busy, load 38 to 566 -- **not quiet** | 2 (5) | 496, 557, 506, 525, 525, 491, 445, 460 | 2,034 | about 4,487, green (two of the seven red by their own time bounds) |
| beside seven 3 | build21, 20 % busy, load 6 to 77 over its 959 s | -- | -- (the main world did not answer within the kit's 10 minutes, as in run 1) | -- | red in its main world |

A run lost to the VM, not counted: alone on build16, the VM restarted under
it at about 01:12 UTC. A run killed for its memory: beside seven on build21
at 01:23 UTC, the run's machines together outgrew its unit's bound (216.5
GiB at their peak) -- the worlds' room was the host's memory free as they
started, and the seven others' machines, which no admission counts outside
the CI, started after.

**What a world needs.** The gateway's world: 16,384 + 1,536 MiB of guest
memory and 2 × 128 MiB beside them, 17.75 GiB (2 × 64 MiB, 17.6 GiB, as
the broker reserves them now); one processor each, 2. The
build VMs had 183 to 247 GiB free to give and so room in memory for 10 to
13 worlds; their processors bound them -- 64 on an idle host, 32 or more
worlds' worth, none on one other lanes kept busy.

**The final tree -- `stepped::`, 2026-12-29.** The second review asked
for the final tree, before and after: "before" is develop's 5462dc9ed0
(the worlds one after the other), "after" the block's final tree (the
worlds beside each other, the broker's apart mark). `stepped::` holds two
tests: one of three worlds of tests of steps
(`a_test_s_steps_are_taken_in_a_world_of_its_own_each_act_settled_and_its_last_check_broken`,
each world the image of 16 GiB and the prober of 1.5 GiB, 17.6 GiB
reserved) and one of one world, which fails by design
(`a_machine_that_does_not_settle_...`). **Method:** each run one run of
the test target, the VM picked by the tools, runs side by side on
different VMs (Azure `Standard_D64alds_v7`, 64 processors);
through the CI's acceptance runner and its broker -- cargo's target
runner handing the test program to `cargo xtask acceptance` built from
the same tree, each test by `--exact` with a deadline of 10,800 s,
`RUST_TEST_NOCAPTURE=1` so that a passing test's notes are kept, and a
run directory of its own (`ATOMOS_CI_RUN`) -- or by `cargo test` without
a broker. Beside each run the VM's `/proc/stat`, load and `MemAvailable`
every 10 s; "busy" is the busy ticks over the run. A test's time is the
runner's, its waits for memory under 0.03 s in every run.

| run | tree | host, busy, load | three worlds | at once, reserved | one world | worlds' times (three) |
|---|---|---|---|---|---|---|
| alone 1 | before | build16, 43 %, 10 to 88 | 1,055.8 | 1, 18,048 MiB | 713.0 | -- |
| alone 2 | before | build11, 40 %, 4 to 123 | 995.2 | 1, 18,048 MiB | 729.7 | -- |
| alone 3 | before | build8, 11 %, 3 to 17 | 919.3 | 1, 18,048 MiB | 673.6 | -- |
| alone 1 | after | build12, 8 %, 1 to 14 | 784.0 | 3, 54,144 MiB | 742.7 | 234, 94, 98 |
| alone 2 | after | build2, 43 %, 4 to 157 | 884.5 | 3, 54,144 MiB | 686.3 | 212, 81, 81 |
| alone 3 | after | build21, 15 %, 1 to 20 | 808.0 | 3, 54,144 MiB | 650.3 | 232, 103, 103 |
| no broker | after | build10, 34 %, 10 to 113, beside a run of nine on the same VM | 789.8 for both tests (libtest) | 3, by 107.0 GiB available | -- | 219, 95, 95 |
| beside seven | before | build11, 23 %, 1 to 91, all nine green | 979.1 | 1 | 652.4 | -- |
| beside seven | after | build21, 22 %, 4 to 114 | red at 518.0: the main world's `exhaustion:fork_bomb` (248 of 258), before any world began | 3, 54,144 MiB | 784.1 | 305, 175, 174, all three passed |
| beside seven, again | after | build8, 24 %, 6 to 78, all nine green | 910.6 | 3, 54,144 MiB | 824.7 | 289, 116, 116 |

Every world of a test began 0.0 s after the first; the runner sized the
three worlds at three at once on 36 to 58 spare processors. A first pair
of runs beside the seven (before on build10, after on build5) is not
counted: three of the seven failed within 50 s, the harness having named
them no run directory; the others and `stepped::` ran on, the three
worlds 1,140.1 s before and 773.8 s after (worlds 217, 81, 84 s).
`exhaustion:fork_bomb` fails where the host starves the guest, on the
base as well (2026-12-26, parallelboots); a run of the base beside the
seven passed it. The base's tests say no world's own time, which the
block added.

## What M0.13's snapshot would still win

- **One after the other**, a snapshot of the settled main world restored
  for each world takes away each world's two boots (~95 s) and turns its
  boot's first round into a round on settled machines (~50 s shorter):
  ~145 s a world, ~1,170 s of the eight worlds' ~3,230 s (foldtrainn).
- **Beside each other**, the steps take as many waves as the admission
  needs -- ⌈8 / at once⌉ -- each as long as its slowest world. The snapshot
  wins ~145 s a wave: on an idle host taking all eight at once, one wave,
  ~145 s of the worlds' 668 s (22 %); at two at once,
  four waves, ~580 s.
- **And it frees the host**: sixteen boots fewer, each a prober's ~72 s
  and an image's ~22 s of a processor, and the first round's settling --
  room a busy build VM would give to more worlds at once.
- What it does not win: the round after the act, which asks every claim
  the main world held (~245 s a world) -- the larger part of a world, won
  back only by a round that asks less.
