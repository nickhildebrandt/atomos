# 0427 -- Processor-time budgets compared on one processor

**Date:** 2026-12-26
**Question:** Does holding every count of a processor-time budget to one
processor make the archive reader's shares (decision 0114) and the
picture loader's first frame (measurement 0173) agree from run to run on
a loaded machine, without moving what they measure; does the first
frame's overhead -- the helper's time in hundredths of the same decode
and resize in the test -- swing enough unheld to need the hold; and can
the reference measured beside each run say which runs are quiet, so that
the first frame's absolute 140 ms is judged only on those (roadmap
M0.339, the brief pinnedcounts)?
**Answer:** **Yes for the shares, little for the overhead, no for the
reference.**

- **A thread held while it runs holds no helper.** Every helper is started
  by the one thread `atomos_confinement::launch` keeps for it, which keeps
  the processors it was made with; the first frame's runs, held by a
  thread since 2026-12-25 (595b19b530), measured a helper that ran
  wherever the scheduler put it, and judged it "alone" by the other
  hardware threads of a processor it had not run on (section 1). Each
  run, and each share's test, now runs in a process of its own started by
  a held thread, and asserts that the helper or every reader counted was
  held there.
- **The shares agree:** held, the plain listing's paired runs spread over
  14 points between their quartiles where they spread over 59 unheld, the
  Zstandard listing's over 19 against 65, the breaker's over 7 against
  27; a test took 16.8 paired runs on average instead of 20.8, and 3 of
  900 verdicts fell to the median of forty-five, the coin's case, instead
  of 14. 300 of 300 runs passed on each side, every breaker beyond
  (section 2). The extraction, whose runs agreed unheld already, neither
  spread nor moved held, nor took longer by the clock: 305 of 305 held
  and 306 of 306 unheld passed, its test's quartiles 382--500--704 s held
  and 401--515--708 s unheld. Quiet, the shares stayed where they were.
- **The overhead hardly swings:** 110 hundredths at the median held, 110
  to 114 free, the quartiles 106 to 114 held and 110 to 118 free on a
  loaded machine; no test's median of nine or more runs came near 160
  either way, the most 140 unheld and 118 held (sections 3 and 5). The
  hold stays for the judgement of runs alone.
- **The reference cannot say quiet:** it is the decode and resize under
  test, so a slower decoder reads as a loaded machine -- with the decode
  done twice, a criterion of the reference within a tenth of its quiet
  value judged none of 20 runs, where the kernel's counts judged 14 and
  failed each; and it follows the helper's slowing only in part
  (correlation 0.61 in runs alone on a loaded machine; runs with the
  reference within a tenth of quiet took the helper up to 147 ms)
  (section 4).
- **A shared machine cannot judge the absolute figure:** with a held
  helper, nine runs alone on their core still took 141 ms and more in 2
  of 300 tests a side at a heavy load, slowed by other cores' work as a
  slower decoder would slow them (section 5). So the absolute 140 ms is
  judged on the machine reserved for it alone (the brief quietbudgets'
  step on atomos-build4), by the least of nine runs alone; a shared gate
  judges the overhead, passes a figure within the limit and says of one
  over it where it is judged -- for every absolute budget, in
  `atomos_testkit::budget::Absolute` (the coordinator's rulings of
  2026-12-26 and 27 on this lane's questions).

---

## Method

Every run on a build VM through `vm-run.sh`, under `nice`, with the tree
staged; each measurement's programs built once from the base tree
(89351de8c1, "before") and once from the staged tree ("after"), the two
interleaved run by run so that both meet the same load. The load: sixteen
loops of the base's listing test, each its own process and its readers,
beside the runs measured; the machine's busy share over each phase from
`/proc/stat`. The trials:

- `atomos-archive-reader`'s `listing_keeps_nine_tenths_of_the_speed_in_process`
  and `extraction_keeps_nine_tenths_of_the_speed_in_process`, each paired
  run's speed printed;
- `atomos-picture-loader`'s `the_first_frame_of_a_24_megapixel_jpeg_is_within_its_budget`
  and the new measurement `the_first_frame_held_and_free_measured`: 160
  pairs of runs, by turns a run held to the quietest processor in a
  process of its own and the same run free -- the helper started by the
  test process's launcher thread, the reference in a thread of the test
  process, neither held -- each run's helper time, reference time and
  whether it was alone on its core printed.

Logs and the runs' outputs: `~/tcc/offload-logs/pinnedcounts-*.log` and
`~/tcc/offload-logs/pinnedcounts-measure/`.

The block was rebuilt on 2026-12-27 on quietbudgets (16abfbbeb7), whose
`atomos_testkit::budget::Absolute` holds every absolute budget's runs
apart, each with every thread and helper it starts, and judges them
alone on the reserved machine only -- the first frame's among them. The
first frame's code measured here, the trial
`the_first_frame_held_and_free_measured` with it, was this block's before
that rebuild and is not in the tree; its source is kept with the logs
(`pinnedcounts-measure/confined-before-rebuild.rs`, and the whole block
then, `block-before-rebuild.patch`). The archive reader's shares were
measured on the code the tree holds, which `held::done_on` now starts.

## 1. The hold that did not reach the helper

`atomos_confinement::launch` starts every helper from one thread of its
own (`starter()`, `launch.rs:312-323`), made by the first thread that asks,
so that a helper ends with its parent process, never with the thread that
asked. `pidfd_spawn(3)` makes the child in that thread, and a child takes
the processors of the thread that made it (`sched_setaffinity(2)`). The
first frame's test held a thread of its own to a processor and asked for
the helper from there: the helper ran on whatever the launcher thread had,
every processor of the test process; and where the test ran alone
(`--exact`), the launcher was made by the first held thread and held every
later helper to that first processor, whichever the later runs chose.
The reference was held; the helper was not; and "alone" read the other
hardware threads of the reference's processor.

Measured on the staged tree's helper, held in a process of its own:
`processors_of` the helper said one processor in every run (the held run
asserts it); free, it said 64. Beside a neighbour decoding on the other
hardware thread of its core, the held helper took 150 to 168 ms where
alone it took 104 to 116 (atomos-build2, its first test of the staged
tree): the hold reaches it.

flakes5's measurement of the shares held (measurement 0343, section 8)
held the readers because its test thread was held before any reader was
started, so that the launcher was made held; a test run beside the others
would not have been.

## 2. The archive reader's shares, held and unheld

atomos-build21, 64 processors; the listing phase 49 % busy (load 28 to 33).

| listing (300 tests a side) | unheld | held |
| --- | --- | --- |
| tar: each paired run, quartiles (1st, 5th, 95th, 99th percentile) | 103--162 % (38, 56, 241, 306) | 117--131 % (47, 69, 213, 296) |
| tar: paired runs below the floor of 90 % | 1145 of 6248 | 541 of 5049 |
| tar: a test's median, 5th--95th percentile | 112--148 % | 118--130 % |
| tar.zst: each paired run, quartiles | 107--172 % | 125--144 % |
| tar.zst: a test's median, 5th--95th percentile | 117--164 % | 126--140 % |
| breaker (twice): each paired run, quartiles | 50--77 % | 58--65 % |
| breaker: a test's median, 5th--95th percentile | 53--68 % | 58--64 % |
| paired runs a test took, on average (tar, tar.zst, breaker) | 20.8, 20.2, 18.9 | 16.8, 16.7, 15.9 |
| verdicts by the median of forty-five | 14 of 900 | 3 of 900 |
| tests passed | 300 of 300 | 300 of 300 |

The extraction, on the final code: 306 tests unheld and 305 held,
interleaved, eight at once on each of five ordinary lane VMs
(atomos-build13, 19, 20, 5 and 14, 2026-12-26 22:00 to 2026-12-27 01:25)
beside the other lanes' work and no load of this measurement's own --
the three VMs whose phase ended 65 to 70 % busy, the load read between
12 and 193; the two others stopped by `vm-stop.sh` once 300 a side had
ended, the eight tests each had running then not counted
(`pinnedcounts-measure/extraction-fix1/`, its `summary.txt`):

| extraction (300 tests and more a side) | unheld | held |
| --- | --- | --- |
| tar: each paired run, quartiles (5th, 95th percentile) | 95--104--116 % (70, 156) | 96--105--117 % (69, 160) |
| tar.zst: each paired run, quartiles (5th, 95th percentile) | 93--103--115 % (67, 149) | 95--105--115 % (68, 151) |
| breaker: each paired run, quartiles (5th, 95th percentile) | 44--49--54 % (31, 69) | 45--49--55 % (31, 75) |
| a test's median, 5th--95th percentile, least: tar; tar.zst | 99--112 %, 96; 98--111 %, 94 | 100--114 %, 97; 100--111 %, 92 |
| a test's median, breaker, 5th--95th percentile, least | 45--53 %, 37 | 46--54 %, 43 |
| paired runs a test took, on average (tar, tar.zst, breaker) | 20.5, 22.6, 15.0 | 20.0, 20.4, 15.1 |
| verdicts by the median of forty-five | 27 of 918 | 17 of 915 |
| paired runs whose whole took no more than its half (speed 0) | 103 of 17,800 | 82 of 16,945 |
| tests passed | 306 of 306 | 305 of 305 |
| a test's time by the clock: least, quartiles, most | 219, 401--515--708, 1366 s | 223, 382--500--704, 1326 s |

The extraction's runs agreed unheld already: its work is the file
system's as much as the processor's, on both sides alike. Held, it
neither spreads nor moves, nor takes longer by the clock: the hold costs
the extraction's test no time. A paired run of speed 0 is a run whose
whole archive's own count came out no larger than its half's under the
load -- the base's `Share` saturates the difference -- on both sides
alike; the sign test counts it as one run below the floor. The first
attempt, 30 a side, four at once beside sixteen loops of the listing
(load 126 to 229), had five held tests run past the ten minutes their
child was then bounded by (`Timeout::Build`), where unheld ones took up
to 880 s: the bound was too short for either side, not the hold too
slow. The child's bound is the one beyond any delay
(`Timeout::Acceptance`), and of the 611 tests above the longest took
1366 s, unheld.

Quiet, one test at a time on atomos-build2 before the load: held, the
listing read 122 % (tar) and 132 % (tar.zst), the breaker 61 %; the
extraction 105 % and 102 %, its breaker 49 %. Measurement 0343 read
unheld 122 % and 138 %, the breaker 60 %.

## 3. The first frame's overhead, held and free

`the_first_frame_held_and_free_measured`, atomos-build13: twice alone
(the machine 16 % busy, "quiet"), then eight at once (43 % busy,
"loaded"); 320 and 1280 pairs.

| | quiet, held | quiet, free | loaded, held | loaded, free |
| --- | --- | --- | --- | --- |
| helper, ms: least, quartiles, most | 106.8, 109.7--114.5--123.6, 191.6 | 106.2, 109.3--114.4--126.7, 204.2 | 107.6, 119.7--125.2--136.2, 213.4 | 108.4, 119.9--125.3--136.7, 226.2 |
| reference, ms: median | 102.8 | 102.8 | 112.6 | 109.3 |
| overhead, hundredths: quartiles (5th, 95th percentile) | 108--110--112 (99, 124) | 109--111--113 (97, 121) | 106--110--114 (100, 123) | 110--114--118 (102, 128) |
| runs alone on their core | 278 of 320 | -- | 971 of 1280 | -- |

Held, the helper takes the time it takes free: its bands, made by its
first thread, are held with it, and the first thread's processor time --
what the budget reads -- does not count its waits on them. The overhead
moves a few hundredths; free, the helper meets other processors' load
than its reference and reads 4 hundredths more at the median under load.
A test's overhead is the median of nine to 27 runs; its bound is 160.

**A departure from the brief:** it allowed the helper's first thread and
the reference held with the bands free, or nothing held. The whole helper
is held, bands included: a band's thread is made by the first thread and
takes its processors, so no test can hold the first thread alone, and
"nothing held" leaves the judgement of runs alone untrue. The figures
above are what the brief's caution asked for: the first thread's
processor time is the same held and free. Its cost is on the clock
(section 5).

## 4. Quiet from the reference

The brief's proposal: judge the absolute 140 ms only on runs whose
reference lies within a margin of the quiet reference.

**The margin, from the samples:** 278 samples, not the 300 the brief
asks for: the quiet runs alone, 278 of the 320 quiet runs (42 had a busy
hardware thread beside them), put the reference's median at 101.4 ms,
its 95th percentile at 121.1 and its 99th at 144.7 -- the "quiet"
machine was itself loaded in stretches. The loaded side has 971 such
runs. No more were taken: the reference is not adopted for the reason
below, which no number of samples changes.

| margin above 101.4 ms | quiet: runs judged, the helper's most | loaded: runs judged, the helper's most |
| --- | --- | --- |
| 5 % | 187 of 278, 139.6 ms | 198 of 971, 139.4 ms |
| 10 % | 223 of 278, 139.6 ms | 528 of 971, 146.6 ms |
| 15 % | 238 of 278, 139.6 ms | 738 of 971, 146.6 ms |
| 20 % | 265 of 278, 139.6 ms | 871 of 971, 146.6 ms |

The reference follows the helper only in part: their times correlate at
0.75 in the quiet runs alone and 0.61 in the loaded ones (0.80 and 0.92
free, where both meet the whole machine); the helper fills fresh memory
each time, the reference does not.

**The breakers** (atomos-build3, eight loops of the listing beside, load
52 to 140), twenty runs of the budget's test each:

- *the shared decode done twice* (`decode::decode` of a JPEG decoding it
  twice): the reference slowed with the helper, the overhead's median 101
  to 107 hundredths -- within its bound. The kernel's counts judged 14 of
  20 tests and failed each, the least of nine runs alone 194 to 206 ms
  "over the budget of 140000000 ns"; 6 said "absolute budget not judged"
  under the load. A reference within
  10 % of 101.4 ms would have judged none of the 20: every reference lay
  near 200 ms, and a slower decoder reads as a loaded machine. That fault
  is the one the absolute budget exists for, since the overhead cannot
  see it.
- *the helper's decode alone done twice* (`answer`'s decode): 20 of 20
  failed by the overhead, 196 to 203 hundredths at the median.

So the reference decides nothing the kernel's counts do not decide
better. With a statistic of the least, a choice of quiet runs can only
judge fewer runs, never take a slowed run's time.

## 5. Where the absolute figure is judged

The budget's own test, 300 a side interleaved, sixteen at once beside the
sixteen loops (atomos-build5, the phase 67 % busy, load 74 to 294; a first
attempt on atomos-build2 was lost to the machine's eviction after 180 a
side):

| first frame (300 tests a side) | unheld helper (before) | held (after) |
| --- | --- | --- |
| tests passed | 298 | 298 |
| absolute budget judged / not judged | 194 / 104 | 194 / 104 |
| the least of nine runs alone, judged: 5th, median, 95th percentile | 114.7, 116.7, 119.4 ms | 115.2, 117.0, 119.7 ms |
| a test's overhead, 5th -- 95th percentile, most | 104--116, 140 | 107--112, 118 |
| reds | 2, at the same moment as the held ones | 2 |

The four reds fell at one moment of the load, tests 100 and 101 of each
side: each of the nine runs alone on its core took 141 ms or more, their
overhead 103 to 127 -- the helper and its reference slowed alike, by work
on other cores that no count the kernel keeps per processor shows. In
such an episode the runs say what a decoder slower for every caller
says (section 4): no number taken inside the test tells them apart. The
gates' machines judged the absolute figure in two tests of three at this
load, and failed it in one of 150, unheld and held alike.

**So the absolute 140 ms is judged on the machine reserved for it
alone:** the step of the release stage on atomos-build4 that the brief
quietbudgets builds, one program at a time after every other stage,
where a figure over the limit or too few runs alone fail. On a shared
gate a figure within the limit passes -- load only adds time -- and one
over it says "absolute budget not judged here, on a shared machine: it
is judged on the machine reserved for the budgets", with how many of its
runs were alone and the figure. So `Absolute::judged_where` judges every
absolute budget since this block's rebuild on quietbudgets (the
coordinator's ruling of 2026-12-27; before it, this block's own
`judged` said so for the first frame alone). The overhead, which no load
moved near its bound, is judged everywhere. That a budget is judged on
the reserved machine at all is M0.503's check; a gate for the decode
done twice that needs no clock, M0.504's.

**What the hold costs in time:** the budget's whole test took, by the
clock, 78--83--92 s (quartiles, before) and 151--153--158 s (after) in
the runs of this section, its most 140 and 183 s; the listing's share
9.3--10.7--12.6 s before and 8.6--9.2--10.5 s after (section 2). Each
held first-frame run starts this test binary again as a process of its
own, and its bands take turns on its one processor. The time to a single
frame's header on the clock is not in these logs: the budget's test
prints processor times only.

## Conclusions

1. A comparison of processor times is made in a process held to one
   processor from its start; a helper is held only so (CONTRIBUTING §5d
   rule 45, `atomos_testkit::budget::held::done_on`).
2. Held, the archive reader's shares spread a quarter as wide and decide
   sooner; nothing they measure moved.
3. The first frame's overhead swings little; held it spreads half as
   wide under load (a test's 107 to 112 hundredths against 104 to 116),
   and its runs keep the hold for the judgement of runs alone, which only
   a held helper makes true.
4. The reference beside a run is not a measure of quiet: it is the code
   under test.
5. A shared machine cannot fail an absolute processor time: every
   absolute budget over its limit is judged on the machine reserved for
   the budgets alone, within it anywhere; the first frame's overhead
   everywhere.

## Addendum (2026-12-28, M0.504): the decode done twice, counted

Section 4's fault -- `decode::decode` of a JPEG decoding it twice --
is now red on every gate, without a clock: each decode of a picture's
pixels is counted in a build for the tests alone
(`atomos_picture_loader::decode::counted`, the feature `counted`, which
no shipped program is built with), and
`the_first_frame_decodes_its_picture_once` of `tests/confined.rs` holds
the helper's first frame -- its count said by the probe on its standard
error once its work has ended -- and the shared decode of the same
picture in the test's process to one decode each (`ci/budgets.tsv`,
`decodes-picture-first-frame`). The picture is a photo of 640 by 400
fitted into 160 by 100, which decodes at a quarter of its transform --
the same scaled decode the budget's 24-megapixel photo takes at a half
for the screen. The count's first form took the budget's photo: in the
build measured for coverage, whose counters slow the decoder many times
over, two of its frames took the helper past its 30 s of processor
time, and the count does not depend on the picture's size.

On atomos-build5, sixteen busy loops and eight loops of the picture
tests beside it on a machine shared with other lanes (the load of the
last minute 80 to 84 on 64 processors): the final tree passed ten runs
of ten, one decode each; the fault laid into the VM's copy failed ten of
ten, "the helper's first frame decoded its picture 2 times, not once".
The same runs of the count's earlier forms -- on the budget's photo --
on atomos-build18 (a load of 98 to 119) and atomos-build11 (94 to 135)
came out alike. A count does not move with load, so a run is the same on
every machine.
