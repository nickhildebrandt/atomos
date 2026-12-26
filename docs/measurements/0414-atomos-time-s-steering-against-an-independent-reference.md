# 0414 -- atomos-time's steering against an independent reference

**Date:** 2026-12-26
**Question:** Measurement 0401 found a router's clock on QEMU's virtual
clock falling 12 to 22 ms behind the world's over 70 minutes while the
offsets the time service stated did not show it, one run's offset of 4 to
7 ms never brought back, an honest operator outvoted at 16 looks and key
exchanges ending without TLS's `close_notify` (roadmap M5.239). Against a
reference neither the time service nor the world's reading controls: does
the clock drift, or the reading of the world? Why does the steering fall
behind, and once mended in its filter, does it keep the clock within 2 ms
of the reference, as close as chrony's figures?
**Answer:** **The clock drifted, not the reading.** Against the kernel's
own clock, which the processor's counter keeps and nothing steers, the
world's readings lie on a straight line -- 0.41 ms off it at the median,
their mean over every ten minutes within 0.5 ms of it from the first to
the last -- while the clock as upstream's filter steered it went from
0.5 ms ahead of that line to 12.1 ms behind it. **The filter followed
answers held up on their way back.** On the virtual clock an answer
waits after the server read its clock, so the offset it measures leans
behind by 0.3 of what its round trip took beyond the path's shortest,
and the world's servers answered most exchanges so held up once the looks
began; upstream's filter weighed every answer of a source alike,
whatever its round trip. **Mended, the filter weighs each answer by its
round trip's excess** (decision 0153, item 14): replayed on the same
recorded answers it keeps the clock 0.86 ms from the line at the median
and 2.02 ms at the 95th percentile, where upstream's filter, replayed,
reproduced the 12 ms fall. **On the machine, three runs with the mended
filter held the clock 1.74 to 2.61 ms from the line at the median and
2.78 to 3.92 ms at the 95th percentile**, where run 1 with upstream's
was 4.96 and 12.50 ms off; every server was selected at every look of
every run. (Over all six runs of this filter, runs 5 to 7 of the second
round's Input with them: 1.22 to 2.81 ms at the median and 2.78 to 4.50
at the 95th percentile.) **The goal of 2 ms is met at the median in two runs of three
and at the 95th percentile in none.** The paths do not forbid it: the
shortest of the round trips a source held was 1.0 to 1.2 ms at the median,
pooled over the sources, so an answer that came by it could be off by half
a millisecond. But the answers of round trips under 1.5 ms read the clock
1.1 to 1.3 ms ahead of the line on the mean in every run, past that bound:
the line itself may stand about a millisecond off the servers' time --
the world's whole milliseconds, the wait for QEMU's answer, the mark
written after the clock is read -- which these runs do not tell apart from
a lean of the shortest paths, and the figures against the line hold it.
Of what is left, in run 2 the controller's dead band left the clock 2 to
3 ms ahead of the line for most of the run, which the service itself put
at 1.6 ms within an uncertainty of 1.3 ms -- inside the band it does not
correct -- and in run 4 the clock still fell behind, by 5.8 ms over the
hour, less than half as fast as upstream's filter let it fall in run 1.
chrony's figures hold nothing like these: its runs never read the clock
against a reference; what they hold -- at most 57 ms left to correct and
four sources within 2.1 ms at the end (0120) -- the time service betters
on the first, at most 2.5 to 3.9 ms stated, and not on the second, its
six up to 5.4 to 7.3 ms off at the last look.
The key exchanges without `close_notify` are the test world's: its
server takes four exchanges from one address at once, the world's relay
brings every key exchange from one address, and the router asks six at
once -- the fifth and sixth are closed before their handshake. Both of
atomos's own ends send `close_notify`, as RFC 8915 section 4 asks of
both. (Mended in the second round: the relay hands each exchange on
from the address it was asked at, and no key exchange of runs 8 to 18
ended without `close_notify`, where runs 2 to 7 had 8 to 12 each.)

**Second round (clocksteer2, below).** Runs 5 to 7, of the filter above
on its own commit, put it at 1.2 to 2.8 ms at the median and 3.1 to 4.5
at the 95th percentile, the clock falling 4 to 6 ms behind over two of
the hours: the eight latest round trips a source weighs by were all
held up often enough to lean it. **Weighed instead against the path's
floor of the last hour** (decision 0153, item 15), the seven recorded
runs replay 0.57 to 1.37 ms from their servers' time at the 95th
percentile, where the filter of item 14 left them 1.05 to 5.11 ms off,
every server selected at every look. **Where the reference stands
decides the rest.** The world's line is not the world's time: QEMU
accounts the machine's clock in whole milliseconds, cut toward nought,
on a machine that runs ahead of the host, so every reading of the world
is its time less up to a millisecond, and the looks' brackets put the
world's own time 0.64 to 0.96 ms ahead of the line wherever they agree
(runs 3 to 7). The world's servers stand 0.86 to 1.34 ms ahead of the
line in every run, by their answers of under 1.5 ms: nought to 0.4 ms
ahead of the world's time at the brackets' middle -- the test world
keeps its servers to it to the millisecond (decision 0132) -- and a
client follows its servers.
Against the line the replays hold 1.08 to 2.20 ms at the 95th
percentile, against the world's own time 0.48 to 1.43 ms (runs 3 to 7).
On the machine, the floor of the hour with the poll interval judged by
the path as it is now (decision 0153, items 15 and 16) kept the clock
1.21 to 1.85 ms off the line at the median and 1.79 to 2.48 at the 95th
percentile in four runs (12 to 14, 16), and 0.43 to 1.12 / 1.34 to 1.70
ms off the world's own time in the three whose brackets place it, asking
its servers every 65 s at the median as runs 1 to 7 did. The filter
handed over adds item 17, a path that changed for good taken as it is
at the eighth answer that says so: runs 17 and 18 of it, 0.60 / 3.23 and
0.94 / 2.11 ms off the line, their brackets crossing; run 17's reference
the most disturbed of all and its clock the furthest, alike in replay
without item 17. Over every run that says it, the servers stand 0.86 to
1.56 ms ahead of the line and the world's own time 0.64 to 0.96 ms ahead
of it. **Against the world's own time the clock is within 2 ms at the
95th percentile in every run that places it** -- 1.33 to 1.82 ms, QEMU's
account cut toward nought as its source writes it (Method) -- **and
against the line, the reference, it is not**: a clock that followed its
servers without error would stand about 1.2 ms off the line at every
look, which leaves the steering 0.8 ms of the 2; runs 12 to 18 came out
at 1.79 to 3.23. chrony was not run beside it (D-20261222-1959, chrony
out everywhere, tests included); what the path allows is read from its
own answers instead.

---

## Input

The router and its world as measurement 0401's run 5 formed them -- the
long run's project (`data/machines/behind`), the six servers of three
operators over NTS from `atomos-time serve` behind the world's relay,
which serves the machine's own time at every request (decision 0132),
0120's load, a look every 15 s of the machine's own, 280 looks -- by the
same test,
`clocked::measured::the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures`
in `crates/atomos-cli/tests/qemu/clocked_measured.rs`:

```
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- \
  clocked::measured::the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures \
  --exact --ignored --nocapture
```

What this block added to it and to the time service:

- **The kernel's own clock at every look.** As it reads the clock, the
  look writes a line to the kernel's log (`/dev/kmsg`) and reads back the
  line's stamp, the kernel's local clock: on the router the TSC (`Switched
  to clocksource tsc`, calibrated at 999.999 MHz on a virtual 1 GHz),
  which no adjustment of the time service reaches. The test prints the
  router's clock source after root logs in.
- **Every answer and every correction.** The synchronising process says,
  at the debug priority, each answer's measured offset, round trip and
  moment, each frequency the steerer made, and the frequency it found at
  its start. The journal the test prints holds them.

Built on e3950a05f9 with this block's changes as they stood when each run
started (`e3950a05f9-dirty` as the runs say; the uncommitted tree of each
was not kept, nor its `git write-tree`): run 1 with upstream's filter,
before the mend and before the process said the frequency it found at its
start; runs 2 to 4 with the mended filter. What runs 2 to 4 built of it is
known from the block's own session record, not from their logs: the
noise estimate and the one call that reads it took the form this block
stages, character for character, at 08:20:01 UTC, and the three runs were
started at 08:21:47 UTC. The staged
`crates/atomos-ntp/src/algorithm/kalman/source.rs` (blob 8659fb4764)
differs from what they built in two comments alone -- the share of the
excess the doc comment cites, 0.4 then, 0.3 since it was fitted, and a
unit test's comment. The configuration still held two fields of the
exploration before the mend, which no code outside its tests read then;
they are gone.

## Hardware

Azure Spot build VMs, 64 vCPU each, of the build VMs' one image -- which
0401's Hardware names (Debian 13.8, QEMU 10.0.13); not read again here --
each beside other lanes' work: atomos-build20 (runs 1 and 2),
atomos-build3 (run 3) and atomos-build21 (run 4). A first boot of run 1 on
atomos-build20 was lost when the VM was restarted under it; it has no
figure here.

## Method

**The reference** is the world's time as a straight line of the kernel's
own clock, fitted by least squares over the looks whose two readings of
the world lie within 4 ms of each other. The world's reading is QEMU's
virtual clock in whole milliseconds, read by the host after QEMU's answer
to `x-query-jit` (measurement 0401's Method); one reading is off by up
to a millisecond and the answer's wait. The residuals over the run test
the line's rate and whether the readings drift from it -- a reading that
walked from the true time would walk from the line, as the counter and
the virtual clock are the same clock under QEMU's instruction counting,
apart only by the calibration's rate -- but not a constant offset of the
line from the true time: the whole milliseconds, the wait and the mark
written after the clock is read may each put one there. The answers over
the shortest round trips read it (Figures).

**The clock against the reference** is the machine's `EPOCHREALTIME` at
each look less the line at the kernel's clock read with it: positive
where ahead.

**The figures** are what
`crates/atomos-ntp/tests/fixtures/steering/make-fixtures.py` says of each
run's log, run from the crate's directory as
`python3 tests/fixtures/steering/make-fixtures.py <run.log> <fixture.tsv>`
-- the line's rate, the readings' and the clock's distance from it at the
median, the 95th percentile and the most (nearest rank), on the mean of
each forty looks, some ten minutes, and the answers' errors against their
round trips' excess -- beside the test's own
`record` lines as 0401 reads them. The generator also writes the run's
answers and looks in the frame of the clock left unsteered: each
measured offset with the recorded steering's corrections added back, each
look's error with them taken away, so that the filter may steer the
clock anew from the same answers. Run 1, so written, is
`crates/atomos-ntp/tests/fixtures/steering/virtual-clock-1.tsv`, and
run N since as `virtual-clock-N.tsv` beside it.

**The replay** (`crates/atomos-ntp/tests/steering.rs`) hands each
recorded answer to the system's source at its moment, as a measurement of
that offset over a round trip of the recorded length, split evenly; the
system's actions are carried out on a simulated clock -- a frequency, the
clock marked set -- and at each look the clock's error against the line is
the look's unsteered error plus what the replayed steering made. A
replay of the filter as it ran must give back the run's own figures; it
did (below), and so stands for the filter on those answers.

**chrony's figures** are cited, never measured again (D-20261222-1959):
[0120](0120-the-world-keeps-the-machine-s-clock.md) round 3, at most
57 ms left to correct and every source within 2.1 ms at the end, on the
same kind of world; chrony's runs never read the clock against a
reference, so no figure of theirs is like this one's.

## Figures

### Run 1: upstream's filter, read against the reference

Sample sizes: 280 looks over 69.8 minutes of the machine's, the line
fitted over the 213 whose readings lay within 4 ms; 515 answers of the six
servers in the last process, 329 of them during the looks.

| Of run 1 | ms, p50 / p95 / most |
| --- | --- |
| the world's readings off the line (213 looks; the line -0.790 ppm against the kernel's clock) | 0.41 / 1.63 / 7.19 |
| the clock off the line (280 looks) | 4.96 / 12.50 / 22.34 |

On the mean of each forty looks, ms:

| Looks | 1-40 | 41-80 | 81-120 | 121-160 | 161-200 | 201-240 | 241-280 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| the world's readings off the line | -0.05 | -0.11 | -0.14 | 0.43 | 0.01 | -0.47 | |
| the clock off the line | 0.51 | -0.08 | -1.37 | -4.74 | -7.94 | -9.69 | -12.10 |

The readings' forties count the 213 narrow looks, so six of them.

**What an answer measured against its round trip.** Each of the 329
answers during the looks, against the line at its moment, by its round
trip's excess over the shortest of the source's last eight (the filter's
own memory); a least-squares line through them: the offset measured
0.58 ms - 0.30 x the excess.

| Excess, ms | 0-2 | 2-5 | 5-10 | 10-20 | 20-40 | 40-80 | 80 and more |
| --- | --- | --- | --- | --- | --- | --- | --- |
| answers | 71 | 8 | 13 | 9 | 31 | 124 | 73 |
| mean error, ms | 1.16 | -1.68 | 0.53 | -7.66 | -7.04 | -18.35 | -29.80 |

The 35 answers whose whole round trip took under 1.5 ms read the clock
1.23 ms ahead of the line on the mean; in runs 2 to 4, 40, 34 and 44 of
them, 1.34, 1.23 and 1.12 ms; their fits -0.23 to -0.31 x the excess.
RFC 5905 bounds such an answer's error by 0.75 ms against the servers'
time, so the line stands up to about a millisecond off the servers' time,
or the shortest paths lean too; these runs do not tell which.
The servers' round trips were 3.3 ms at the median before the looks
began (186 answers) and 52.5 ms during them (329): the looks' SSH session and the load run
on the router's one emulated processor, and the virtual clock runs on
while QEMU waits on the host.

### Replayed, run 1's answers

| Run 1's answers through | the clock off the line, ms, p50 / p95 / most | servers selected |
| --- | --- | --- |
| the filter as it ran, recorded | 4.96 / 12.50 / 22.34 | 6 at 280 of 280 looks |
| upstream's filter, replayed | 4.85 / 12.75 / 22.26 | |
| the mended filter, replayed | 0.86 / 2.02 / 16.02 | 6 at 280 of 280 looks |
| the mended filter, TimeNL's two made 50 ms ahead | 0.85 / 1.74 / 16.30 | 4 at 280 of 280, TimeNL's at none |

On the mean of each forty looks, ms:

| Looks | 1-40 | 41-80 | 81-120 | 121-160 | 161-200 | 201-240 | 241-280 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| recorded | 0.51 | -0.08 | -1.37 | -4.74 | -7.94 | -9.69 | -12.10 |
| upstream's, replayed | 1.83 | 1.06 | -1.56 | -4.79 | -7.91 | -9.78 | -12.28 |
| the mended, replayed | 1.93 | 1.52 | 1.07 | 0.46 | -0.72 | -0.53 | -0.97 |

The most of every row is the same two looks', the 161st and the 185th,
16 and 13 ms further behind than the looks either side of them in each:
their two readings of the world lay 18 and 28 ms apart, and the mark each
wrote reached the kernel's log that much after the clock was read, so the
line was read late. Without them, the mended filter's most is 4.80 ms.

### Runs 2 to 4: the mended filter on the machine

Sample sizes: 280 looks a run over 69.8 minutes of the machine's, 84.7 to
85.4 minutes after the first keys agreed; the line fitted over 240, 252
and 251 narrow looks; 548, 545 and 555 answers in the last process, 366,
358 and 369 of them during the looks, 76.0, 75.4 and 77.0 % of those held
up by more than 10 ms beyond the shortest of their source's last eight
(run 1: 72 %).

**The poll intervals** -- each server's answers apart, during the looks,
read from the journal's measurements -- were alike under both filters:
64 s at the median in every run (65.3 to 65.7 s with the 1 to 5 % spread
each poll draws), 16 s at the tenth percentile in runs 2 to 4 and 32 s in
run 1, 128 s at the median in the second half of the looks and at the
most (131.6 to 131.9 s, at most 134.5 s), of the 16 to 1,024 s the
configuration allows. Held-up answers weigh little in the filter's poll
score as well (decision 0153, item 14), and on the machine this did not
lengthen the poll interval.

Against the reference, ms, p50 / p95 / most:

| Run | the world's readings off the line | the line against the kernel's clock | the clock off the line |
| --- | --- | --- | --- |
| 1, build20, upstream's filter | 0.41 / 1.63 / 7.19 | -0.790 ppm | 4.96 / 12.50 / 22.34 |
| 2, build20 | 0.44 / 1.52 / 2.61 | 0.092 ppm | 2.61 / 3.08 / 4.66 |
| 3, build3 | 0.54 / 1.52 / 1.81 | 0.026 ppm | 1.74 / 2.78 / 2.99 |
| 4, build21 | 0.40 / 1.48 / 4.68 | 0.058 ppm | 1.85 / 3.92 / 4.89 |

On the mean of each forty looks, ms:

| Run | 1-40 | 41-80 | 81-120 | 121-160 | 161-200 | 201-240 | 241-280 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2, the readings | 0.06 | 0.10 | -0.16 | -0.19 | 0.09 | 0.10 | |
| 2, the clock | 3.07 | 3.04 | 2.86 | 2.60 | 2.32 | 1.98 | 1.34 |
| 3, the readings | 0.09 | 0.04 | -0.11 | -0.25 | 0.20 | -0.05 | 0.23 |
| 3, the clock | 2.69 | 2.06 | 1.38 | 0.53 | -1.44 | -2.25 | -1.29 |
| 4, the readings | 0.09 | -0.16 | 0.21 | -0.18 | -0.11 | 0.14 | 0.01 |
| 4, the clock | 1.96 | 0.41 | -0.68 | -1.47 | -2.13 | -2.95 | -3.82 |

The test's own records, as 0401 reads them (p50 / p95 / most, ms):

| Run | \|offset\| stated | uncertainty | \|clock - world\| | synchronised | sources at the last look, the furthest |
| --- | --- | --- | --- | --- | --- |
| 1, upstream's filter | 1.85 / 3.96 / 4.12 | 1.72 / 2.51 / 3.56 | 5.13 / 13.00 / 16.80 | 280 of 280 | 9.05 |
| 2 | 1.57 / 3.79 / 3.90 | 1.28 / 1.93 / 2.12 | 2.54 / 4.45 / 6.16 | 280 of 280 | 7.27 |
| 3 | 2.58 / 3.36 / 3.49 | 1.20 / 1.80 / 2.10 | 1.84 / 3.86 / 5.83 | 280 of 280 | 5.41 |
| 4 | 1.65 / 2.35 / 2.48 | 1.09 / 1.64 / 1.96 | 1.79 / 4.45 / 7.72 | 280 of 280 | 7.00 |
| 0401, five runs | 1.99 / 6.99 / 7.93 | 1.92 / 2.79 / 5.56 | 6.11 / 20.71 / 181.89 | 1,400 of 1,400 | 7.8 to 18.6 |
| chrony, 0120 round 3 | at most 57 left to correct | | not read | 279 of 280 | within 2.1 |

Six of the seven sources agreed, quorum two, at every look of every run
-- the seventh the hypervisor's clock, which an emulated machine has not;
the clock was set 14 ms to 5.3 s after the first keys.

**Runs 2 to 4 replayed** through the same filter from their recorded
answers, as run 1's were: 1.99 / 2.39, 0.86 / 2.34 and 1.32 / 3.40 ms
at the median and the 95th percentile -- a course like the machine's, 0.5
to 0.9 ms nearer the line at the median, which these figures do not
explain (run 3's replay ends 0.37 ms ahead where the machine's ended 1.29
behind). With the controller's dead band narrowed -- the offset slewed
past one deviation instead of two, past half of one, or past none, and
none of it left -- run 2's median falls
to 1.17 to 1.82 ms, run 3's 95th percentile rises to 2.89 to 3.24 ms and
run 4's to 3.82 to 4.26 ms, and run 4 still ends 3.7 to 4.2 ms behind:
no band does better on all four runs, so the band is kept. These replays
are a diagnostic, not kept as a test: each run's fixture from the
generator, replayed by `steering.rs`'s `replay` with
`AlgorithmConfiguration`'s `steer_offset_threshold` and
`steer_offset_leftover` set, gives them again.

## Reading

- **The clock drifted; the reading did not.** The world's readings stay
  on the line through every ten minutes, within half a millisecond on the
  mean, while the clock steered by upstream's filter leaves it by 12.6 ms
  between the first ten minutes and the last. The kernel's own clock and
  the world's are one clock under QEMU's instruction counting, apart by
  0.79 ppm of calibration: had nothing steered the clock, it would have
  drifted some 3.3 ms in those 70 minutes. 0401's question -- whether
  `x-query-jit`'s slower answers drew the world's reading off (0120) --
  is answered no for these runs: the reading scatters by its wait and
  does not walk, in runs 2 to 4 within a quarter of a millisecond on
  every ten minutes' mean.
- **The VM's own clock is worth its counter.** The router has no KVM
  clock -- it is emulated, and its time service says once that the
  hypervisor's clock is not there -- so the clock the hypervisor gives it
  is the virtual counter, steady to its calibration, which each boot
  makes anew (0.03 to 0.79 ppm off the world here). It is a reference
  for a measurement, as here, and no time for a machine: it knows no
  epoch the world agrees on.
- **The steering followed the queue.** An answer's offset leaned by 0.3
  of its round trip's excess, and most answers during the looks were held
  up by 20 to 100 ms; a filter that weighs them as it weighs the shortest
  follows them. Upstream's replay gives the run back to within 1.3 ms in
  its first ten minutes and 0.2 ms in its last, so the fall is the
  filter's and not the replay's; the mended filter, on the same answers,
  holds the clock to the line within 2 ms on the mean of every ten
  minutes. Asking more often would not, as we read it, have helped: the
  answers are what lean, not their number.
- **On the machine, nearer, and not yet within 2 ms.** Runs 2 to 4 kept
  the clock three to four and a half times nearer the line than run 1
  at the 95th percentile, and their sources nearer one another at the last look than
  0401's; the clock against the world's own readings, 0401's figure, fell
  from 4.7 to 12.8 ms at the median to 1.8 to 2.5. Of the rest, up to
  about a millisecond may be the line's own offset (above); two causes
  are the filter's: the controller slews only an offset beyond two of its
  deviations and leaves one of them, so where the deviation stands at 1.3
  ms -- what the answers held up make it -- the clock may stand 2 to 3 ms
  off for as long as the estimate does, as in run 2; and the estimate
  itself still leans as the answers held up lean, by less, as in run 4.
  0401's run 3, whose stated offset of 4.9 ms at the median lay beyond
  twice its uncertainty of 2.1, is not the band's, and is not explained
  here.
- **A lying operator is still outvoted.** Made 50 ms ahead in the
  recorded answers, TimeNL's servers were selected at no look and the
  honest two held the clock as close as the three did; in simulated
  worlds of honest operators whose answers are held up at half the
  exchanges, and a liar over a clean millisecond's path, the liar is
  outvoted at every minute (`steering.rs`).
- **What the mend does not reach.** Where all eight round trips a source
  holds were held up, the shortest of them is long, and the source's
  estimate leans by what it was held: in simulated worlds held up at 20
  to 60 % of the exchanges an honest operator was outvoted for 13 minutes
  at the most, once in some 1,100 worlds, the clock within 0.8 ms
  throughout -- at 80 %, for up to 81 of 113 minutes; the machine held up
  72 to 77 %, yet kept every server selected, its shortest round trips
  rarely all held; on the machine, the lean of run 4 may be this. A
  longer memory of the path's least round trip would close it, and an
  uncertainty that the held-up answers inflate less would narrow the
  dead band of run 2 (roadmap M5.239).
- **The key exchanges cut short are the world's.** The world's relay
  (`atomos-testd`'s `serve-time`) brings every key exchange to one
  `atomos-time serve` from one address, 127.0.0.1, and that server takes
  four exchanges from one address at a time; the router asks its six
  servers at once, so the fifth and sixth find the connection closed
  before their handshake, and the router's client says the session ended
  without `close_notify`. atomos's server sends its `close_notify` after
  its answer and its client after reading it, as RFC 8915 section 4
  asks of both ends. A world that gave each server address its own key
  exchange would not cut them; it is the test world's to change (roadmap
  M5.239). The second round changed it: see its *The test world's key
  exchanges*, below.

## Second round (clocksteer2, 2026-12-26)

**Question.** Does the clock come within 2 ms of the reference at the
95th percentile once the three items the first round left open are
mended -- a source's least round trip remembered beyond its eight
latest answers, the controller's dead band, the test world's key
exchanges cut at the fifth -- or does the path itself forbid it?

### Input

- **Runs 5 to 7**, of the first round's filter on the tree its review
  identified (index tree 67a6de2b59; `kalman/source.rs` blob 8659fb4764,
  as committed in 3527fa52da), the same test as runs 1 to 4, on
  atomos-build14, -3 and -11; their fixtures
  `crates/atomos-ntp/tests/fixtures/steering/virtual-clock-5.tsv` to
  `-7.tsv`, by the generator as above.
- **Runs 8 to 11**, of this round's filter with item 15 alone (decision
  0153) and this round's test world (the relay below), built from index
  tree 4b24bca3e85e on 3527fa52da (runs 8 to 10, on atomos-build8, -16
  and -18) and fbcc55f42b2d (run 11, on atomos-build12: the same product,
  the test writing the host's wall clock at each look as well), the same
  test. Their logs are the round's report's; their fixtures are not
  kept, since the filter they ran is not the one handed over.
- **Runs 12 to 14**, of the filter with items 15 and 16 (decision 0153)
  and the test world of 98d0bf50ec, the base this round was moved onto,
  built from index tree 58b0c9954475 on 98d0bf50ec, the same test, on
  atomos-build16, -18 and -8; the fixtures of runs 13 and 14,
  `virtual-clock-13.tsv` and `-14.tsv`. Run 12's test ended after its
  280 looks, in the record, on a subtraction below nought (the time
  service's first keys stamped by the journal 0.7 s after the step they
  led to; the record now says "not read" then), before it read the
  journal after the looks: its looks stand, its answers are not in its
  log.
- **Run 16**, of the same filter, from index tree 906991a56627 -- the
  tree the review read -- on atomos-build5 (run 15 was lost: its machine
  was restarted under it).
- **Runs 17 and 18**, of the filter handed over (decision 0153, items 15
  to 15), from index tree 9cc37c00472d on 98d0bf50ec, on atomos-build17
  and -18. The tree handed over differs from it in documents alone.
- **The test world's key exchanges.** `atomos-testd`'s `serve-time`
  relay now connects to the one `atomos-time serve` from the address the
  router asked at (`bind(2)` before `connect(2)`), so that the server
  takes each of the six world servers' exchanges as a peer's of its own,
  four at a time each, where all six came from 127.0.0.1 before
  (`each_world_server_s_key_exchanges_reach_the_server_from_its_own_address`).
  Its own figure: key exchanges that ended without the server's
  `close_notify` ("the stream of the TLS session ended without the
  peer's close_notify" in the router's journal), counted once each by
  their stamp and server -- 8, 12, 8, 8, 12 and 8 in runs 2 to 7, none
  in any run of this round, 8 to 18. The 36 lines of keys not agreed
  that every run of both rounds holds are the router asking before its
  resolver may run, at the start, the same in both.

### Method

Beside the first round's line, two places, each read from a run's own
log by `make-fixtures.py`:

- **The servers' time** -- the line moved by the mean of what the
  answers of a round trip under 1.5 ms read it off, each within 0.75 ms
  of its server's time (RFC 5905 section 8). A client follows its
  servers and nothing past them: the clock against this place is the
  steering's own error, the part of the error against the line that a
  filter can take away. `steering.rs`'s `servers_off_the_line` reads it
  from a fixture the same way.
- **The world's own time** -- where the looks' brackets put it. QEMU
  says how far the machine's clock is behind the host's in whole
  milliseconds, divided toward nought (`x-query-jit`: in QEMU 10.0.13,
  the build machines' -- Debian's 1:10.0.13+ds-0+deb13u1 -- and 10.0.0
  alike, `accel/tcg/monitor.c`'s `qmp_x_query_jit()` writes
  `dump_drift_info()`'s line `Host - Guest clock`, the 64-bit
  `(cpu_get_clock() - icount_get()) / SCALE_MS`, `SCALE_MS` 1,000,000 in
  `include/qemu/timer.h`; C's division of integers cuts toward nought,
  ISO C11 section 6.5.5), and the router on
  the virtual clock runs ahead of the host's -- run 3's world advanced
  4,185 s over the host's 3,770 s between its first look and its last --
  so each reading of the world is its time less up to a millisecond
  (`ACCOUNT`). The world's time at a look's mark then lies between the
  look's first reading and its second plus that millisecond; the
  intersection over all looks, past the four most extreme each way
  (`TRIMMED`), bounds where the world's time lies off the line. In runs
  1 and 2 the bounds cross -- more than four of their readings went back
  by milliseconds (0401) -- and give no place.

The replays (`steering.rs`'s `replay`, as the first round's) were run
for every recorded run, of the filter of item 14 and of item 15, and of
the alternatives below, each judged against the line and against the
servers' time; the logs of these exploration runs are the round's
report's (`explore8-windows.log`, `final2-new.log`, `final2-old.log`,
`final4-leftovers.log`, `explore9-world.log`; for item 16,
`explore11-noise.log`, `explore12-noise.log`, `explore13-poll.log` and
`props2.log`; for item 17, `fix1-change-*.log`, `fix1-props.log` and
`fix1-replays.log`). The poll interval of a replay is the one each source asked
for at each look; of a machine run, the time between a server's
answers during the looks.

### Figures

**Runs 5 to 7 on the machine**, the first round's filter (figures from
the generator and the test's `record` lines, as for runs 1 to 4):

| Run, VM | clock off the line, p50 / p95 / most (ms) | ten-minute means, first -> last | readings off the line, p50 | stated \|offset\| most | furthest source, last look | poll interval, median / second half |
| --- | --- | --- | --- | --- | --- | --- |
| 5, build14 | 2.81 / 4.48 / 7.25 | 2.40 -> -3.83 (lowest -4.29) | 0.40 | 5.84 | 5.08 | 65.0 / 131.1 s |
| 6, build3 | 2.46 / 4.50 / 40.02 | 0.73 -> -3.10 (lowest -4.51) | 0.54 | 4.98 | 10.09 | 65.1 / 130.7 s |
| 7, build11 | 1.22 / 3.10 / 492.00 | 3.01 -> 0.26 (one stretch -11.64) | 0.47 | 2.50 | 8.14 | 65.6 / 132.0 s |

The most of runs 6 and 7, and run 7's stretch, are single looks whose
mark reached the kernel's log late (their two readings of the world 25
and 20 ms apart); their \|clock - world\| most is 7.4 and 5.9 ms.
Synchronised at 280 of 280 looks in each; 71 to 77 % of the answers
held more than 10 ms.

**Where the servers and the world stand off the line**, ms:

| Run | servers (answers under 1.5 ms) | the world's own time (brackets) |
| --- | --- | --- |
| 1 | +1.23 (35) | bounds cross |
| 2 | +1.34 (40) | bounds cross |
| 3 | +1.23 (34) | +0.73 to +0.96 |
| 4 | +1.12 (44) | +0.70 to +0.82 |
| 5 | +1.17 (53) | +0.68 to +0.81 |
| 6 | +0.86 (46) | +0.76 to +0.92 |
| 7 | +1.10 (30) | +0.64 to +0.83 |

**The recorded runs replayed**, ms, p50 / p95 -- the filter of item 14
(the eight latest round trips) and of item 15 (the floor of the hour,
half a deviation left by a slew; item 16 leaves these figures as they
are), runs 13 and 14 of the filter handed over added once they ran:

| Run | item 14, the line | item 14, the servers' time | item 15, the line | item 15, the servers' time | item 15, the world's time |
| --- | --- | --- | --- | --- | --- |
| 1 | 0.86 / 2.02 | 0.80 / 2.20 | 0.98 / 2.08 | 0.57 / 1.12 | |
| 2 | 1.99 / 2.39 | 0.65 / 1.05 | 1.02 / 1.42 | 0.32 / 0.93 | |
| 3 | 0.86 / 2.34 | 1.43 / 3.57 | 0.73 / 1.08 | 0.52 / 1.09 | 0.19 / 0.75 |
| 4 | 1.32 / 3.40 | 2.42 / 4.53 | 0.80 / 1.22 | 0.32 / 0.66 | 0.11 / 0.48 |
| 5 | 2.08 / 3.94 | 2.46 / 5.11 | 0.75 / 2.18 | 0.53 / 1.01 | 0.27 / 1.43 |
| 6 | 1.17 / 4.04 | 1.90 / 4.90 | 1.02 / 2.20 | 0.22 / 1.37 | 0.22 / 1.38 |
| 7 | 0.29 / 1.81 | 0.87 / 1.42 | 1.19 / 1.34 | 0.20 / 0.57 | 0.48 / 0.61 |
| 13 | | | 1.11 / 1.91 | 0.34 / 0.87 | |
| 14 | | | 1.34 / 2.70 | 0.41 / 1.63 | |

Every server is selected at every look of every replay of item 15 (item
12: at 278 of 280 for two of run 5's). The world's time is the line
moved by its brackets' middle. Where item 15 stands further from the
line than item 14 -- the median of runs 1 and 7, the 95th percentile of
run 1 -- it stands nearer its servers: item 14's clock leaned behind
them, and the line, behind them too, met it.

**The floor's memory**, replayed with half a deviation left, the mean of
the seven runs' 95th percentiles, ms (against the line / the servers'
time): 5 minutes 3.17 / 4.02; 10 minutes 1.79 / 2.39; 15 minutes 1.37 /
1.37; 20 minutes 1.40 / 0.99; 30 minutes 1.85 / 1.13; 45 minutes 1.71 /
0.99; **an hour 1.65 / 0.97**; 90 minutes, two hours, four and without
end 1.67 / 0.97. A floor of no time bound that ages instead -- each
round trip lengthened by 1, 0.2 or 0.05 microseconds a second since it
was measured -- 2.34 / 1.26, 1.92 / 1.08 and 1.74 / 1.00. Fifteen and
twenty minutes come nearer the line by leaning from the servers (15
minutes: run 1 3.19 ms off them).

**The dead band**, replayed on the floor of the hour, the mean of the
seven 95th percentiles against the servers' time and the furthest run:
leaving one deviation 0.98 / 1.33 ms, three quarters 0.97 / 1.37, a
half 0.96 / 1.37, a quarter 0.97 / 1.41, none 0.96 / 1.50; a gate of
one and a half deviations leaving three quarters 0.95 / 1.33, nearer
than a gate of two leaving one at all seven runs or as near.

**In simulation** (`steering.rs`'s properties): of answers held up at 20
to 60 % of exchanges, item 15 alone left the clock 0.52 ms off the true
time at the most from the second hour on in 1,101 worlds, every server
selected at 117 of 120 minutes at the least; with item 16, 0.85 ms in
1,358 worlds over two runs, every server selected at every minute --
where item 14's filter was 0.8 ms and 107 minutes; of clean paths with
a drift and a jitter, the clock within 0.49 and 0.53 of its bound at the
most. With item 17 (`fix1-props.log`, 1,101 worlds each): held up, 0.77
ms at the most, every server selected at 118 of 120 minutes at the
least; clean, within 0.51 of the bound.

**A path that lengthens for good** (decision 0153, item 17): clean paths
of 1 to 10 ms each way, up to 1 ms of jitter, lengthened by 20 to 50 ms
each way after an hour, the clock's own rate moved by up to 20 ppm at
the same moment. From half an hour after the change on, against a
millisecond and half the jitter:

| Filter | median | most | worlds |
| --- | --- | --- | --- |
| the hour's floor alone (items 15, 16) | 36 times | 66 times | 60 |
| item 17 | 0.10 | 0.29 | 60 |
| item 17, the property | | 0.36 | 1,101 |

Over the whole two hours after the change, ms, median / most in the 60
worlds: the hour's floor alone 42.9 / 75.3; item 14's eight latest 6.5 /
21.4; item 17 10.2 / 22.2 -- the path's change alone 0.10 / 0.25, the
rate's step alone 1.9 / 5.8. Four latest answers saying the change
instead of eight left runs 1 to 7's replays outside their bounds (run
1: 2.42 ms off its servers' time at the 95th percentile).

With item 17 the recorded runs replay as in the table above but for
runs 3 and 5: 0.54 / 1.09 and 0.53 / 0.99 ms against their servers'
time, 0.71 / 1.08 and 0.78 / 2.15 against the line.

**Runs 8 to 11 on the machine**, item 15 alone, ms -- the servers' place
by their answers of under 1.5 ms (their count), the world's by the
looks' brackets:

| Run, VM | clock off the line, p50 / p95 / most | clock off the world's time, p50 / p95 | servers off the line | world off the line | poll interval, median / second half |
| --- | --- | --- | --- | --- | --- |
| 8, build8 | 1.86 / 2.61 / 43.36 | | +1.02 (61) | bounds cross | 32.5 / 32.6 s |
| 9, build16 | 0.37 / 1.24 / 1.61 | 0.48 / 1.82 | +1.33 (77) | +0.70 to +0.90 | 33.1 / 65.1 s |
| 10, build18 | 1.14 / 1.67 / 8.87 | | +1.56 (54) | bounds cross | 33.4 / 66.5 s |
| 11, build12 | 1.28 / 2.11 / 6.20 | 0.51 / 1.33 | +1.42 (58) | +0.68 to +0.87 | 33.2 / 65.9 s |

Synchronised at 280 of 280 looks in each. Run 11's host wall clock puts
the machine ahead of the host at 269 of its looks and behind it at 11 --
the first look among them, 224 ms behind -- so the generator takes the
direction of QEMU's account look by look where the log says it, and
ahead where it does not (runs 1 to 10). Each run asked its servers
twice as often as runs 1 to 7, the poll interval at its shortest, 16 s,
after many answers: the floor of the hour alone judged a prompt answer
off by the path's jitter as a step (decision 0153, item 16, which
mends it). Replayed through the filter handed over, runs 8 and 9 stand
1.82 and 1.31 ms off their servers' time at the 95th percentile, 2.75
and 1.52 against the line.

**Runs 12 to 18 on the machine**, ms, as for runs 8 to 11 -- runs 12 to
16 of items 15 and 16, runs 17 and 18 of the filter handed over, items 15
to 15:

| Run, tree, VM | clock off the line, p50 / p95 / most | clock off the world's time, p50 / p95 | servers off the line | world off the line | poll interval, median / second half |
| --- | --- | --- | --- | --- | --- |
| 12, 58b0c995, build16 | 1.41 / 1.79 / 359.65 | | (not read) | bounds cross | (not read) |
| 13, 58b0c995, build18 | 1.21 / 2.48 / 4.37 | 0.43 / 1.70 | +1.25 (50) | +0.76 to +0.83 | 65.7 / 131.7 s |
| 14, 58b0c995, build8 | 1.85 / 2.33 / 4.40 | 1.12 / 1.59 | +1.14 (50) | +0.65 to +0.84 | 65.1 / 132.1 s |
| 16, 906991a5, build5 | 1.57 / 2.06 / 5.81 | 0.86 / 1.34 | +1.12 (46) | +0.65 to +0.81 | 65.1 / 131.3 s |
| 17, 9cc37c00, build17 | 0.60 / 3.23 / 54.74 | | +0.35 (44) | bounds cross | 33.4 / 131.4 s |
| 18, 9cc37c00, build18 | 0.94 / 2.11 / 142.70 | | +0.51 (43) | bounds cross | 65.3 / 132.0 s |

Synchronised at 280 of 280 looks in each. Run 12's most is one look
whose mark reached the kernel's log late, and so are those of runs 17
and 18. **Run 17 is the furthest of all**, and its reference the most
disturbed: at 27 of its looks the world's second reading came before its
first, by up to 287 ms (runs 13, 14, 16 and 18: at 26 to 36 looks, by
5.1 ms at the most), and its answers of under 1.5 ms scatter by 7.24 ms about
their mean (run 18 4.13, the other runs about 1), so that their mean
puts the servers 0.35 ms off the line where their median, 1.30, stands
with every other run. Its clock leaned 2.7 ms over the hour against the
line, 1.91 ms on the mean of the first forty looks and -0.78 of the
sixth, and its servers were asked every 33.4 s at the median in the
first half, 131 s in the second. Replayed, its answers lean the filter
alike, with item 17 or without it (3.30 ms off the servers' time by
their mean at the 95th percentile, 3.64 against the line; run 18 0.87
and 1.38, run 16 1.39 and 2.26; `fix1-replay1718-*.log`): what moved the
world's readings back may have moved the answers too, which these runs
do not tell apart. Runs 17 and 18 are not kept as fixtures: their
servers' place by the mean, which the replay test reads, is not a place
there. No key exchange of runs 16 to 18 ended without `close_notify`. The first forty looks of run 13
lean furthest (2.36 ms on the mean, 0.93 to 1.77 after): the start, as
below. Replayed, runs 13 and 14 stand 0.34 / 0.87 and 0.41 / 1.63 ms off
their servers' time at the median and the 95th percentile, 1.11 / 1.91
and 1.34 / 2.70 against the line, every server selected at every look,
the poll interval 32 s at the 10th percentile and 128 s at the median.

### Reading

- **What the path allows.** A client follows its servers; the world's
  servers stand 0.86 to 1.56 ms ahead of the line in every run that says
  it (0.86 to 1.34 in runs 1 to 7), and the line stands 0.64 to 0.96 ms
  behind the world's own time where the brackets place it. Against the line, then, about a millisecond of
  every figure is the reference's and the servers' -- QEMU's account of
  whole milliseconds, and a test world that keeps its servers to the
  world to the millisecond (decision 0132) -- and no steering takes it
  away: a clock that followed its servers without error would stand 0.9
  to 1.3 ms off the line at every look. The goal of 2 ms against the
  line leaves the steering under a millisecond; against the world's own
  time, the whole of it.
- **What the steering does.** With the floor of the hour the replays
  keep the clock within 0.6 to 1.4 ms of the servers' time at the 95th
  percentile in every run -- 0.15 to 0.9 of what item 14's filter left,
  run 2 the least changed, whose eight latest round trips, all held up
  at times, leaned it behind them. On the machine, the same floor alone
  (runs 8 to 11) asked the servers twice as often, the poll interval at
  its shortest after any answer its jitter put off a floor so tight; the
  poll judged by the path as it is now (runs 12 to 14) asked them as
  runs 1 to 7 did, 65 s at the median and 131 s in the second half, and
  held the clock within 1.59 and 1.70 ms of the world's own time at the 95th
  percentile, 0.87 and 1.63 of its servers' time replayed -- run 14's,
  the furthest of all nine replays, still inside the goal.
- **What M5.239 asked.** Within 2 ms at the 95th percentile against the
  reference, or proof that the path forbids it. The reference is the
  line (the coordinator's ruling on review clocksteer2). Against it,
  about 1.2 ms of every look is the reference's and the test world's
  before any steering, and five runs of six of this round's filters end
  above the 2 ms: left open. Against the world's own time -- QEMU's
  account cut toward nought, cited from its source in the Method -- the
  clock is within it in every run that places it. A finer reading of
  the world's time than QEMU's whole milliseconds is the follow-up that
  would let the reference be the world's own time.
- **What is not reached.** The start: a process started on a set clock
  slews nothing until its estimate lies past twice its deviation, and
  until then the clock stands where the process found it. Replayed
  leaving one deviation (`final2-new.log`), the largest errors of runs
  1, 3 and 7 but those of their looks with a late mark or a wide bracket
  are their first looks, 0.9 to 1.3 ms ahead of the servers. The gate is decision 0207's.
- **chrony.** Not run on this path (D-20261222-1959: chrony out
  everywhere, tests included; decision 0153); the brief's comparison is
  taken by the path's own answers above, the bound RFC 5905 gives the
  shortest of them.
