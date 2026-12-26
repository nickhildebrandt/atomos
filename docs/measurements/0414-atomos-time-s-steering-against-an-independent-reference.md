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
round trip's excess** (decision 0153, item 12): replayed on the same
recorded answers it keeps the clock 0.86 ms from the line at the median
and 2.02 ms at the 95th percentile, where upstream's filter, replayed,
reproduced the 12 ms fall. **On the machine, three runs with the mended
filter held the clock 1.74 to 2.61 ms from the line at the median and
2.78 to 3.92 ms at the 95th percentile**, where run 1 with upstream's
was 4.96 and 12.50 ms off; every server was selected at every look of
every run. **The goal of 2 ms is met at the median in two runs of three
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
both.

---

## Input

The router and its world as measurement 0401's run 5 formed them -- the
long run's project (`data/machines/behind`), the six servers of three
operators over NTS from `atomos-time serve` behind the world's relay,
which serves the machine's own time at every request (decision 0132),
0120's load, a look every 15 s of the machine's own, 280 looks -- by the
same test,
`clocked::the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures`
in `crates/atomos-cli/tests/qemu/clocked.rs`:

```
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- \
  clocked::the_time_service_of_a_router_on_the_virtual_clock_is_measured_beside_chrony_s_figures \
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
`crates/atomos-ntp/tests/fixtures/steering/virtual-clock.tsv`.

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
score as well (decision 0153, item 12), and on the machine this did not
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
  M5.239).
