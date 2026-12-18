# 0101 — One fetch scheduler

**Date:** 2026-12-17; the third and fourth rounds into 2026-12-18
**Question:** Measurement 0085 fixed how a build fetches its packages: a
step's packages in two rounds, each of eight mebibytes or more alone over a
fresh connection, then the rest four at once. The performance research of
2026-12-17 (§2.5, §6) found that order right for the home line and five
times too slow on the build VM, and the line idle while steps run. PF-3
replaces it with one scheduler for every source: every package of every step
that will run asked for as soon as the indexes are read, a queue per host
whose connections were at first chosen from the measured goodput (4 to
16), files of 16 MiB and more in four ranges, streamed and verified into
the cache. What does it save, on each line, and what did measuring change
in it?
**Answer:** **The fetching halves on the build VM, and the home line's
packages arrive in three quarters of the time; the build as a whole gains
less than the first rounds said.** On the build VM a cold build of
`examples/office` fetched for 4.3 to 6.6 s of wall time instead of 10.9 to
11.5 s, the packages' 399 MiB in 2.6 to 4.8 s instead of 9.0 to 9.4 s.
The first rounds measured the build at 146.4 and 143.8 s against 161.8 and
162.1 s (-10 %); four interleaved rounds after the review's fixes measured
153.3 to 161.6 s against 157.9 to 164.5 s (median 154.3 against 159.3 s,
-3 %), within what the steps vary by. **On the home line the office's
packages took 33.4 s instead of 44.8 s** (medians of five interleaved
rounds, -25 %, faster in every round) -- **and a fixed four connections
took 27.0 s**: the gain at home comes from ranges and the order, not from
the connection controller, which settled on sixteen in four rounds of five
and bought nothing there. The first version of this measurement read the
most transfers in flight as the number the controller settled on; it is
corrected below. **The third round** found the other three ranges of a
large file waiting for the first to end, which held the kernel back by up
to 17 s at home, and replaced the controller's rule: a doubling is kept
only where each of two windows carries a fifth more than the two before,
and given back otherwise, with a back-off. At home it fetched as fast as a
fixed four (medians 32.4 and 32.9 s, eight shuffled rounds); on the build
VM the packages came in 3.6 to 3.8 s within a cold build, against 8.4 to
9.0 s before this block, and in a median of 1.36 s in the fetch alone,
against 3.58 s at a fixed four -- at a load of 3 to 4; under a load of 17
to 20 the same rule took 1.84 s, ending at four in two rounds of six, and
was slower than a fixed sixteen. **The fourth round** dropped the search:
every host is given sixteen connections from the start and fewer only when
it refuses or its transfers are lost. On the build VM the fetch alone took
1.05 s (median of five, a load of 40 to 82) against 3.60 s at four, and a
cold build's packages 1.54 and 1.58 s against 8.30 and 8.48 s before the
block; on the home line, fast that night, 8.42 s against 8.88 s at four
(six shuffled rounds, every pair faster, exact p = 0.002), for about 0.9 s
more CPU. Sixteen and the rule were not shown different on either line --
nor are they meant to be: with no refusal and no loss, which none of the
33 traced fetches had, the rule is sixteen.

---

## Input and hardware

- **The build VM**, `atomos-build`: Azure Standard D64alds v7, Debian 13,
  Linux 6.12, local NVMe, `deb.debian.org` through Azure's network. The
  repository at `02559723` (before) and the same with this block (after),
  release builds; `examples/office` (two machines, `gw01` and `files`)
  built cold with `atomos build -v -y --cache <empty directory>`, keys made
  beforehand; two rounds each, the host's load 5 to 16. Fetching is read from
  the `-v` log's line per request (`GET <url>: N bytes in D`), each source's
  wall time the union of its requests' intervals.
- **The home line**: the reference machine (AMD Ryzen 7 PRO 8700G, 60 GiB),
  `deb.debian.org` over the home line, the host's CPU busy with other builds
  (load 50 to 105; the fetch is bound by the line, not by the CPU). The
  office's 349 packages (399.4 MiB, 418,798,384 bytes; the largest the
  kernel at 104 MiB), named by URL, SHA-256 and size from trixie's,
  trixie-updates' and trixie-security's indexes, fetched cold into an empty
  directory on a RAM disk by a program of 60 lines over `atomos-oci`: *old*
  as `pool::hand_over` at `02559723` ran them -- each of 8 MiB or more alone
  on an agent of its own, largest first, then the rest four at once over one
  agent's kept connections, each held to its hash and renamed into place --
  and *new* as the build does now: every file asked for ahead, then each
  waited for. Old and new interleaved, a round each.

## The build VM

| | Before, round 1 | Before, round 2 | After, round 1 | After, round 2 |
| --- | --- | --- | --- | --- |
| Cold build, both machines | 161.75 s | 162.11 s | **146.41 s** | **143.75 s** |
| The steps, `gw01` and `files` | 131.6 s, 24.2 s | 132.1 s, 24.3 s | 118.1 s, 23.1 s | 116.4 s, 22.1 s |
| Fetching, wall | 11.17 s | 11.14 s | 4.44 s | 3.77 s |
| Packages: requests, MiB, wall | 349, 399.4, 9.17 s | 349, 399.4, 8.96 s | 358, 399.4, 2.76 s | 358, 399.4, 2.64 s |
| Indexes: requests, wall | 9, 0.44 s | 9, 0.46 s | 9, 0.25 s | 9, 0.22 s |
| Release files: requests, wall | 6, 0.35 s | 6, 0.35 s | 6, 0.17 s | 6, 0.15 s |
| OpenZFS's source: requests, wall | 2, 1.22 s | 2, 1.37 s | 2, 1.25 s | 2, 0.75 s |

Of the build's 16 to 18 s, OpenZFS's compile -- the largest step, which
varies from build to build -- accounts for up to 8 s (86.4 s in the second
round before, 78.3 s after); the other steps of `gw01` took 38.1 s instead
of 45.7 s, and `files`' 22.1 s instead of 24.3 s. That is what the fetching
buys a build beyond its own 7 s of wall time: before, each package step
fetched its packages when it began and waited for the last of them; now the
first machine's 236 packages are asked for 1.3 s into the build and are in
2.8 s later, before the first package step needs them, and the second
machine's 103 are asked for as its own build begins (most of them in the
pool by then). The nine more package requests are the kernel's and the
other files of 16 MiB and more, each in four ranges. The release files and
indexes are fetched at once, each index unpacked on its own thread. A first
run of this block, before its last two changes below, took 140.7 and 139.3 s
with the same fetching and a compile 2 to 4 s shorter.

The controller took the archive from four connections to eight 1.6 to 2.0 s
in, and to sixteen 0.6 s later (39 to 41 MiB/s at four, 177 to 194 MiB/s at
eight). In the first run, a window 21 s long -- across the steps, while
nothing was wanted -- measured 3 MiB/s at the end of the build and took the
connections back to eight. A window longer than twice its length is no
measure of the line: it is passed over now, and begun again
(`fetch::Inner::arrived`); the rounds above stay at sixteen. That first run
also fetched three indexes twice over: two suites' empty indexes are the
same bytes, which the steps before had found in the cache one after the
other and the threads now asked for at once. An index of the same bytes is
fetched once now (`index::read`).

## The build VM again, after the review

The review's fixes changed what a transfer does on the way -- the file's
lock held from the first byte to the rename, ranges joined into a file of
the holder's own, every `Content-Range` held to the bytes asked, each
host's goodput its own, a settled number tried again after 32 windows of
waiting requests, OpenZFS's source streamed into the cache in ranges
rather than read whole -- so the office was built again: the repository at
`02559723` (before) and with this block and its fixes (after), release
builds, cold, interleaved -- before, after, before, after -- four rounds
each, on a VM other builds shared (load 6 to 22).

| | Before (4 rounds) | After (4 rounds) |
| --- | --- | --- |
| Cold build, both machines | 157.89, 164.45, 160.43, 158.12 s | 161.64, 153.34, -- , 154.29 s |
| Fetching, wall | 11.51, 11.51, 11.12, 10.85 s | 5.90, 4.27, 4.64, 6.59 s |
| Packages: requests, wall | 349; 9.16, 9.35, 8.99, 9.28 s | 358; 4.28, 2.56, 2.46, 4.80 s |
| OpenZFS's source: requests, wall | 2; 1.57, 1.32, 1.34, 0.73 s | 5; 1.23, 1.31, 1.30, 1.41 s |
| The controller on `deb.debian.org` | -- | 4, 8 at 1.6 s, 16 at 2.2 s; back to 8 at 2.9 s in round one |

The build's median is 154.3 s against 159.3 s, -3 %: the steps -- OpenZFS's
compile most of all -- vary by more than the fetching saves, and the -10 %
of the first rounds is not reproduced. The fetching itself halves in every
round. The third round after failed on its second machine, 126 s in, for a
reason outside the fetching: Debian's security archive had published a new
`InRelease` meanwhile, the build looked for the state its lock list names
among snapshot.debian.org's imports, and the import snapshot.debian.org
listed for it answered 404 for its `InRelease` -- an import not yet served
whole. Its fetching (4.64 s) is in the table; its build time is not.
OpenZFS's tarball, 33 MiB, now comes in four ranges: five requests instead
of two, in 1.2 to 1.4 s, about what it took whole.

## The home line

Packages only, seconds, in the order run:

| Round | Old order | Scheduler (most transfers in flight) |
| --- | --- | --- |
| *First controller* 1 | 32.51 | 21.82 (8) |
| 2 | 20.28 | 25.38 (16) |
| 3 | 24.73 | 16.12 (8) |
| *Final controller* 1 | 16.09 | 10.65 (16) |
| 2 | 20.14 | 14.16 (8) |
| 3 | 14.23 | 11.99 (8) |
| 4 | 19.86 | 13.50 (8) |
| 5 | 14.17 | 11.74 (8) |

With the final controller the old order took 14.2 to 20.1 s (median 16.1),
the scheduler 10.7 to 14.2 s (median 12.0): faster in every round. The line
itself varied over the minutes, as the first rounds show, which is why the
rounds interleave.

The **first controller** kept a doubling that merely lost no tenth, and
measured its first window while the first connections were still in TCP's
slow start: four looked worse than it was, eight better. The **final
controller** passes the first window over, as it passes the one after each
change, and gives back a doubling that did not buy a tenth.

**What the table does not say.** Its last column is `Totals::peak`, the
most transfers in flight at once, not the number the controller ended on;
the first version of this measurement read it as that, and said the
controller "settled on eight in four rounds of five". Under the final
controller a peak of eight means it doubled from four to eight and gave the
doubling back -- it settled on four -- or that the fetch ended before the
next window; a peak of sixteen means sixteen was tried. These rounds were
also taken with the host's CPU busy (load 50 to 105), and no arm isolated
the controller: the research's fixed four connections had taken 11.6 to
14.2 s on this line, the same as the scheduler's 10.7 to 14.2 s. So the
gain at home was the ranges' and the order's, and the controller's own was
not shown.

## The home line again, after the review

The review asked for the controller in isolation, its final number, and a
measure of the CPU. Three arms, interleaved, a round each in turn, five
rounds, each into an empty directory on a RAM disk: the old order as
before; the scheduler as built (`Scheduler::connections()` read at the end
for the number each host ended on); and the scheduler held to four
connections (`least = most = 4`). The program's CPU time -- user and system
-- was read for each run. The line carried 9 to 20 MiB/s this time, against
25 to 40 MiB/s in the rounds above: something else was using it.

| Round | Old order | Scheduler | It ended on (most in flight) | Fixed 4 |
| --- | --- | --- | --- | --- |
| 1 | 54.77 | 37.55 | 16 (16) | 33.16 |
| 2 | 38.81 | 38.80 | 16 (16) | 20.40 |
| 3 | 43.84 | 26.75 | 16 (16) | 26.98 |
| 4 | 54.94 | 33.36 | 16 (16) | 22.74 |
| 5 | 44.75 | 30.27 | 4 (8) | 31.95 |
| Median | 44.75 | 33.36 | | 26.98 |

- **The scheduler against the old order:** faster in every round (the
  slowest scheduler round, 38.80 s, below the fastest old one, 38.81 s;
  Mann-Whitney U = 0, p = 0.008), the median -25 %.
- **The controller against a fixed four:** four was faster in four rounds
  of five and its median is 19 % lower; with five rounds on a line this
  variable that is not significant (U = 5, p = 0.15), but nothing in it
  speaks for the controller on this line. It doubled to sixteen and kept
  sixteen in four rounds: on a line shared with other traffic a window
  after a doubling can measure a tenth more -- sixteen flows take a larger
  share of a shared bottleneck than four, and a window of 300 ms on a home
  line varies by more than a tenth on its own -- while the fetch as a whole
  is no faster for it.
- **The CPU:** the program used 1.9 to 4.0 s of CPU time over runs of 20
  to 55 s, at a load of 6.5 to 24 on sixteen threads: the fetch is bound by
  the line.

## The third round: ranges, windows and the rule

The coordinator's answer to the review's question: no fixed number, and a
stricter rule -- a doubling kept only where its gain holds over several
windows by a stated margin, given back otherwise, with a back-off -- its
windows and margin chosen from the data. Every window's goodput was traced
(`fetch::Inner::arrived`, at `trace`), on both lines.

**The ranges waited for each other.** The traces showed the kernel's
second, third and fourth ranges starting only when its first had ended:
the other ranges were asked for once the first was in, not once its answer
said the host gives ranges. At home, at eight connections, the first range
took 10 to 17 s, and the others began only then and took 23 to 28 s more; a
fixed eight took
48.6 to 52.7 s against 33.5 to 40.5 s at four. They are asked for now as
soon as the first answer is the range asked (`Inner::ranges_given`), the
file's lock handed to them; a file whose first range comes last is joined
then -- the property test found that case hanging, and a test of its own
holds it.

**Windows of 300 ms at home vary by half their mean.** Over measured
windows of the fixed arms, the coefficient of variation was 0.36 to 0.68,
and one window's goodput correlated with the next by 0.3 to 0.8: the line's
swings last seconds. Longer windows help little:

| Window | 300 ms | 600 ms | 900 ms | 1.2 s | 1.8 s |
| --- | --- | --- | --- | --- | --- |
| Coefficient of variation, median of the runs | 0.49 | 0.43 | 0.38 | 0.38 | 0.33 |

**On the build VM, 300 ms windows decided too late.** The whole fetch takes
one to four seconds, and its goodput falls as it goes on, from 200 to 300
MiB/s among the largest files to 5 to 35 among the small ones last, which
are bound by round trips. With 300 ms windows every variant of the rule
gave every doubling back (fetch 2.9 to 3.7 s, at four); with 50 ms windows
it reached sixteen. So in this round a window lasted 50 ms and carried 8
MiB at least (`fetch::WINDOW`, `WINDOW_BYTES`, both gone with the fourth
round), half a second or so at home, and counted only where every
connection stayed busy with requests waiting -- a window across a pause in
what was wanted was not counted, which replaced the rule that passed over a
window twice its length. The fetch alone on the build
VM, the arms in a new random order each round:

| Rule | Fetch, median (range) | Ended on |
| --- | --- | --- |
| Fixed 4 | 3.58 s (3.42-3.80) | 4 |
| Fixed 16 | 1.03 s (0.99-1.67) | 16 |
| Two windows, a fifth, 32 windows' back-off (**chosen**) | 1.36 s (1.31-1.99) | 16 seven times, 8 three times |
| Two windows, a tenth, 8 windows' back-off | 1.34 s (1.33-1.91) | 16 eight times, 8 twice |
| Two windows, a tenth, 32 windows' back-off | 1.38 s (1.30-3.69) | 16, 8, once 4 |
| Two windows, a fifth, 8 windows' back-off | 1.88 s (1.32-2.11) | 8 six times |
| Three windows, a fifth, 8 windows' back-off | 2.23 s (1.39-2.33) | 16 or 8, half each |
| Two windows, starting at eight | 1.94 s (1.17-2.58) | 8 five times of six |
| Fixed 4, under load | 4.10 s (3.60-4.42) | 4 |
| Fixed 16, under load | 1.06 s (1.03-1.65) | 16 |
| Two windows, a fifth, 32 windows' back-off (**chosen**), under load | 1.84 s (1.33-3.63) | 16 three times, 8 once, 4 twice |

Ten rounds each at a load of 3 to 4, but for the rows of three windows and
of starting at eight, six rounds whose raw data was not kept, which cannot
be derived again; and the last three rows, six shuffled rounds at a load of
17 to 20 (`r3/vm/final-vm.txt`), the run that was to prove the rule and
that the first version of this section left out. Under that load the rule
kept no doubling in two rounds of six, fetching at a fixed four's speed
(3.51 and 3.63 s), and was slower than a fixed sixteen (it was faster in 4
of 36 pairs, exact p = 0.03). Three windows in a row took long enough for
the fetch to reach its small files, and starting at eight met the largest
files, among which sixteen gains little to show. Between a fifth with 32
windows' back-off and a tenth with 8 the data does not decide -- 1.36
against 1.34 s on the build VM, 20 % against 25 % of doublings kept by
chance at home: the fifth was a judgement, not a measured optimum.

**What a margin keeps by chance at home.** With the number held -- the
fixed arms -- two windows beat the mean of the two before them by a fifth
in 20 % of 430 cases, by a tenth in 25 %, by nothing in 33 %; three
windows by a fifth in 14 %. No margin the build VM's first doubling clears
-- a fifth to a third, among the largest files -- tells the home line's
swings apart. A fifth and two windows: the build VM decides within its
fetch, and a doubling kept by chance at home costs nothing measurable,
since there sixteen fetched as fast as four.

**Home, the chosen rule against fixed numbers.** Eight rounds, the arms in
a new random order each round (in the earlier rounds the adaptive arm
always ran second, after the fixed four), the line carrying 9 to 25 MiB/s,
the host's load 10 to 51:

| Arm | Median | Range | CPU | Ended on |
| --- | --- | --- | --- | --- |
| Fixed 4 | 32.86 s | 16.12-45.12 s | 1.8-2.8 s | 4 |
| The rule | 32.38 s | 26.69-44.14 s | 2.3-3.3 s | 8 four times, 4 three times, 16 once |
| Fixed 16 | 35.25 s | 27.10-42.11 s | 3.0-3.6 s | 16 |

The rule matches the fixed four: fixed four was faster in 34 of 64 pairs
(Mann-Whitney U, no difference), and so was it against sixteen (37 of
64). Two earlier batches the same evening, before the arm order was
shuffled, gave the fixed four a median of 25.3 s and the rule 32.3 s over
ten rounds (U = 65 of 100, p about 0.26) and sixteen 25.6 s: the line, not
the number, decides at home. The fix round's 27.0 s for a fixed four is of
another evening's line.

**A cold build on the build VM.** The office built cold, the repository at
`02559723` (before) and with this round (after), interleaved, four rounds
each, at a load of 4 to 20:

| | Before | After |
| --- | --- | --- |
| Cold build | 150.95, 151.04, 151.89, 149.61 s | 138.90, 147.00, 153.70, 153.29 s |
| Fetching, wall | 11.16, 9.92, 10.46, 10.74 s | 4.55, 4.62, 5.43, 4.73 s |
| Packages: requests, wall | 349; 8.96, 8.35, 8.50, 8.72 s | 358; 3.67, 3.77, 3.62, 3.78 s |
| OpenZFS's source, wall | 1.38, 0.74, 1.16, 1.24 s | 0.51, 0.51, 1.43, 0.50 s |
| The controller | -- | 4, 8 at 1.5-1.7 s, back to 4 0.35 s later |

The fetching keeps its gain: the packages in 3.6 to 3.8 s rather than 8.4
to 9.0, steadier than the fix round's 2.5 to 4.8; the build's medians, 150.1
against 151.0 s, differ by less than the steps vary. In every round the
controller tried eight and gave it back: within a build the packages are
ordered by the step that needs them first, largest first within a step, so
the windows before the doubling held the first step's large files (100 to
150 MiB/s) and those after it that step's last small ones, of 150 to 450
kB, each 25 to 30 ms of round trips (34 to 70 MiB/s), before the next
step's large files came in at 200 to 330 MiB/s at four. The fetch alone,
ordered by size only, has no such saw; a build's has one each step. A
goodput that a fetch's mix of sizes does not move -- each window held to
what its files would take at the line's rate and round trip -- is what a
doubling inside a build needs, and is roadmap M15.35.

## The fourth round: sixteen from the start

The third round's data took away the search's reason. It was built because
sixteen connections were measured slower than four at home; the cause was
the kernel's ranges waiting for its first, and with that fixed sixteen was
no slower at home and three and a half times faster on the build VM. The
search gained nothing over sixteen anywhere, cost a second of a cold build
on the fast line by staying at four, and under load gave its doublings
back. The coordinator's answer, an implementation detail: start every host
at its most, sixteen (snapshot.debian.org at its two), and reduce only on
evidence -- a refusal, `429`, or a `503` that names a `Retry-After` or
comes within 30 s of another; or lost transfers, more than one in eight
of eight or more -- once an epoch, counting only transfers begun since the
last change, each ending judged before any probe; probe back by doubling
where a count of 30 s at least ended healthy with eight endings or more,
the quiet doubling with each probe refused or lost in a row up to 8
minutes, so one burst, however deep, is climbed back from in a quiet a
step while there is work (`fetch::controller`). The goodput
windows are gone.

**A lost transfer is rare.** In the 142 fetches of the third round's traces
-- some 50,000 transfers at four, eight and sixteen connections, both lines
-- not one transfer was cut short or asked again, and no host answered
`429` or `503`; nor in the fourth round's 33 traces. One in eight is far
above a healthy line's nought, and a lost transfer is asked again anyway,
so a line that loses one now and then is not slowed for it.

**The fetch alone, both lines.** The office's 349 packages, 399.4 MiB, the
arms in a new random order each round (`r4/home.txt`, `r4/vm/fetch.txt`,
traces beside them; CPU is user and system time of the process):

| Line | Arm | Median | Range | CPU, median |
| --- | --- | --- | --- | --- |
| Build VM, load 40-82, 5 rounds | Fixed 4 | 3.60 s | 3.51-3.69 s | 1.43 s |
| | Fixed 16 | 1.04 s | 1.01-1.05 s | 1.51 s |
| | The rule | 1.05 s | 1.03-1.07 s | 1.48 s |
| Home, a load of 4-6, 6 rounds | Fixed 4 | 8.88 s | 8.70-9.11 s | 1.24 s |
| | Fixed 16 | 8.41 s | 8.20-8.70 s | 2.14 s |
| | The rule | 8.42 s | 8.28-8.61 s | 2.14 s |

On both lines the rule was faster than a fixed four in every pair (exact
Mann-Whitney p = 0.008 on the build VM, 0.002 at home). It was not shown
different from a fixed sixteen (p = 0.19 and 0.67) -- which is not shown
equal, but is what it should be: with no refusal and no loss the rule is
sixteen, and no host refused and nothing was lost in any of these fetches.
The home line carried some 47 MiB/s that night, between 03:59 and 04:02
local time, against 9 to 25 MiB/s on the evening of the third round: a
quiet line, where sixteen connections gained 5 % over four. That is no
claim for a busy evening, where the third round found the two alike. At
home, sixteen connections cost about 0.9 s more CPU for the fetch, most of
it the system's; on the build VM, nothing measurable.

**A cold build on the build VM.** The office built cold, the repository at
`02559723` (before) and with this round (after), interleaved in a new
random order each round, two rounds each, at a load of 15 to 30 -- another
block's gate was running (`r4/vm/builds-*.txt`):

| | Before | After |
| --- | --- | --- |
| Cold build | 164.52, 160.31 s | 156.97, 156.93 s |
| Fetching, wall | 10.29, 10.74 s | 2.89, 3.13 s |
| Packages: requests, wall | 349; 8.30, 8.48 s | 358; 1.54, 1.58 s |
| OpenZFS's source, wall | 1.25, 1.54 s | 0.90, 1.12 s |
| Connections | each file of 8 MiB and more alone, then four | 16 from the start |

Within a build the packages now arrive in a fifth of the time they took
before the block, and in under half the third round's 3.6 to 3.8 s, where
the search stayed at four. Two rounds a side under a varying load say
nothing firm of the build's total; its 4.6 % and 2.1 % in the two pairs
are within what the steps vary by. These builds kept no controller lines,
so whether a host was reduced within them is not shown; in the 33 traces
of the fetch alone, none was.

## What follows

- **Measurement 0085's order goes.** Its finding stands for what it
  measured: a large file over a kept connection that had shared the line
  kept only a share of it. Ranged over four connections of its own and
  asked for before the small ones need the line, the kernel is no longer
  the long pole on either line.
- **Not fetched ahead yet:** OpenZFS's source (1.2 to 1.4 s on the VM)
  and a configuration's pinned downloads are fetched by the step that needs
  them -- since the review, streamed into the cache in ranges as a package
  is -- and a recipe's build environment when the recipe runs. Fetching them ahead needs each module to name its pinned sources
  before its step runs, which is PF-4's rearrangement of the recipes.
- **What a step waits for is the measure,** not the fetch's wall time: the
  steps other than the compile gained more than the fetching's own wall
  time, as none of them waits for a package any more.
- **The controller** starts every host at sixteen and reduces it only on
  refusals and lost transfers. The search it replaced, a doubling kept on a
  held gain of goodput, gained nothing over sixteen on either line and
  stayed at four within builds, where the order by step put a saw into the
  goodput; the measure M15.35 was to give it is no longer needed, and the
  row is dropped.
