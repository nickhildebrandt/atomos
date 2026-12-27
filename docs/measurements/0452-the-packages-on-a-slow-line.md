# 0452 -- the packages on a slow line

**Date:** 2026-12-27
**Question:** A step that installs packages was given 1 MiB a second for
what it fetches, while the fetcher waits out 128 KiB a second
(landmends' find, M15.139): a person on a steady line under 8 Mbit/s
could not build a desktop, and the stage said "the build's own work was
running". How fast do a desktop's packages come on steady lines of 50,
16, 6 and 2 Mbit/s, with and without loss; how few connections does the
controller fall to; and which wall against a hang -- a limit derived from
the bytes (the find's point 7), or a clock that stands while the fetcher
waits -- cannot end a build that still gains?
**Answer:** **The line, not the fetcher, set the time on every line of 2
Mbit/s and more -- 95 % of each line's rate -- once the fetcher held each
body to its share of the slowest line instead of the whole of it; and only
a clock that stands while the build waits for its files ends no build that
still gains.** Before, sixteen transfers each held to 128 KiB a second
gave the desktop up at 2 Mbit/s after 212 s, the line bringing 229 KiB a
second, and the same floor read as losses halved the connections to 8 at
16 Mbit/s and to 4 at 6 Mbit/s. After, the desktop's 421,443,508 bytes came
in 71.0 s at 50 Mbit/s, 221.4 s at 16, 589.9 s at 6, 590.1 s at 6 with 2 %
of the packets lost and 1,769.5 to 1,789.1 s at 2 in five rounds, 2 % lost
in one of them, at 16 connections down to 8 at 2
Mbit/s (where deb.debian.org cut slow answers short) and never fewer; the
stage's clock credited 99.9 % of each fetch to the waits. Below the floor,
at 1 and 0.5 Mbit/s, the fetcher gave the build up in its own words. A
limit derived from the bytes at the floor -- 3,215 s for these packages --
would have stood 1.8 times the 2 Mbit/s fetch, and ended the same packages
on a line of 1 Mbit/s while their bytes still came, and every build's
scripts would have had that hour as their wall against a hang.

---

## Input and hardware

- **The packages.** A desktop's install set as `apt-get --print-uris`
  named it on a build VM: 720 packages, 421,443,508 bytes (402 MiB) from
  `deb.debian.org` and its security archive, the largest the kernel image
  (108,794,644 bytes) and `libllvm19` (25,978,316 bytes), each fetched in
  four ranges.
- **The fetcher.** `atomos_oci::fetch::Scheduler` with its default
  settings, as a build uses it: sixteen connections a host, four attempts a
  range, a body that stands still for 30 s given up, 128 KiB a second the
  slowest line. *Before* is the base, `fbcd013c92`; *after* is this block.
  A lab program asked for all 720 files at once, as a build's packages are
  asked ahead, and sampled the host's connections and the scheduler's
  totals every 250 ms; after, also the waits gauge the stage's clock reads
  (`fetch::Waits`).
- **The line.** A build VM (Azure, Debian 13, Linux 6.12) without root:
  a user and network namespace (`unshare --user --map-root-user --net`),
  given the host's network by `pasta`, and in it a second namespace behind
  a veth pair whose egress towards the fetcher is shaped by `tbf` (burst
  the larger of 20 ms of the rate and 16 KiB, latency 400 ms) over a
  `pfifo` child of 200 ms of packets, at least 20; loss, where named, by
  `netem` on the same root. The fetcher reached the archive through an
  HTTP `CONNECT` proxy in the outer namespace: `pasta`'s own TCP has no
  congestion control and drove 672,000 drops into the shaped queue
  without it. The proxy reads from the archive as fast as the shaped side
  takes the bytes ("pressed"), as a host on a slow line is read; one round
  read the archive at once into memory instead ("eager").
- **Rounds.** One series a line, the lines in the order of the tables,
  on build VMs 2, 5, 11, 14, 15 and 16 at loads of 0.6 to 1.9 a core; one
  round each, five at 2 Mbit/s, which the tables' agreement with the shaped rate (95 % on
  every line of 2 Mbit/s and more) makes enough to compare, and too few to
  rank lines that differ by less.

## Before: each transfer held to the whole floor

| Line | Time | Bytes a second | Connections, least / mean | Asked again | Came |
|---|---|---|---|---|---|
| 50 Mbit/s | 71.0 s | 5,795 KiB | 16 / 16.0 | 0 | all |
| 16 Mbit/s | 221.6 s | 1,857 KiB | 8 / 12.0 | 22 | all |
| 6 Mbit/s | 591.2 s | 696 KiB | 4 / 9.8 | 30 | all |
| 6 Mbit/s, 2 % lost | 591.5 s | 696 KiB | 4 / 9.9 | 34 | all |
| 2 Mbit/s | given up at 212.3 s | 229 KiB | 4 / 9.3 | 29 | 49.7 of 421.4 MB |

Every request asked again was a body the client gave up at its budget
("timeout: receive body", 86 of 86 in the rounds of 16 and 6 Mbit/s): a
body of sixteen on a line of 16 Mbit/s has 122 KiB a second, under the 128
it was held to. The controller read each as a lost transfer and halved --
so the floor, not the line, took the connections to 8 and 4, and 2 % of
the packets lost added four more requests and no halving of its own. At 2
Mbit/s the bodies had 15 KiB a second each, and `libllvm19`'s range was
given up after its fourth: the fetcher, not the stage, ended that build --
the stage, at 1 MiB a second for 402 MiB, would have ended it after 402 s
and the step's own limit.

## After: each body held to its share

| Line | Time | Bytes a second | Connections, least / mean | Asked again | Waits credited | Came |
|---|---|---|---|---|---|---|
| 50 Mbit/s | 71.0 s | 5,793 KiB | 16 / 16.0 | 0 | 70.8 s | all |
| 16 Mbit/s | 221.4 s | 1,859 KiB | 16 / 16.0 | 0 | 221.3 s | all |
| 6 Mbit/s | 589.9 s | 698 KiB | 16 / 16.0 | 1 | 589.8 s | all |
| 6 Mbit/s, 2 % lost | 590.1 s | 698 KiB | 16 / 16.0 | 0 | 589.8 s | all |
| 2 Mbit/s | 1769.6 s | 233 KiB | 8 / 10.6 | 12 | 1769.4 s | all |
| 2 Mbit/s, 2 % lost | 1770.1 s | 233 KiB | 8 / 10.9 | 15 | 1769.9 s | all |
| 2 Mbit/s, again | 1769.9 s | 233 KiB | 8 / 10.9 | 14 | 1769.7 s | all |
| 2 Mbit/s, eager proxy | 1769.5 s | 233 KiB | 8 / 14.1 | 10 | 1769.4 s | all |
| 1 Mbit/s | given up at 355.3 s | 116 KiB | 8 / 9.0 | 22 | -- | 42.1 of 421.4 MB |
| 0.5 Mbit/s | given up at 233.4 s | 57 KiB | 8 / 9.7 | 25 | -- | 13.6 of 421.4 MB |

**The least number of connections under loss is sixteen**: 2 % of the
packets lost at 6 Mbit/s cost TCP its rate and the fetch 0.2 s, and no
transfer was lost, so the controller -- which halves on lost transfers,
more than one in eight, and on `429` and `503` -- never halved. It halved
once, to eight, only where the archive cut answers short (2 Mbit/s and
below; next section), and went back to sixteen after its quiet.

**The waits are the fetch.** A build's step waits in `have` for its
packages; the gauge credited the waits 70.8 of 71.0 s, 221.3 of 221.4 s,
589.8 of 589.9 s and of 590.1 s, and 1769.4 of 1769.6 s -- what is left is the lab's own
start, before its first wait. A stage's clock that stands for them leaves
the step its own work to be judged by.

## deb.debian.org cuts slow answers short

Answers ended before their end without TLS's `close_notify`: one at 6
Mbit/s, 10.4 MB into the kernel's range; twelve at 2 Mbit/s, 0.14 to 4.5 MB
into a body, all in the first 313 s; thirteen at 1 Mbit/s, 0.13 to 1.6 MB
in. Every one of them had brought bytes and was asked again from its last
byte; at 1 Mbit/s the kernel's
range was cut four times and the file given up although each attempt had
brought its share. At 2 Mbit/s the cuts fell on different ranges and the
desktop came.

Whose cuts they are: the eager round, whose proxy read every answer from
the archive at once, saw none of them in its 1,770 s, against 13 in the pressed round
run after it on the same build VM -- the archive's
connections there ended only idle, between answers, 4.3 to 30.3 MB and 357
to 1,600 s in, which a proxy that buffers whole answers reads as nine
answers that never came -- while every pressed round, which lets the archive send no
faster than the shaped line takes, saw them from the first minute. The
cuts follow a slow reader, which a person on a slow line is; that they are
the archive's and not `pasta`'s is the likelier reading, not a proven one,
as no round ran on a line slow at its own end.

So **a body cut short after bytes that came at its share of the floor is
asked again at once and spends none of its four attempts**
(`Outcome::Lost::gained`), where the next request goes on from those
bytes: every such attempt carries its bytes at the floor for as long as it
lasted, request and answer's head included, so together they take no
longer than the file at the floor and end with it. A part of several
answered whole, whose next request begins anew, and an attempt slower
than its share spend one as before.

**2026-12-27, after the review.** Two changes since the rounds, neither of
which moves a figure here, as every round fetched from one host:

- a body's share is the floor over the transfers the *scheduler*
  carries, to every host, not its own host's: a line carries them all,
  and a second host's two transfers beside the first's sixteen would each
  have been held to half the floor while the line gave them a ninth of
  it. Since the move onto atomos-https's one client (2026-12-27,
  coretech-r18/r20), the share is counted as a body is asked -- those in
  flight and those queued that start at once -- and held by the client's
  one bound on the body; a body more transfers joined later is ended by
  that bound and asked again at once where it kept pace with its share
  then, a read's chunk at least;
- a cut is gained only after a read's chunk (256 KiB) or more came at
  its share: under it the attempt is spent, so a server that resets every
  answer after its first segment is given up after four paced attempts
  rather than asked tens of thousands of times. The rounds' cuts fell
  0.1 to 24.6 MB in; one under a chunk now spends an attempt, of which
  each range has four.

## With the cut ranges asked again

| Line | Time | Bytes a second | Connections, least / mean | Asked again | Waits credited | Came |
|---|---|---|---|---|---|---|
| 2 Mbit/s | 1,789.1 s | 230 KiB | 8 / 11.7 | 18, 4 spending none | 1,789.0 s | all |

The round ran the rule's first form, which spent an attempt on every whole
answer; its words, already the final ones, said each cut's rate. Sixteen
answers were cut, after 0.34 to 24.6 MB at 6,228 to 30,784 bytes a second
since their request: twelve at their share of 8,192 bytes a second or
more -- the four ranges among them spent none; the eight others were the
first, whole answers of files of one range, which the rule's final form
counts alike, as their next request goes on from their last byte -- and
four below it, all of them the kernel's, which spend one in either form.
The kernel's ranges were cut six times, two of them spending none. The round at 1 Mbit/s
after it was lost with its build VM, a spot VM taken back at 423 s; it was
not run again.

## The wall against a hang

A step's limit is its own work: its scripts and its packages' unpacking at
600 ms a MiB (`watchdog::allowance`, measurement 0082). Its fetching is no
part of it:

- **A derived sum** -- the find's point 7: a step allowed its packages'
  bytes at the slowest line, 128 KiB a second -- is 3,215 s for the
  desktop's 421 MB. It holds the 2 Mbit/s fetch (1,770 s) with room, and
  ends a line of 1 Mbit/s, whose 116 KiB a second would need 3,548 s, at
  the sum while bytes still come; a fetch that is asked again more often
  than the sum allows for -- the cut ranges above, a pause the host asked
  for -- ends there too. And it is the step's whole wall: a script that
  hangs after its packages arrived ahead is waited for 54 min more.
- **A clock that stands while the step waits for files** credits each
  wait all its time, but for a silence past the longest the fetcher goes
  without a byte and still fetches (`fetch::Settings::silence`, 2,550 s
  for a package of one place). A wait whose bytes come is never past the
  limit, whatever the line; one whose bytes stopped ends by the fetcher's
  own bounds first -- a body that stands still for 30 s, four attempts --
  and the stage's limit, should it come first, names the file, its bytes
  and their rate. A step whose packages arrived ahead is held to its own
  work alone.

The second is what M15.139 built: it cannot end a build that still gains,
and it pads no script's wall.

## Caveats

- **One round a line**, five at 2 Mbit/s, one set of packages, one archive and two hours of
  the night (01:50 to 03:30 CET); the archive's cuts may differ by day
  and by its cache.
- **The fetch, not the build.** The rounds measured the fetching through
  the scheduler the build uses, not a build: a build's sandbox cannot run
  in the lab's namespace, and no build VM can shape its own line. A full
  desktop build on a shaped line is the release lane's.
- **The line's queue.** `tbf` over `pfifo` drops at the tail; a line with
  a fair queue would share it more evenly between the sixteen transfers,
  and a body would fall under its share more seldom: in the eager round
  at 2 Mbit/s one body came at 7,971 bytes a second against its share of
  8,192, and was asked again for its last 79 KB.

## What follows

- The full build on a shaped line, in stage 3.
- `download::within` and `limits::fetching` still derive bounds from the
  bytes for `Fetcher::bytes` (the indexes); they are bounded by their own
  fetch's time and are no stage's wall.
- The indexes (`Fetcher::bytes`, fetched at once, measurement 0101) are
  each still held to the whole floor, not to a share of it.
- A body that trickles, under its share yet never still for 30 s, is
  waited out up to its budget before its attempt is spent.
- A build that waits on a file another process is fetching
  (`Error::Held`) is held to the fixed silence of one source, not to that
  process's own bound.
