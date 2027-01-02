# 0569 -- The CI's scheduled jobs' runs, the bounds of their units

**Date:** 2026-12-30
**Question:** How long does each scheduled job whose units the schedule
writes run where it runs, and how much memory does its unit hold, as
systemd counts it -- the figures its units' `TimeoutStartSec=` and
`MemoryMax=` are drawn from (roadmap M0.707)? And does the person's
manager end a job's run at those bounds?
**Answer:** **The advisory snapshot runs 1 to 12 s and peaks at 44 to
196 MiB; the toolchain snapshot 0 to 6 s and 101 to 275 MiB; the upstream
watch's longest run is 835 s, its peak 4.5 GiB, a build of the task program
from nothing within it.** Their units' bounds are ten times the longest run
and twice the highest peak: 120 s and 392 MiB, 60 s and 550 MiB, 8,350 s
and 9,216 MiB. systemd 257's user manager ends a oneshot past its
`TimeoutStartSec=` with the result `timeout` and one past its `MemoryMax=`
with `oom-kill`; `network-online.target` is not found in that manager.

**Amended 2027-01-01:** the reading of a machine's jobs, `jobs-read`, runs
43 to 72 ms and peaks at 5.5 to 6.2 MiB; its units' bounds, from a run
rounded up to a whole second and a peak of 7 MiB, are 10 s and 14 MiB
([below](#amendment-of-2027-01-01-the-reading-of-a-machines-jobs)).

**Not reproducible:** the upstream watch's two runs on the router's VM, as
clarity round 54 read them from that machine's journal: the router is a
person's machine, which is not public, and the round's notes are not in the
repository.

## Input

- The gate machines' timers as `cargo xtask schedule install` laid them,
  their runs in the installing account's user journal, read over SSH on
  2026-12-30 about 22:20 UTC, the last 14 days: `journalctl --user -o
  short-iso --since -14d -u atomos-advisory-snapshot.service -u
  atomos-toolchain-snapshot.service`, each run from its `Starting` line to
  its `Finished` line, and systemd's `Consumed <processor> CPU time, <peak>
  memory peak` at its end. The journals reach back no further than each
  machine's last start (evictions), so 24 runs of each job ended there and
  systemd counted 16 and 15 of them.
- The upstream watch on the router's VM, read by clarity round 54 (strand U
  of its notes): its first run ever, 2026-12-29 19:31:55 to 19:37:05 UTC,
  `Consumed 43.928s CPU time, 345.3M memory peak`, the first clones of every
  upstream among it; its second, 2026-12-30 00:08:47 to 00:10:42 UTC,
  `32.022s`, `254.8M`.
- A build of the task program from nothing, as the watch's unit builds it
  where `develop` moved and the router's fuzzing loop has not built it
  first: on atomos-build8 with six jobs, the router's six processors, in a
  target directory of its own.

## Hardware

The gate machines: Azure VMs, AMD EPYC 9V45, Debian 13, systemd 257.13.
atomos-build8: 64 processors, 252 GiB. The router's VM: AMD EPYC 3151, six
virtual processors, 44 GB, whose processor takes 3.46 times as long as one
of atomos-build8's (measurement 0390, section 1).

## Command lines

The build, on atomos-build8, in the block's checkout:

```
systemd-run --user --wait --pipe --collect -p MemoryAccounting=yes -p Nice=19 \
  -E CARGO_TARGET_DIR="$(mktemp -d)" -E CARGO_BUILD_JOBS=6 ... \
  cargo build --locked --profile tooling -p atomos-xtask
```

The bounds asked of the person's manager on atomos-build14 and
atomos-build10, a unit of the lane's own in `$XDG_RUNTIME_DIR/systemd/user`
(loaded on demand, no reload):

```
[Service]
Type=oneshot
ExecStart=/bin/sleep 600
TimeoutStartSec=5s
MemoryMax=391M
```

```
[Service]
Type=oneshot
ExecStart=/bin/sleep 600
TimeoutStartSec=2s
```

```
[Service]
Type=oneshot
ExecStart=<a script of one line: exec dd if=/dev/zero of=/dev/null bs=64M count=1>
TimeoutStartSec=60s
MemoryMax=2M
```

`systemctl --user start <unit>`, then `systemctl --user show -p
Result,ExecMainStatus,TimeoutStartUSec,MemoryMax <unit>`, and `systemctl
--user show -p LoadState network-online.target`.

## Results

The gate machines' runs systemd counted (run, wall, processor, peak):

| Job | Machine | Started (UTC) | Wall | Processor | Peak |
| --- | --- | --- | --- | --- | --- |
| advisory-snapshot | build | 12-29 12:04 | 4 s | 659ms | 122.5M |
| advisory-snapshot | build20 | 12-30 00:05 | 7 s | 1.023s | 148.7M |
| advisory-snapshot | build4 | 12-30 00:08 | 5 s | 632ms | 185.7M |
| advisory-snapshot | build4 | 12-30 06:04 | 6 s | 619ms | 195.5M |
| advisory-snapshot | build | 12-30 06:13 | 4 s | 606ms | 129.9M |
| advisory-snapshot | build8 | 12-30 12:03 | 8 s | 780ms | 152.8M |
| advisory-snapshot | build4 | 12-30 12:07 | 6 s | 733ms | 189.2M |
| advisory-snapshot | build10 | 12-30 12:08 | 6 s | 731ms | 152.5M |
| advisory-snapshot | build | 12-30 12:11 | 12 s | 778ms | 124.8M |
| advisory-snapshot | build15 | 12-30 18:02 | 6 s | 898ms | 77.5M |
| advisory-snapshot | build13 | 12-30 18:04 | 7 s | 996ms | 159.4M |
| advisory-snapshot | build8 | 12-30 18:05 | 8 s | 871ms | 82.2M |
| advisory-snapshot | build18 | 12-30 18:06 | 11 s | 978ms | 87M |
| advisory-snapshot | build10 | 12-30 18:11 | 6 s | 777ms | 117.1M |
| advisory-snapshot | build5 | 12-30 18:12 | 6 s | 2.530s | 43.9M |
| advisory-snapshot | build4 | 12-30 18:13 | 6 s | 758ms | 100M |
| toolchain-snapshot | build4 | 12-29 12:02 | 6 s | 206ms | 274.4M |
| toolchain-snapshot | build4 | 12-29 18:04 | 2 s | 325ms | 231.1M |
| toolchain-snapshot | build20 | 12-30 00:09 | 2 s | 253ms | 170.1M |
| toolchain-snapshot | build4 | 12-30 00:10 | 1 s | 162ms | 101.1M |
| toolchain-snapshot | build20 | 12-30 06:08 | 2 s | 161ms | 107.4M |
| toolchain-snapshot | build4 | 12-30 06:10 | 2 s | 162ms | 101.3M |
| toolchain-snapshot | build10 | 12-30 12:03 | 2 s | 302ms | 173.4M |
| toolchain-snapshot | build20 | 12-30 12:04 | 1 s | 136ms | 106.2M |
| toolchain-snapshot | build4 | 12-30 12:05 | 2 s | 233ms | 194.8M |
| toolchain-snapshot | build8 | 12-30 12:13 | 1 s | 218ms | 174.5M |
| toolchain-snapshot | build8 | 12-30 18:02 | 2 s | 286ms | 174.7M |
| toolchain-snapshot | build5 | 12-30 18:06 | 4 s | 282ms | 172.8M |
| toolchain-snapshot | build13 | 12-30 18:06 | 3 s | 326ms | 173.3M |
| toolchain-snapshot | build18 | 12-30 18:10 | 2 s | 242ms | 107.4M |
| toolchain-snapshot | build4 | 12-30 18:12 | 2 s | 213ms | 135.8M |

Of every run that ended in the journals, 24 of each job, from the
journal's `Starting` and `Finished` lines, which count whole seconds: the
advisory snapshot 1 to 12 s, the toolchain snapshot 0 to 6 s, its
shortest runs starting and finishing within one second.

The build of the task program from nothing at six jobs on atomos-build8:
`Service runtime: 2min 29.457s`, `CPU time consumed: 10min 43.566s`,
`Memory peak: 4.5G`; on the router's processors about 3.5 times as long,
525 s.

The bounds asked of the manager:

| Unit | Bound | Ended after | Result | Main process |
| --- | --- | --- | --- | --- |
| `sleep 600` | `TimeoutStartSec=5s` | 5.04 s | `timeout` | killed, 15/TERM |
| `sleep 600` | `TimeoutStartSec=2s` | 2.25 s | `timeout` | killed, 15/TERM |
| `dd ... bs=64M` | `MemoryMax=2M` | 0.19 s | `oom-kill` | killed, 9/KILL |

`systemctl show` read the bounds back as written (`TimeoutStartUSec=5s`,
`MemoryMax=409993216` for 391M, `2097152` for 2M); `network-online.target`
in the person's manager: `LoadState=not-found`.

## Reading

- A job's run is its unit's whole, start to end, as systemd counts it;
  the peak is the unit's control group's, page cache and all, which the
  kernel takes back at a `MemoryMax=` before it ends anything. The
  watch's run is the sum of its longest parts: the build of the task
  program from nothing on the router's processors, 525 s, and its first
  run, 310 s -- 835 s; its peak is the build's, 4.5 GiB, the watch's own
  345 MiB beneath it.
- The watch's 835 s is part measured, part drawn: its runs were read on
  the router's VM, the build's on atomos-build8 and carried over by
  measurement 0390's ratio, not timed on the router. The unit runs at
  `Nice=15`, beneath the router's fuzzing loop at 10, so a build beside
  the loop takes longer still: were the loop to leave it a quarter of the
  processors, the build would take about 2,100 s, a quarter of the
  deadline. Whether the router's manager ends a run at the ceiling was
  not asked there; atomos-build14's and atomos-build10's managers were.
- The runs of one job spread twelvefold, 1 to 12 s for the advisory
  snapshot, the network's answer the part that varies; so a deadline ten
  times the longest run measured ends a run that hangs and none the
  network only slows, and twice the highest peak leaves the page cache
  room. Each deadline lies well below its job's period (six hours, a day).
- What a job's bounds were: the gate machines' units had none, the
  watch's three hours set by hand and no ceiling.
- The template's `Wants=network-online.target` and
  `After=network-online.target` did nothing in a person's manager, which
  has no such unit; the units no longer name it.

## Amendment of 2027-01-01: the reading of a machine's jobs

The schedule gains a job on the gate machines, `jobs-read` (roadmap
M0.762), which asks systemd's user manager for every job's service and
timer in one `systemctl --user show`, reads each job's recorded ends and
writes the machine's reading whole; it starts no other program and reads
no journal. Its units are bounded as the others are.

- **Input.** The task program as a gate machine's install copies it,
  built by `cargo build --locked --profile tooling -p atomos-xtask` on
  atomos-build3 (64 processors, Debian 13, systemd 257) from the block's
  tree, run six times one after another in the lane's account, whose
  manager holds none of the jobs' units, with a home of its own and no
  recorded end: each of the 13 jobs read as not found.
- **Command line.** `systemd-run --user --wait --collect -p
  MemoryAccounting=yes -p Nice=19 -E HOME=<scratch> <program> schedule run
  jobs-read`, systemd's `Service runtime:` and `Memory peak:` at its end.
- **Results.** Runtime 44, 43, 43, 43, 43 and 72 ms; processor 23 to
  25 ms; peak 6.2, 5.6, 5.5, 5.5, 5.5 and 5.9 MiB. Every run ended with
  status 0.
- **Reading.** A manager that holds the units answers the same one
  question with more properties filled in, and the ends add a file per
  job of a line or two: neither moves the run from tens of milliseconds.
  The measured time is rounded up to a whole second, the unit's deadline
  ten times that, 10 s, far below its six-hour period; the peak to 7 MiB,
  its ceiling twice that, 14 MiB.
