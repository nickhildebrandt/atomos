# 0083 -- A flood of calls

**Date:** 2026-12-07
**Question:** How does the build sandbox's emulation of owners (decision
0050) hold up when a program floods it with calls (M15.10, Q-303,
sandbox-security.md R8)? Where does the time go, and what is to be done?
**Answer:** **An `lstat` costs about 20 microseconds in the sandbox against 1 microsecond on
the build machine, and 15 of the 20 were the answering thread's own code
-- most of it lookups under `/proc`, about 3.5 microseconds each.** One of them, the
asker's mount namespace, can never differ (no program can make or join
one), and leaving it out brought an answer from 14.7 to 11.1 microseconds. Eight
processes at once are answered one after another: one thread answers.

---

## Method

`crates/atomos-modules/tests/flood.rs`, run by hand
(`ATOMOS_MEASURE=1 cargo test --release -p atomos-modules --features
network --test flood`): one Perl program, on the build machine and in the
sandbox on Debian's base image, timed with `clock_gettime` (perl-base has
no `Time::HiRes`):

- 200,000 `lstat` of a file root owns, which the sandbox lets the kernel
  answer;
- 200,000 of a file owned by 50, which the sandbox answers;
- 20,000 links made and given to 50, whose owners the sandbox keeps by
  path, then 20,000 `lstat` of them;
- 200,000 `lstat` of the file owned by 50, by eight processes at once.

The sandbox's own account -- how many calls it answered and how long its
code took over them -- from its `owners answered` line. The reference
machine (16 threads, 60 GiB, Linux 6.12), release build. `perf` is not
open to an unprivileged user there (`perf_event_paranoid` 2 refuses even
`cpu-clock:u` to this session), so the breakdown is by taking one piece
out and measuring again.

A debug build answered in 25.6 microseconds, a release build in 20.6 microseconds: the
answering code is not where an optimiser finds much, the calls it makes
are.

## Results

| | Build machine | Sandbox, before | Sandbox, after |
| --- | ---: | ---: | ---: |
| 200,000 `lstat`, root's file | 0.207 s | 4.125 s | 3.365 s |
| 200,000 `lstat`, 50's file | 0.205 s | 4.161 s | 3.387 s |
| 20,000 links made and given away | 0.092 s | 1.245 s | 1.067 s |
| 20,000 `lstat` of them | 0.032 s | 0.440 s | 0.370 s |
| 200,000 `lstat` by 8 processes | 0.028 s | 3.241 s | 2.423 s |
| Answers, and the thread's own time | -- | 660,189 in 9,722 ms | 660,189 in 7,347 ms |
| The thread's time an answer | -- | 14.7 microseconds | 11.1 microseconds |

*Before*: the asker's root and its mount namespace each looked up under
`/proc` for every path. *After*: the root only.

`SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` (Linux 6.6), tried in passing -- it
needs an `ioctl` the crates in use do not wrap, so `unsafe` outside
atomos-init, and was not kept -- made no difference: 4.08 s against 3.99 s.

## What follows

- The other lookups under `/proc` an answer makes -- the asker's root,
  the file's owner read through `/proc/self/fd/<n>` -- are the next to
  take out or make cheaper, each measured here again.
- Eight processes are answered one after another. Answering on several
  threads, with what they share behind locks, is the remedy, measured
  here with the eight processes.
- A flood that lasts is bounded by its step's limit (decision 0051).
