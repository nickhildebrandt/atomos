# 0083 -- A flood of calls

**Date:** 2026-12-07
**Question:** How does the build sandbox's emulation of owners (decision
0050) hold up when a program floods it with calls (M15.10, Q-303,
sandbox-security.md R8)? Where does the time go, and what is to be done?
**Answer:** **An `lstat` costs about 20 microseconds in the sandbox against 1 microsecond on
the build machine, and 15 of the 20 were the answering thread's own code
-- most of it lookups under `/proc`, about 3.5 microseconds each.** Three
of them were taken out: the asker's mount namespace, which can never
differ (no program can make or join one); the answering thread's way to
its descriptors, now its own working directory; and the asker's root,
now looked up only once a program of the run has called `chroot`. An
answer went from 14.7 to 8.4 microseconds of the thread's time. Eight
processes at once are answered one after another: one thread answers.

---

## Method

*(2026-12-23, block alltestsrun, roadmap M0.256: the program is removed,
last in commit ea4b699394. The emulation it measured went with decision
0055 (Q-375, M15.10 dropped), and its last run, on line J at 6bb33c927,
found the sandbox's subordinate ids answering as the build machine does:
200,000 `lstat` in 0.32 s against 0.36 s, 20,000 links given away in
0.61 s against 0.41 s.)*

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
| 200,000 `lstat`, root's file | 0.207 s | 4.125 s | 2.823 s |
| 200,000 `lstat`, 50's file | 0.205 s | 4.161 s | 2.840 s |
| 20,000 links made and given away | 0.092 s | 1.245 s | 0.963 s |
| 20,000 `lstat` of them | 0.032 s | 0.440 s | 0.299 s |
| 200,000 `lstat` by 8 processes | 0.028 s | 3.241 s | 1.829 s |
| Answers, and the thread's own time | -- | 660,189 in 9,722 ms | 660,189 in 5,547 ms |
| The thread's time an answer | -- | 14.7 microseconds | 8.4 microseconds |

*Before*: the asker's root and its mount namespace each looked up under
`/proc` for every path, and every descriptor the thread opened read
through `/proc/self/fd/<n>`. *After*, step by step, the thread's time an
answer:

| Step | Microseconds |
| --- | ---: |
| As before | 14.7 |
| The mount namespace no longer looked up | 11.1 |
| The thread's own working directory in `/proc/self/fd` (it leaves the shared one with `unshare(CLONE_FS)`), so a descriptor is named by its number alone | 10.3 |
| The asker's root looked up only after a `chroot` of the run (`chroot` is watched; `pivot_root` is refused) | 8.4 |

`SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP` (Linux 6.6), tried in passing -- it
needs an `ioctl` the crates in use do not wrap, so `unsafe` outside
atomos-init, and was not kept -- made no difference: 4.08 s against 3.99 s.

## What follows

- What is left of an answer is calls into the kernel, each needed: the
  question taken, the path read from the asker, the request asked twice
  whether it is still the asker's (after reading, before writing), the
  lookup, `statx`, the owner's attribute, the answer written, the
  response. The thread's allocations are small beside them.
- Eight processes are answered one after another. Answering on several
  threads is weighed against what it costs the common case, one program
  asking at a time (dpkg and its scripts): handing each question to a
  worker costs a thread's wake-up, a few microseconds, on every answer;
  several threads each waiting on the listeners leave one blocked in
  `SECCOMP_IOCTL_NOTIF_RECV` when another took the question. It is built
  when a build that asks from many processes at once -- parallel
  compiles, R14's toolchains -- is there to measure it on, with the
  single asker measured here not slower.
- A flood that lasts is bounded by its step's limit (decision 0051).
