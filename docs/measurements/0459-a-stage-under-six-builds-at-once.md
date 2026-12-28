# 0459 -- A stage under six builds at once: what it spent, and the cache's renames

**Date:** 2026-12-27
**Question:** Six desktop builds at once on one build machine ended the
stage "Remove package tooling" -- a third of a second of work in memory
-- at its limit of 30 seconds on the clock (foldtrainu, 2026-12-27:
build8, six `desktop_session` tests). Samples of that run found the
builds' threads runnable by the hundreds and 416 of them in
`do_renameat2`. Which step renames, why do its threads queue, does a
form that needs no such rename end the queue -- and how far does a host
of six builds stretch an in-memory stage on the clock, which sizes the
bound on the clock a stage held to its processor time keeps (decision
0051, amended 2026-12-27)?
**Answer:** the pack stage renames: each squashfs block its 64 threads
compress is kept in the step store by `atomos_cache::Store::put`, which
renamed it from the store's `staging/` directory into its key's, and
every rename from one directory into another waits on the file system's
one rename mutex. Written beside its key and renamed within that
directory, an entry needs none of it: the threads seen in
`do_renameat2` went from 46 704 samples to none with six builds at once,
and from 2 433 to none with one; the pack stage's median fell from
46.5 s to 33.5 s with six at once and from 24.3 s to 19.1 s with one.
The bench's verdict on a whole build is "same" both ways: alone, the
clock x0.94 and the processor time x1.00; six at once, the clock x1.03
to x1.07 and the processor time x1.04 to x1.07, each interval holding
1. A first form, made with no name (`O_TMPFILE`) and linked under its
key, was slower than the rename on XFS and was dropped. A stage that
works in memory took at most eight times its time alone with six builds
at once (a stage of milliseconds fifteen); the bound on the clock of a
stage held to its processor time is sized by the hundredfold stretch
foldtrainu saw, not by this.

---

## Which step renames, and why its threads queue

- **The step.** The pack stage. Every block of the root file system the
  image writer compresses -- on one thread a processor, 64 on a build
  machine (`atomos_image::squashfs::write`, `squeeze_all`) -- goes
  through the build's remembering compressor (Q-028,
  `atomos_engine::store::Remembering`), which keeps it in the step store
  with `atomos_cache::Store::put`. Until this change, `put` wrote each
  entry to a file of its own in the store's `staging/` directory and
  renamed it into its key's directory, `<two hex digits>/<rest of the
  key>`: a rename from one directory into another, for every block.
- **Why it queues.** Linux serialises every rename from one directory
  into another on a file system: `lock_rename()` (fs/namei.c) takes the
  super block's `s_vfs_rename_mutex` before it locks the two directories
  (`lock_two_directories()`), so that no two such renames can make a
  loop of directories. A rename within one directory takes only that
  directory's lock. Six builds packing at once on one XFS file system
  (`/srv/work`, or `/var/tmp`) put up to 6 x 64 threads in line for that
  one mutex, a block's rename each; foldtrainu's samples show them there:
  `do_renameat2` 416 times among the builds' threads, with
  `lock_two_directories` on their stacks.
- **Why the tooling stage overran.** "Remove package tooling" works on
  the tree in memory, on one thread, with no file written. It waited: the
  builds ran in one control group of the acceptance tests' (a tenth of
  the machine's weight), with hundreds of runnable threads of the other
  builds' packs and the other lanes' compiles beside them -- the run
  queues' wait, which the clock counts and the stage's work does not.
- **The form that needs none.** `atomos_syscall_process::replacement::
  Staged::beside` (REQ-FILE-7): the entry is written whole under a name
  of its own, `writing-<16 hex digits>`, in its key's directory, and
  renamed to its key within that directory, which locks that one
  directory alone. Nobody reads an entry before it is whole, as before;
  a writer killed before the rename leaves its `writing-` file, which the
  store's collection takes away once it is a day old, as it does what
  `staging/` keeps. A stream whose key is known only at its end
  (`Store::writing`) keeps the unnamed file in `staging/`, linked under
  its key: one a step, not one a block.
- **The first form, dropped.** Every entry made with no name
  (`O_TMPFILE`) in `staging/` and linked under its key (`linkat(2)`
  through `/proc/thread-self/fd`) ended the rename queue, but XFS keeps
  every unnamed file on its allocation group's list of unlinked inodes
  and takes it off at the link, under the allocation group's header
  buffer's lock: the candidate's threads were seen in `xfs_buf_lock`
  15 668 times against the base's 1 644 in `do_renameat2`, and its pack
  stage's median rose from 34.4 s to 54.4 s, one build at a time on a
  build machine whose other lanes ran 61 to 64 threads (the bench's
  verdict "same": clock x1.20, processor time x0.96).

## Input and hardware

- **The builds:** the example project `examples/laptop-desktop`, a
  desktop image, built cold -- every package at hand, every step run --
  by `cargo xtask bench --scenario laptop-cold`, the bench's own
  scenario, each run starting from a copy of the seed's packages and
  blobs.
- **Before:** develop `9cf6fc58702` (the lane's base). **Candidate:** the
  lane's tree on it. Each built as the QEMU tier builds it (`cargo build
  --release --workspace --bins`, then `release_lay` of
  `ci/release-flags.sh`: manual, desktop, crates).
- **Hardware:** build machines of the lanes' pool, each an AMD EPYC
  9V45 of 64 processors, 251 GiB of memory, `/srv/work` an XFS file
  system on a RAID 0 of four NVMe disks; Debian 13, Linux
  6.12.122+deb13-cloud-amd64, Rust 1.101. None was quiet: one build at a
  time ran beside other lanes' work of 55 to 64 threads (load 111 to
  240), the six at once beside the lane's own stage-1 gate for minutes;
  each version ran in turn, round by round, so that both met the same
  load.

## Method

1. **One build at a time:** one bench, six rounds of each version in
   turn (the bench's default for a scenario of minutes).
2. **Six at once:** six benches started together on the same machine,
   each with its own directory, seeds and archive copy, each six rounds
   of each version in turn: six builds at once through the whole run,
   the same version at once in most of it.
3. **Where the threads wait:** every second through both, each thread of
   every `atomos` program running -- by the version its program file is
   -- by its state and its `wchan`, counted (a sampler of
   `/proc/<pid>/task/<tid>/{stat,wchan}`).

Two of the six benches at once failed in their seeds, before their
first round: the candidate's stage "Build the image's caches", which
waits on a sandbox's programs and keeps its limit of 30 s on the clock,
met it, and said that it waited for a processor (3.41 s on one, 43.34 s
waiting for one, added over its threads). The other four ran their
rounds beside them; the six at once are their 24 rounds a version.

The scripts (`measureA.sh` one build, `measureB.sh` six at once, as run
by `vm-run.sh <worktree> -- bash -c "$(cat measure.sh)"`), the reader of
their timelines (`analyse.py`) and every file they left are in the
coordination folder's `offload-logs/stagewait-measure/`.

## Results

Each step's time on the clock, from the bench's timelines: median and
range, seconds, over 6 rounds a version alone and 24 six at once.

| Step | Alone, before | Alone, candidate | Six, before | Six, candidate |
|---|---|---|---|---|
| Take out the kernel | 0.01 | 0.01 | 0.01 [0.00, 0.06] | 0.01 [0.01, 0.07] |
| Install the programs | 0.00 | 0.00 | 0.00 [0.00, 0.02] | 0.01 [0.00, 0.02] |
| Audit the root file system | 0.09 [0.04, 0.14] | 0.09 [0.03, 0.13] | 0.11 [0.05, 0.38] | 0.13 [0.03, 0.45] |
| Record installed packages | 0.12 [0.10, 0.13] | 0.12 [0.10, 0.13] | 0.14 [0.09, 0.69] | 0.16 [0.10, 0.97] |
| Remove package tooling | 0.47 [0.43, 0.50] | 0.47 [0.32, 0.48] | 0.59 [0.42, 1.22] | 0.58 [0.40, 3.33] |
| Compress the root file system | 24.31 [17.95, 36.37] | 19.08 [10.04, 26.21] | 46.49 [15.34, 84.88] | 33.46 [15.51, 63.44] |
| Assemble initramfs and UKI | 0.21 [0.12, 0.26] | 0.19 [0.17, 0.22] | 0.26 [0.17, 0.95] | 0.30 [0.18, 4.62] |
| The whole route | 158.67 [135.51, 189.47] | 146.44 [129.62, 171.62] | 190.63 [142.96, 234.65] | 206.57 [147.56, 260.29] |

The bench's verdicts, base against candidate (mean, ratio, 95 %
interval):

| Run | Clock | Processor time |
|---|---|---|
| Alone | 158.9 -> 146.7 s, x0.94 [0.76, 1.18], same | 444.7 -> 449.9 s, x1.00 [0.90, 1.08], same |
| Six, bench 1 | 189.4 -> 210.2 s, x1.05 [0.67, 1.53], same | 423.1 -> 447.2 s, x1.06 [0.93, 1.20], same |
| Six, bench 4 | 191.0 -> 203.7 s, x1.05 [0.70, 1.52], same | 426.2 -> 453.6 s, x1.06 [0.93, 1.22], same |
| Six, bench 5 | 188.2 -> 202.5 s, x1.03 [0.66, 1.49], same | 416.4 -> 441.8 s, x1.04 [0.91, 1.21], same |
| Six, bench 6 | 187.6 -> 203.9 s, x1.07 [0.68, 1.55], same | 414.3 -> 445.2 s, x1.07 [0.92, 1.23], same |

Where the threads of the `atomos` programs were, sampled every second
(2 142 samples alone, 2 666 six at once): in uninterruptible sleep (D)
altogether, and in the rename's wait.

| Run | D, before | D, candidate | `do_renameat2`, before | `do_renameat2`, candidate |
|---|---|---|---|---|
| Alone | 4 554 | 1 641 | 2 433 | 0 |
| Six at once | 53 315 | 9 851 | 46 704 | 0 |

The candidate's waits six at once are the ordinary ones of a writer:
`path_openat` 3 418 (base 1 993), `xfs_buf_lock` 1 126 (base 228). The
whole route six at once took longer with the candidate by its median
(206.6 s against 190.6 s) while its pack took less: the steps before
the pack -- the packages unpacked and configured, in the sandbox --
took longer. One reading, not proven here: the base's rename queue held
the six builds' packs apart in time, and without it the six ran their
heaviest steps together. The bench's verdicts say "same" for every
bench.

The stretch of each in-memory stage, six at once against alone (its
median, and its longest of the 24 rounds, each against the median
alone): taking out the kernel x1.4 and x7.7, installing the programs
x3.3 and x14.8 (a stage of milliseconds), the package tooling x1.2 and
x7.0; the base x1.3 and x2.6 for the tooling.

## Reading against the decisions

- **Decision 0051** sizes every limit at five times the slowest measured;
  its amendment of 2026-12-27 holds an in-memory stage on its own thread
  to that thread's processor time and, on the clock, to `STRETCH` times
  its limit. Eight times at most here would allow a bound of five times
  that, 40; it is sized instead by the stretch foldtrainu saw, a
  hundredfold (half a second past 30 s): twenty times the limit holds
  that stretch of work as long as a fifth of the limit. A stage that
  waits on a sandbox's programs keeps its limit on the clock and can
  still be ended by the host's load, as two seeds here were. Since the
  review of 2026-12-27 its record and its refusal say what its programs
  spent on a processor, so that such a stage is never said to have
  computed nothing; its limit counts that time only once each sandbox
  run has a control group of its own (brief 02-sandboxspent).
- **Q-028** (the remembering compressor) stands: it keeps every block,
  now written under a name of its own in its key's folder and renamed
  within it, never moved in from another folder; only a stream kept
  whole at its end (`Store::writing`) is linked from `staging/`.
