# 0351 -- what a debug entry costs: the gate, journald, the wait, the room on ZFS

**Date:** 2026-12-24 (the debugmode study), 2026-12-27 (the
diagnosticdetail block)
**Question:** Decision 0352 gives every program a debug level, switched by
the image, its entries sent into a journald namespace of their own. What
does a debug line cost where its level is off, and journald where it is on;
why did a send wait up to 2.6 ms -- journald's queue full, or the sender
descheduled; how many bytes does an entry take on ZFS, compressed by zstd
and by lz4; and how much do the kernel and systemd say at debug, which no
namespace takes?
**Answer:** **A debug line whose level is off costs nothing measurable; one
that is said costs journald 18-25 µs and takes 629 bytes of journal file,
123 on ZFS under zstd and 188 under lz4; and a send that waits waits
because the sender is descheduled, never because journald's queue is
full.** The gate is under one cycle, `tracing`'s no cheaper. Of 240,000
paced sends in six runs, every one slower than 200 µs -- 141, up to 7.3 ms
-- had been preempted (an involuntary context switch during the send) and
none had slept on a full queue (no voluntary switch in any send): the
sender is preempted as journald, woken by the datagram, takes its
processor. A send without waiting (`MSG_DONTWAIT`) is preempted the same
way; what it rules out is the sleep on a full queue, which the
paced load never reached. zstd keeps the record in 35 % less room than
lz4. **At debug, the service manager floods the main journal**: a start
of a pooled machine raised to `everything` wrote 51,000-57,000 debug
entries in its first 105-128 s -- 97 % of the journal, 55-62 MB as
journald exports them -- 84-85 % of them the service manager's and
360-403 the kernel's; atomos's own programs, with one debug line among them,
sent none to the record. The record survives a restart on the pool; a
reset loses what journald had not synced.

---

## 1. The gate, where the level is off (the study, 2026-12-24)

- **Input:** `debugcost.rs`, the debugmode study's lab
  (`~/tcc/offload-logs/debugmode-lab/`, never committed), `cargo test
  --release`, the median of 7 rounds of 2·10⁸ calls each, the level stored
  through `black_box` so that the compiler cannot fold its load.
- **Hardware:** atomos-build14, an Azure D64ads_v7 Spot VM (64 vCPUs, AMD
  EPYC), Debian 13, Rust 1.100.1.

| Form (level off) | ns a call | Over the first baseline |
| --- | --- | --- |
| Baseline | 0.541 | -- |
| Baseline again (the same code) | 0.695 | +0.155 (noise) |
| A relaxed `AtomicU8` and a branch (`atomos_journal::detail`) | 0.716 | +0.175 |
| `tracing::debug!` without a subscriber | 0.758 | +0.218 |
| `tracing::debug!` with a subscriber at info | 0.721 | +0.180 |

Every form lies within the loop's resolution, about 0.2 ns, under one
cycle. A debug line's fields are made by a closure the gate runs only where
the level is on (`atomos_journal::debug`), so an off line evaluates nothing.

## 2. journald, where the level is on (the study, 2026-12-24)

journald 257.13 in a namespace of the test's own on tmpfs, `Compress=yes`,
`RateLimitBurst=0`, the entries `audited` so that the facade's line limit
leaves none out.

| Run | Result |
| --- | --- |
| atomos-build14, 500,000 entries, one sender | about 63,000 entries/s, 18 µs of journald's processor and 772 bytes each (journald grows its files by 8 MiB, so ±17 B) |
| atomos-build14, paced at 2,000 a second | 25 µs of journald's processor each; a send median 5.6 µs, p99 49 µs, max 2.6 ms |
| atomos-build20, paced at 2,000 a second | max 2.2 ms |

## 3. Why a send waits, and the room on ZFS (diagnosticdetail, 2026-12-27)

- **Input:** `waitcause.rs` (`~/tcc/offload-logs/diagnosticdetail-lab/`,
  never committed), journald as in §2, 40,000 entries a run paced at one
  every 500 µs (a spin, not a sleep), each an entry of a frame's shape --
  the message `a frame presented` and three technical fields -- through
  `atomos_journal::System`: at info by `System::to`, which waits, and at
  debug by `System::recording`, which sends without waiting. Around each
  send, the thread's `voluntary_ctxt_switches` and
  `nonvoluntary_ctxt_switches` from `/proc/thread-self/status`: a sender
  that sleeps because the socket's queue is full makes a voluntary switch;
  one preempted makes an involuntary one. Three rounds of both.
- **The room:** journald's file of each run, cut into ZFS's records of
  128 KiB, each compressed as ZFS compresses it -- `zstd -3` (ZFS's
  `zstd`) and `zstd --format=lz4 -1` (LZ4's fast mode, ZFS's `lz4`) --
  kept uncompressed where it does not shrink by an eighth, and rounded up
  to sectors of 4 KiB (`ashift=12`).
- **Hardware:** atomos-build18, an Azure D64ads_v7 Spot VM, load 1.67 a
  core as the run began, other lanes' work beside it; Debian 13, systemd
  257.13; the test under `nice -n 19`, journald its child.
- **Command:** `cargo test --locked --release -p atomos-journal --test
  waitcause -- --ignored --nocapture --test-threads=1` (`lab-run2.log`).

| Round | Send | Median | p99 | p99.9 | Max | Over 200 µs | Over 1 ms | Voluntary switches | Involuntary switches |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | waits, info | 30.0 µs | 65.7 | 95.3 | 3,497 | 11 | 3 | 0 | 39,264 |
| 0 | unwaiting, debug | 29.4 µs | 63.1 | 84.7 | 3,901 | 15 | 7 | 0 | 39,546 |
| 1 | waits, info | 33.6 µs | 66.0 | 119.6 | 5,403 | 34 | 24 | 0 | 39,581 |
| 1 | unwaiting, debug | 26.6 µs | 54.6 | 82.8 | 4,841 | 9 | 8 | 0 | 34,306 |
| 2 | waits, info | 27.9 µs | 63.4 | 102.2 | 4,025 | 26 | 9 | 0 | 39,408 |
| 2 | unwaiting, debug | 38.2 µs | 72.5 | 340.5 | 7,250 | 46 | 38 | 0 | 39,229 |

Every send over 200 µs, of both kinds in every round, had an involuntary
switch and no voluntary one; journald stored every entry of every run.

| What | Bytes an entry | Of the file |
| --- | --- | --- |
| journald's file (25,165,824 B for 40,000) | 629 | 1 |
| On ZFS, zstd | 122-123 | 5.13-5.15 times smaller |
| On ZFS, lz4 | 188-189 | 3.34-3.35 times smaller |

## 4. What the kernel and systemd say at debug, and what a reset loses

Asked of a booted machine by the QEMU test
`a_machine_raised_to_debug_keeps_its_record_on_its_pool_across_a_restart`
(`crates/atomos-cli/tests/qemu/diagnosed.rs`): the pooled machine, its
image raising `everything`, its journal's entries of the start and those
at debug -- the kernel's and the service manager's among them -- and the
record's, at each start; and a reset pressed as the record was told its
last lines. Four runs, 2026-12-27, on the build VMs' QEMU, the same
image (logs kept with the lane's evidence, `qemu1.log` to `qemu4.log`);
the last row is the fourth run's second start, after Ctrl-Alt-Del:

| Since the start | Journal: entries, bytes exported | At debug | Service manager at debug | Kernel at debug | Record |
| --- | --- | --- | --- | --- | --- |
| 114.0 s | 54,803 entries, 58.2 MB | 53,318, 56.9 MB | 44,907 | 376 | none |
| 104.9 s | 52,852 entries, 56.6 MB | 51,369, 55.4 MB | 42,975 | 360 | none |
| 128.1 s | 58,965 entries, 63.1 MB | 57,483, 61.9 MB | 49,014 | 403 | none |
| 112.4 s | 54,855 entries, 56.8 MB | 53,373, 55.5 MB | 44,968 | 363 | none |
| 60.1 s | 48,419 entries, 50.9 MB | 46,927, 49.7 MB | 38,757 | 360 | none |

- **The service manager is the volume.** `LogLevel=debug` (the `system`
  component, part of `everything`) makes PID 1 say 43,000-49,000 entries
  at a start, 84-85 % of the debug; the raised services that are not
  atomos's -- systemd's own daemons among them, whose log setup reads
  `DEBUG_INVOCATION` from the drop-ins -- say about 8,000 more; the kernel
  under 400. All go to the main journal, which a namespace cannot relieve
  (decision 0352 §6).
- **Per minute of a start**, at debug: about 47,000 entries and 50 MB in
  its first minute, 27,000-29,000 entries and 29-32 MB a minute over its
  first two, as journald exports them, before any compression; most of a
  start's debug is said in its first minute. A machine started ten
  times a day at `everything` says about 0.6 GB of that a day; were the
  journal's files as large, a pool whose journal has its largest room,
  4 GiB, would push the security evidence out after about a week.
- **The record held nothing** at any of the starts: atomos's own programs say
  one debug line between them (`journal::debug` has one caller outside
  tests). The record's volume is its carriers' to grow (M7.75); its bound
  of 409 MiB holds about 3.5 million entries at zstd's 123 bytes.

- **A restart keeps the record**: a line told to the record and synced
  (`journalctl --namespace=atomos-record --sync`) before Ctrl-Alt-Del was
  read at the start after, from
  `/var/log/journal/<machine>.atomos-record/system.journal` on the pool.
- **A reset loses what journald has not synced.** Ten lines told and then
  synced, and one told after the sync, a moment before the reset: the
  start after read the ten, and not the eleventh. The window a reset
  loses is the time since journald's last sync, which `SyncIntervalSec=`
  bounds -- journald's default, 5 minutes -- and which a line at `crit` or
  above ends at once. The review's finding 8 set the record's to 15 s
  (decision 0352 §6), measured below.
- **The fix round's run** (QEMU, build19, 2026-12-27, the same test with
  the record on its own dataset, `SyncIntervalSec=15s`): at the first
  start, 62,691 entries, 67,167,677 bytes as exported, 61,167 of them at
  debug, 52,654 the service manager's, 375 the kernel's; at the second
  start 65,517 entries. **Once up** -- from the first login to the restart,
  121 s with nothing asked of the machine but the test's logins over SSH
  -- 57,834 entries, 62,181,899 bytes, 56,947 of them at debug, 51,166 the
  service manager's: about **30 MB a minute**, 43 GB a day, so that the
  journal's largest room, 4 GiB, holds about two hours of it
  (`diagnostic-detail-crowds-the-journal`). The manager's debug is the
  volume: every login's session scope and every unit a claim starts are
  said at length.
- **What a reset loses at 15 s**: lines told one after the other for 20 s,
  2,954 of them, the reset pressed as the last was told; the start after
  read 740, the newest told 14.9 s before the reset. The window is the
  sync interval, as stated: at most 15 s of the record.

## Conclusions

1. **The gate stays one relaxed byte and a branch** (decision 0352 §4):
   no debug build is needed for its cost.
2. **The wait is the scheduler's, not journald's queue.** A paced sender
   at 2,000 entries a second never found the queue full; it was preempted
   as journald woke on its processor. Sending without waiting (decision
   0352 §5) rules out the sleep on a full queue, which a burst does reach,
   and leaves the preemption: a thread whose deadline is a frame runs
   under a policy journald, an ordinary task, does not preempt -- the
   real-time grant's -- or sends its entries from another thread. Stated
   in decision 0352 §5.
3. **The record's own dataset compresses with zstd** (decision 0352,
   "Open"): 123 bytes an entry against lz4's 188, at debug's rate of a few
   entries a second the processor's cost of zstd is nothing to weigh. At
   the record's bound of 409 MiB, about 3.5 million entries.
4. **What the kernel and systemd say at debug**: the service manager
   floods the main journal at a start (27,000-29,000 entries a minute,
   §4), the kernel barely. `system` -- and with it `everything` -- costs
   the security evidence's room; `validate`'s warning of the journal's
   room against it (decision 0352, "Open") takes this rate.
