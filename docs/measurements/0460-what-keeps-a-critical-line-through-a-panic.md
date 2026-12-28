# 0460 -- What keeps a critical line through a kernel panic

**Date:** 2026-12-27
**Question:** Decision 0250 said a line said at the journal's critical
level is written to the pool at once, and the crash test held the boot
before's critical line after a panic. QA's look of `107ed55dfcb` found
neither that line nor the informational one after it in the boot before's
journal. Why -- and what keeps such a line, within atomos's means and
without a patch of systemd?
**Answer:** **journald's sync at a critical line is cancelled by the next
line whenever its thread has not yet begun its `fsync`; on the pooled
machine that left up to 8 of 100 lines followed within 10 ms unsynced (in
three runs), and every one while journald's main thread ran at
`SCHED_FIFO`, and such a line was lost to the panic after it, with the rest
of the boot since the journal was last written back.** QA's kept disk,
read whole, shows such a loss: its boot before's journal ends at 68.2 s,
some 24 s before the panic, the two lines (90.13 s) and all else after it
gone, so no `fsync` can have reached the file after 68.2 s; nothing else
is amiss in what was read. How often this comes the measurement does not
say: in the test's own way, the lines by a second `systemd-cat`, 0 of 300
rounds went without an `fsync` and 11 of 11 critical lines were kept after
a panic, so the rates measured here do not account for QA's loss. A line
whose `fsync` had begun was always on the pool after the panic, and
`journalctl --sync` always held: OpenZFS keeps what is synced. That neither
the dataset's `sync=` nor the layout can do better is read in the sources,
not measured (journald writes through a mapping); `ForwardToKMsg=` puts the
line into the panic's own record but makes journald drop every line of the
kernel's log not of the kernel's facility (113 and 120 at a start,
`atomos-init`'s among them); a `SyncIntervalSec=` of 10 s costs 1.5 to 1.8
times the pool's writes under a line a second, of 1 s 2.9 to 3.4 times, and
promises no line at once. What keeps every critical line is its sync
asked and waited for: `io.systemd.Journal.Synchronize` at each, which
needs a program of its own (roadmap M7.91).

---

## Input and hardware

- **The machine:** the pooled test machine
  (`crates/atomos-cli/data/machines/pooled`), one processor and 2 GiB under
  QEMU/KVM with OVMF and Secure Boot, its journal in the dataset
  `data/atomos-journal` on the pool `data` (`/dev/vda6`), `Storage=persistent`,
  `SplitMode=uid`; Debian 13's kernel 6.12.122, systemd 257.13-1~deb13u1,
  OpenZFS 2.4.5-1.
- **Hosts:** `atomos-build11` (runs 1 and 2) and `atomos-build20` (run 3),
  64 processors each, Debian 13, loads per processor 1.3 to 2.1; three
  runs. QA's look ran on `atomos-build23` (64 processors, its load per
  processor 0.03 at the run's start), up to 21 test machines at a time over
  its run; the load at the red's moment was not read, and no run here ran
  that many beside it. Run 1 made 13 panics (3 forwarded, 2 synced, 3 at
  once, 5 by a second `systemd-cat`) and had no "held" rounds and no check
  of the kernel's log; run 2 the ways and panics of the test as it stands,
  its panics asked in the machine a second after the probe answered; run 3
  the test as it stands, its panics asked by the keyboard. The logs name
  the way "by a second `systemd-cat`" `twoproc` in runs 1 and 2,
  `separate` in run 3.
- **The rates are this machine's:** one processor, under a loaded host. The
  held rounds are certain only because journald's thread and the one it
  starts share that one processor; on more processors the thread starts
  elsewhere at once and the race is narrower, never gone.
- **Tree:** `caa90019f4` (QA's pin of train C) with this block's test.
- **QA's kept disk:** the workspace QA's look of `107ed55dfcb` kept of its
  red (`evidence/c107-crashed-red/`): the image, the machine's overlay over
  it, its firmware's variables and its TPM; read on `atomos-build13` with
  `4d6b2d724d`'s pooled image.

## The method

`crashed::what_keeps_a_critical_line_through_a_panic_is_measured`
(`crates/atomos-cli/tests/qemu/crashed.rs`, ignored: run it with
`--ignored`), which hands the machine a probe and prints `PROBE` and
`MEASURED` lines:

1. **The race, traced.** The kernel's own trace (tracefs) records every
   `sys_enter_fsync` on the descriptor journald holds the system journal
   by, and every thread journald starts (`task_newtask`). A round clears
   the trace, says a line at the critical level by `systemd-cat`, follows
   it as asked, waits half a second, and counts the `fsync` calls of
   journald's main thread and of its other threads. No `fsync` in a round
   is a critical line nothing wrote to the disk; one `fsync` of the thread
   is a sync begun and then cancelled (journald's thread makes two when
   nothing stops it). 100 rounds of each way: the line alone; followed in
   the same stream at once, after 1 ms, 10 ms and 100 ms (`sleep`); at once
   while journald's main thread runs at `SCHED_FIFO` (`chrt -f`, priority
   10), so that the thread it starts waits until journald sleeps ("held"); by a
   second `systemd-cat`, as the crash test said its lines; and at once
   followed by `journalctl --sync`. The time between the two lines is
   journald's own (`__MONOTONIC_TIMESTAMP`).
2. **The writes.** At journald's `SyncIntervalSec=` of 5 min (its default),
   10 s and 1 s (a drop-in, journald restarted), a line a second for 180 s:
   the sectors written to the pool's partition (`/sys/class/block/vda6/stat`)
   from before the first line to six seconds after the last, the `fsync`
   calls traced, and OpenZFS's intent log counters
   (`/proc/spl/kstat/zfs/zil`).
3. **The panics.** A round as in 1, its counts printed, then a panic
   (`sysrq`'s crash); at the start after, the boot before's
   journal on the pool read for the critical and the informational line,
   the kernel's-log copy of the line (`_TRANSPORT=kernel`), the panic's
   record in this start's journal (`systemd-pstore`), and the boot
   before's last entries. With `ForwardToKMsg=yes` and `MaxLevelKMsg=crit`
   in a drop-in (two panics in runs 2 and 3, three in run 1), and without.
4. **What `ForwardToKMsg=` costs.** A line of the user's facility written
   to `/dev/kmsg` (`<14>`), with forwarding off and on, looked for in the
   journal a second after; and how many lines of this start's kernel's log
   journald read of a facility not the kernel's.
5. **QA's kept disk.** Its pool's partition cut out of a copy (`qemu-img
   convert` of the image under its overlay, and of partition 6 of that by
   its offset; the kept files never written), attached as a second disk to
   a pooled machine of a test's own -- not kept: the machine with the
   copy's ESP beside its own took that ESP's machine ID and the copy's
   pool, and without QA's administrator key the copy's vault does not open
   -- its pool imported read-only (`zpool import -f -N -o readonly=on`),
   the journal's dataset mounted read-only, and read: its files, each
   file's header and `journalctl --verify`, `--list-boots`, the whole boot
   before, its last entries verbose, and each file's bytes searched for
   the three lines the test wrote.

## Results

### The race (100 rounds each)

| The critical line | No `fsync`, run 1 | run 2 | run 3 | One `fsync`, cancelled, run 1 | run 3 | Gap, median, run 1 | run 3 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| alone | 0 | 0 | 0 | 0 | 0 | -- | -- |
| followed at once, one stream | 3 | 8 | 1 | 97 | 98 | 0 µs | 0 µs |
| followed after 1 ms | 4 | 4 | 1 | 94 | 95 | 0 µs | 0 µs |
| followed after 10 ms | 1 | 1 | 0 | 70 | 85 | 9.0 ms | 11.0 ms |
| followed after 100 ms | 0 | 0 | 0 | 0 | 18 | 96.6 ms | 97.2 ms |
| at once, journald's main thread at `SCHED_FIFO` | -- | **100** | **100** | -- | 0 | 0 µs | 0 µs |
| by a second `systemd-cat` | 0 | 0 | 0 | 14 | 20 | 15.7 ms | 15.1 ms |
| at once, then `journalctl --sync` | 0 | 0 | 0 | 62 | 90 | 0 µs | 0 µs |

A sleep of 1 ms parted the two lines in few rounds: journald mostly read
both at once (it stamps a stream's lines as it reads them; run 2's largest
gap at 1 ms was 9.2 ms). Most lines followed within 10 ms had their sync
cancelled (at 10 ms 29, 14 and 15 rounds were not); whether anything was
written depended on the thread alone: in most rounds it had entered
`fsync` before the next line came, and that `fsync` ran to its end. An
`fsync` of the system journal by OpenZFS took longer than 10 ms here (70
and 85 of 100 cancelled within it), and in run 3 18 of 100 longer than
100 ms. `journalctl --sync` gave two to four `fsync` calls of journald's
main thread in every round. In run 3 no `fsync` on that descriptor came
from any other process. A few rounds' stamps were read before journald had
written them, which the medians leave out.

### The panics

| Way | Panics (runs 1 + 2 + 3) | Critical line on the pool after | Informational line | In the panic's record |
| --- | --- | --- | --- | --- |
| at once, an `fsync` begun (`ForwardToKMsg=yes`) | 3 + 2 + 2 | 7 | 0 | 7 |
| at once, an `fsync` begun | 3 + 0 + 0 | 3 | 0 | 0 |
| at once, no `fsync` (held) | 0 + 3 + 3 | **0** | 0 | 0 |
| then `journalctl --sync` | 2 + 2 + 2 | 6 | 6 | 0 |
| by a second `systemd-cat` | 5 + 3 + 3 | 11 | 0 | 0 |

Each held round's boot before ended some 25 seconds before its panic (its
last entry at 36.3 to 38.7 s of a boot whose probe asked the panic at 62.5
to 65.6 s): what journald had written since its last sync, and the kernel
had not yet written back, was gone -- in these boots, the rest since the
kernel's last writeback. Every line whose `fsync` had begun was there. The
counts foretold each panic's outcome.

### QA's kept disk

| What | Found |
| --- | --- |
| Files of the journal's dataset | `system.journal` (the start after); `system@0006639a6c588d58-8ca394b064cecf53.journal~` (the boot before, set aside at the start after -- its console at 7.07 s: "corrupted or uncleanly shut down, renaming and replacing"), last modified 09:45:32.743 UTC; two `user-*.journal`, each one entry of the boot before (09:44:24) and one of the start after |
| Boots (`--list-boots`) | -1 `79011fd23b06423e9d4b003d0df7c2b2`, 09:44:05 to 09:45:10 UTC; 0 `f292b75323304c6f9530aa916e10e31a` |
| The boot before's file | sequence numbers 1 to 1271 (1269 entries; 1038 and 1039 in the user files), its last at 68.217 s (`atomos-time`: "the clock is now unsynchronised", informational); `journalctl --verify`: PASS, as for the other three |
| Its console up to the panic | the critical line at 90.127 s and the informational one at 90.137 s (journald's clock); the panic at 92.666 s (the kernel's) |
| The test's two lines in any file's bytes | 0 and 0; no entry of `atomos-crash` in any boot |

Gone: 68.2 s of the boot before to its panic, some 24 s, the test's root
sessions in it among the rest. The two clocks differ: the kernel stamped
the test's mark, written to its log before the critical line, at 90.630 s,
so its clock runs at least 0.5 s ahead of journald's, and the critical line
came some 2 s before the panic, as the test's `sleep 2` asked. The file was
set aside whole, `--list-boots` gives its boot the index -1, and the pool
imported `ONLINE`; the copy's own `--boot=-1` read was refused (mounted
under `/run`, journalctl takes its files for runtime ones), so the look's
read was not repeated on it. That read, `journalctl --boot=-1
--output=cat`, printed nothing at all: `--output=cat` implies `--quiet` in
journalctl 257.13, which leaves out "-- No entries --". The set-aside
file's time of change, 09:45:32.743 UTC, is 90.21 s of the boot by its
last entry's two stamps: OpenZFS committed the file's own change after the
two lines, and not the pages they were in, which reach it only when the
kernel writes them back or a sync asks for them. A byte search sees only
fields stored as they are; the two lines are short and are not
compressed.

### The writes (a line a second, 186 s)

| `SyncIntervalSec=` | Sectors written, run 1 | run 2 | run 3 | Against 5 min | `fsync` | Intent log written, run 1 | run 3 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 5 min | 38,160 | 34,632 | 36,176 | 1 | 0 | -- | -- |
| 10 s | 57,432 | 61,072 | 60,592 | 1.5 to 1.8 | 28 to 38 | 3.3 MB | 3.8 MB |
| 1 s | 109,328 | 109,304 | 122,888 | 2.9 to 3.4 | 129 to 212 | 17.7 MB | 24.6 MB |

At 1 s a service's line a second costs the pool some 0.7 to 0.9 GB more
written an hour than journald's default (36 to 44 MB more in 186 s), some
17 to 21 GB a day; the line said just before a panic is still lost when
the panic comes within the interval.

### `ForwardToKMsg=`

A line of the user's facility written to the kernel's log: in the journal
with forwarding off (1 of 1 in runs 2 and 3), not with it on (0 of 2 in
each). A start's kernel's log held 120 (run 2) and 113 (run 3) lines of a
facility not the kernel's, which journald reads into the journal today and
would drop -- in run 3 systemd's own 79 (PID 1 writes to the kernel's log
until journald runs), the test image's generator's 17, `atomos-init`'s 9,
journald's own 6 and the probe's 1. journald 257.13 says why
(`dev_kmsg_record`, journald-kmsg.c): `if (s->forward_to_kmsg &&
LOG_FAC(priority) != LOG_KERN) return;`.

## Reading

1. **The mechanism is journald's, proven.** `server_schedule_sync` calls
   `server_sync(wait=false)` at every line of `CRIT` or above;
   `journal_file_set_offline` starts a thread with `OFFLINE_SYNCING`; the
   next line's `journal_file_set_online` turns `OFFLINE_SYNCING` into
   `OFFLINE_CANCEL` and does not wait; the thread, finding `OFFLINE_CANCEL`
   before its `fsync`, ends without one (systemd 257.13:
   journald-server.c, src/shared/journal-file-util.c,
   src/libsystemd/sd-journal/journal-file.c; the same logic on systemd's
   main, read 2026-12-27, renamed: journald-manager.c,
   `manager_schedule_sync`). Nothing then syncs the file until journald's
   timer (five minutes) or the kernel's writeback. The held rounds make
   the loss certain, and the panics after them lost the line every time.
   QA's kept disk shows the same loss: no `fsync` can have reached the
   file in the some 2 s between its critical line and the panic -- one
   begun would have carried the critical line and all before it, as every
   one begun did here -- and nothing else is amiss in what was read.
   journald's source has no other way a sync asked at a critical line ends
   without an `fsync`, short of its thread not running at all in those
   2 s. How often it comes the measurement does not say: in the test's own
   way 0 of 300 rounds went without an `fsync` and 11 of 11 lines were
   kept after a panic, on hosts loaded 1.3 to 2.1 per processor, while
   QA's look ran up to 21 machines at a time over its run; QA's five runs
   of the test after the red (`evidence/crashed-runs/`) held their lines.
2. **Not the pool.** OpenZFS kept every line whose `fsync` had begun, and
   every line `journalctl --sync` returned on. That its `sync=` property
   cannot help is read in OpenZFS's source, not measured: journald writes
   its files through a shared mapping, whose pages reach OpenZFS only when
   the kernel writes them back (`zfs_putpage`,
   module/os/linux/zfs/zfs_vnops_os.c of 2.4.5), so a dataset that commits
   every write synchronously has nothing to commit until then. That no
   layout or `Storage=` changes what journald syncs is read the same way,
   in journald's source, not measured.
3. **The panic's record is no remedy here.** `ForwardToKMsg=yes` with
   `MaxLevelKMsg=crit` put every critical line into the record (7 of 7),
   as journald writes it to the kernel's log before its file -- though a
   burst of the kernel's own lines after it could push it out of the
   record's 10 KiB -- but makes journald drop every line of the kernel's
   log not of the kernel's own facility -- PID 1's and `atomos-init`'s
   lines before journald ran among them -- against the owner's rule that
   everything logs to the journal (CONTRIBUTING §12d); and every account's
   critical line would reach the kernel's log through journald. Not taken.
4. **A shorter interval is no remedy either.** It bounds what an ordinary
   line may lose, at 1.5 to 3.4 times the writes, and keeps no critical line
   at once. Not taken (the owner's rule: no interim form).
5. **What keeps every critical line** is its sync asked and waited for:
   `io.systemd.Journal.Synchronize`, journald's Varlink method behind
   `journalctl --sync`, which processes every line said before it and
   returns once they are on the disk. journald hands each line of `CRIT` or
   above to a socket as it takes it, before its file (`ForwardToSocket=`
   with `MaxLevelSocket=crit`, systemd 256 and later); a program there that
   asks `Synchronize` at each would have every critical line on the pool
   within the time of one `Synchronize`. It is a program of its own, root's
   for journald's socket: roadmap M7.91, the coordinator's to start. The
   lasting mend is journald's own, never to cancel a sync begun for a
   critical line before its `fsync`; the report to systemd is written and
   not sent.

## Run it again

On the workstation, the machine on a build VM:

```console
timeout 7000 nice -n 19 ~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- \
  -p atomos-cli --features qemu --test qemu -- \
  crashed::what_keeps_a_critical_line_through_a_panic_is_measured \
  --exact --ignored --nocapture
```

The logs of the three runs are kept beside the lane's report
(`criticalkept-probe1.log` to `-probe3.log`), and the read of QA's kept
disk with the throwaway test's diff (`criticalkept-fix1/`).

## What follows

- Decision 0250 amended: a line is on the pool once journald has synced
  it, not "at once"; the module page `health` and roadmap M7.49 with it.
- The crash test (`crashed::a_kernel_that_panics_is_read_back_after_it_starts_again_and_not_once_pstore_is_off`)
  holds both lines on the pool after `journalctl --sync`, and panics by
  the keyboard's SysRq asked from outside once root's session has
  answered: no sleep, no race.
- Roadmap M7.90 (this measurement and its corrections) and M7.91 (the sync
  at every critical line).
