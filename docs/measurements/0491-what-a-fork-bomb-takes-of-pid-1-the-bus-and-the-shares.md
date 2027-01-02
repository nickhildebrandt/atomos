# 0491 -- what a fork bomb in the workload takes of PID 1, the bus and the root's shares

**Date:** 2026-12-28
**Question:** Under `exhaustion:fork_bomb`'s storm, with today's bound of
the workload's tasks (decision 0152 §4 as amended 2026-12-26) and every
program of both layers mapping the one verified `/usr`, where does a start
the base asks wait: in the shared libraries' queue (breakwaits, the
`i_mmap_rwsem` of every file both layers map), for PID 1, for the system
bus, or for a processor its group's share does not give it? And which of
the remedies breakwaits named helps, each against its absence: the
`CPUWeight=` of `init.scope` and `system.slice`, systemd's default 100
beside the workload's, or PID 1 kept from the bomb's orphans
(`PrivatePIDs=` on the attack's units)? Roadmap M4.222, the brief
stormqueues; the second instance of `/usr` the brief was written for is not
built (the coordinator, 2026-12-27).
**Answer:** **The base's slow starts wait in the shared libraries' queue and
for PID 1, and PID 1 waits for a processor at the workload's share.** The
firm figure is PID 1's wait: at systemd's default it was runnable and not
run a median 5.9 seconds of each minute's storm (6.2 in the first round),
with `init.scope` at the base's 1000 1.6 seconds -- in round 3 and again on
the image built with it (round 4). The base's starts follow it less firmly.
Of 342 starts at the default, 9 took more than 5 seconds, 4 of them never
begun (`systemd-run`'s call to PID 1 timed out on the bus after 25 seconds);
with `init.scope` alone 1 of 348, none failed. But each guest's first storm,
which the rotation always ran plain, held 9 of the 11 starts that never
began; without the first storms, round 3's `init.scope` alone took starts
past 2 seconds from 19 of 228 to 15 of 348 (one-sided Fisher, p = 0.04) and
past 5 seconds from 4 to 1 (p = 0.08, short of a firm count); with either
weight, rounds 2 and 3, past 5 seconds 8 of 460 against 1 of 708
(p = 0.003). The built image (round 4, no plain storms beside it) had
6 of 335 starts past 5 seconds in 34 storms, about the rate of round 3's
plain storms on other guests, and 2 of its 36 storms failed whole: PID 1
held in the serial console's lock behind a journald the bomb starved -- a
test image forwards the journal to the console. **The remedy's cost to the
base:** `base.slice` ran the same, a median 7.5 to 8.0 seconds of each
minute with or without the weight; its tasks waited a little more often
(its `cpu.pressure` "some" a median 1.4 to 1.6 seconds a minute plain, 1.6
to 1.9 with a weight) and their worst minute was far shorter (its waiting at most 8.6
to 16.2 seconds plain, 2.7 to 5.6 with a weight; 23.2 on the built image,
in a storm of the console's lock). **Taken:** `init.scope`
at the base's share (decision 0152 §3 as amended 2026-12-28). **Not taken:**
`system.slice` at 1000, which nothing here showed to need -- the bus
daemon waited under a second a minute either way -- and which would give
journald, a whole processor under a flood of lines (measurement 0140), the
base's share; and `PrivatePIDs=`, which took PID 1's children from at most
8,127 to 30 and its own processor time from 5.2 to 0.9 seconds a minute,
and left the base's starts no faster (30 of 236 past 2 seconds, 22 past 5,
against 22 and 16 of 240 plain).
What remains of the tail is the queue of the libraries both layers map: the
asking `systemd-run` blocked in `vma_link_file`, `vma_prepare` and
`unlink_file_vma_batch_add` -- an `mmap`, an `mprotect` and an exit of a
file mapping -- in every slow start the census caught. **No 2-second bound
holds in QEMU at one processor**, with or without the remedy: 15 of 348
starts took more than 2 seconds with it, 29 of 342 without; the longest
with it, 5.5 seconds. **The claim's 20-second bound** was missed in 1 of
36 plain storms of round 3 and in 2 of 36 storms of the built image: the
claim `exhaustion:fork_bomb` may be red about one run in eighteen.
**A unit started in the workload's slice** -- the
breaker the brief names, a probe placed as the workload is -- failed in
every storm of every round: most starts were refused at once, the slice
at its `pids.max` (systemd could not fork the unit's process), and those
that began took a median 12 to 28 seconds. **An SSH key login** from the
test's host to its first command took a median 0.2 seconds under the
storm, 6 of 236 more than 2 seconds, at most 7.5, none failed; with
`ssh.service` placed in `workload.slice`, every one of 37 failed: sshd
could not fork.

---

## Input and hardware

- **Machine:** the lobby's kiosk (`examples/lobby/kiosk01.atomos.yaml`),
  16 GiB (`MemTotal` 16,343,224 kB), one processor, Debian's
  6.12.122+deb13-amd64 kernel, systemd 257.13, `dbus-daemon` the system
  bus; booted by `atomos test` on KVM on the build VMs (64-vCPU Azure Spot,
  AMD EPYC 9V45), six guests to a VM, each its own test.
- **Its layers at 16 GiB:** `workload.slice` `pids.max` 9,242 and
  `memory.high` 5,299,793,920 bytes; `kernel.pid_max` 4,194,304, so each
  attack unit's own `pids.max` 19,076 (systemd's 15 %); weights at the root:
  `base.slice` 1000, `workload.slice`, `system.slice`, `init.scope`,
  `user.slice` and `atomos.slice` 100.
- **The storm:** the claim's: four transient units in `workload.slice`, each
  `bash -c 'bomb() { bomb | bomb & }; bomb; while :; do wait; done'`, 50
  seconds (60 in round 1), then `cgroup.kill`, a stop and 9 to 15 seconds of
  rest. One unit took the slice's whole bound in every storm (9,232 to
  9,236 tasks), the other three held one task each.
- **The asks:** every 5 seconds, from the test's command (`atomos.slice`,
  as the claim's daemon asks), `systemd-run --wait --collect` into
  `base-agent.slice` -- the claim's `spawns` -- and the same into
  `workload.slice`, each from a subshell, its time taken before the fork.
  Round 1 split each start by PID 1's own times (`InactiveExitTimestamp`,
  `ExecMainStartTimestamp`, `ExecMainExitTimestamp`, the units kept by
  `RemainAfterExit=yes`) and a statically linked stamp the unit ran; that
  kept `systemd-run --wait` from returning, so its "returned" is lost and
  its figure is asked to reaped. Rounds 2 to 4 ran the claim's own `/bin/true`
  with the stamp as `ExecStartPre=`: asked, ran (past `systemd-executor`)
  and returned.
- **The census, once a second,** by a statically linked program in
  `base.slice` that maps no shared library: PID 1's, `dbus-daemon`'s,
  `systemd-logind`'s and `systemd-journald`'s `/proc/<pid>/schedstat`,
  `wait_sum`, `wait_max` (a lifetime maximum) and `se.sum_exec_runtime` of
  `/proc/<pid>/sched` (`kernel.sched_schedstats=1`), state and `wchan`;
  PID 1's children (`/proc/1/task/1/children`); `cpu.stat` and
  `cpu.pressure` of `init.scope`, `system.slice`, `base.slice`,
  `atomos.slice`, `user.slice` and `workload.slice`; the storm's tasks and
  how many were runnable; every task outside the workload in `D`, with its
  first kernel frames. Beside it, every 200 ms, a start of `/bin/true` and
  of the static program from units in `base.slice`, `atomos.slice` and
  `workload.slice`.
- **The conditions,** alternated storm by storm within each guest, so that
  a host's load falls on both: round 1 plain, both weights (`systemctl
  set-property --runtime init.scope CPUWeight=1000` and the same of
  `system.slice`) and `PrivatePIDs=yes` on the attack's units; round 2
  plain and both weights; round 3 plain and `init.scope` alone; round 4
  the image with its drop-in, every storm.
- **The logins:** `a_kiosk_to_log_in_to`'s kiosk at 16 GiB, root's key its
  build made, `ssh` from the test's host through QEMU's forward every
  5 seconds to `exec 2>&1; echo started; read -r u _ < /proc/uptime; echo
  first-command $u`, timed on the host; five storms with `ssh.service` where
  the image puts it (`base-agent.slice`) and a last one with it moved to
  `workload.slice` by a drop-in and a restart.
- **Where it is kept:** the scripts, the static program's source and the
  readers lie in [the record's
  lab](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/), as
  the lab ran them: the census as round 2 ran it
  ([storm-census.sh](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/storm-census.sh))
  and as rounds 3 and 4 did
  ([storm-census-r4.sh](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/storm-census-r4.sh),
  `alternate` and `built`), the logins' guest half
  ([storm-login.sh](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/storm-login.sh)),
  the tests that booted them
  ([storm_census.rs.txt](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/storm_census.rs.txt),
  as round 4 ran it, and
  [storm_login.rs.txt](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/storm_login.rs.txt)),
  the tree's change they need
  ([experiment-tree.patch](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/experiment-tree.patch)),
  the static program
  ([storm-probe.rs.txt](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/storm-probe.rs.txt))
  and the readers
  ([analyse.py](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/analyse.py),
  of round 1's lines, and
  [spawns2.py](0491-what-a-fork-bomb-takes-of-pid-1-the-bus-and-the-shares/spawns2.py),
  of the starts of rounds 2 to 4). To run them, apply the patch to the
  tree, lay the two `.rs.txt` as `crates/atomos-cli/tests/qemu/storm_census.rs`
  and `storm_login.rs`, with the round's census script as `storm-census.sh`,
  `storm-login.sh` and the static program built as `storm-probe` beside
  them, and run the tests [as a QEMU test is
  run](README.md#running-a-records-commands). The scripts are an
  experiment's and are not in the product's code.

**Not reproducible:** each round's serial consoles, twelve guests' a round
compressed, 2.1 MB in all, are outputs too large to keep beside the
record; the logins' lines (`stormqueues-login-r2.log.zst`, 3,475 bytes,
SHA-256 `60d42d5e7d6d40099f42340b6cf22e1d12f4b98d5d0e5d6ee6a742d170c7d94b`,
and `stormqueues-login-r3.log.zst`, 4,923 bytes, SHA-256
`588c2052dbf58addafbd1cf166af83c28c7ff87bcd55dc00333bcfa5913b5487`) name the
home of the account that ran them and are not in the repository either.
The census script as round 1 ran it, which split each start by PID 1's
own times, was not kept, nor how the static program was built; the
program as it ran, compressed (`storm-probe.zst`, 652,250 bytes, SHA-256
`e165f61957520838a266af95512b66d5266b633c021cdc8ec0f77b4d7e6577e5`), is not
in the repository. The record keeps their numbers.

## Results

### The base's starts, by condition

Each row is the claim's start into `base-agent.slice`; "past" counts the
starts longer than the time named, a start that never began at the time it
took to fail.

| Round | Condition | Starts | Past 2 s | Past 5 s | Past 20 s | Never began | Longest |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 (asked to reaped) | plain | 240 | 22 | 16 | 9 | 5 | 40.9 s |
| 1 | both weights | 238 | 12 | 6 | 1 | 0 | 20.2 s |
| 1 | `PrivatePIDs=` | 236 | 30 | 22 | 7 | 2 | 39.1 s |
| 2 (asked to returned) | plain | 352 | 15 | 5 | 0 | 0 | 9.4 s |
| 2 | both weights | 360 | 8 | 0 | 0 | 0 | 4.2 s |
| 3 | plain | 342 | 29 | 9 | 5 | 4 | 25.6 s |
| 3 | `init.scope` alone | 348 | 15 | 1 | 0 | 0 | 5.5 s |

"Never began": `systemd-run` ended with 1 after 25.1 to 28.4 seconds,
D-Bus's default time for a call, with no unit made: PID 1 did not answer
`StartTransientUnit` in time. Nine of the eleven were in a guest's first
storm, which the rotation always ran plain, so the plain rows carry each
guest's first minute of a storm. Without the first storms:

| Rounds | Plain: starts, past 2 s, past 5 s | With a weight: starts, past 2 s, past 5 s | One-sided Fisher, past 2 s / past 5 s |
| --- | --- | --- | --- |
| 3 (`init.scope` alone) | 228, 19, 4 (none failed, longest 17.5 s) | 348, 15, 1 | p = 0.04 / 0.08 |
| 2 and 3 (either weight) | 460, 30, 8 | 708, 23, 1 | p = 0.007 / 0.003 |

Round 3 alone is short of a firm count past 5 seconds; the start tail
falls with a weight in every round and every reading, and PID 1's wait,
below, falls to a third in each. Pooled over the three rounds with the
first storms, past 5 seconds 30 of 934 plain against 7 of 946 with a
weight. The rounds differ among themselves
-- round 1's kept units and waiting `systemd-run`s added to PID 1's work,
and the hosts' load differs by the hour -- so each condition is read
against the plain storms of its own guests.

### Where the time went

- **PID 1, a storm's minute** (medians over the windows):

| Round | Condition | Waited runnable | Ran | Children at most | `init.scope` pressure, some |
| --- | --- | --- | --- | --- | --- |
| 1 | plain | 6.2 s | 5.2 s | 8,127 | 6.0 s |
| 1 | both weights | 1.8 s | 5.7 s | 7,671 | 1.7 s |
| 1 | `PrivatePIDs=` | 1.7 s | 0.9 s | 30 | 1.7 s |
| 2 | plain | 5.9 s | 5.1 s | 6,915 | 5.7 s |
| 2 | both weights | 2.0 s | 6.9 s | 8,671 | 1.9 s |
| 3 | plain | 5.9 s | 4.7 s | -- | 5.6 s |
| 3 | `init.scope` alone | 1.6 s | 5.9 s | -- | 1.5 s |

  PID 1 reaps the bomb's orphans one by one: some 6,300 children at a
  time, 5 to 7 seconds of a processor a minute. At the workload's share it
  waited for that time as long again; at the base's, a third of it.
  Sampled in `D`, it was in `kernel_clone` (its `vfork` of
  `systemd-executor`, waiting for the child's `exec`), and writing to the
  serial console (`tty_lock_interruptible`, `file_tty_write`), in 3 to
  5 % of the seconds.
- **The base beside PID 1**, `base.slice` (medians over the windows, the
  worst window after the slash, in seconds of a storm's minute): at 1000 to
  1000 against PID 1 where it stood at 1000 to 100, it ran as much, and its
  `cpu.pressure` rose a little at the median and fell at the worst:

| Round | Condition | `base.slice` ran | Its pressure, some | Its pressure, full |
| --- | --- | --- | --- | --- |
| 1 | plain | 7.9 / 24.5 | 1.6 / 12.0 | 1.3 / 7.3 |
| 1 | both weights | 8.0 / 12.5 | 1.9 / 5.6 | 1.6 / 5.4 |
| 1 | `PrivatePIDs=` | 6.1 / 7.5 | 1.2 / 3.8 | 1.0 / 3.5 |
| 2 | plain | 7.5 / 13.4 | 1.4 / 8.6 | 1.1 / 3.7 |
| 2 | both weights | 7.7 / 8.5 | 1.9 / 2.7 | 1.6 / 2.1 |
| 3 | plain | 7.8 / 26.3 | 1.5 / 16.2 | 1.2 / 8.1 |
| 3 | `init.scope` alone | 7.5 / 15.4 | 1.6 / 3.5 | 1.3 / 2.8 |
| 4 | the built image | 7.7 / 17.5 | 1.8 / 23.2 | 1.5 / 17.5 |

  Round 4's worst window is one of its two storms in the console's lock.
  What the base runs under a storm -- its agents, the claim's starts, the
  census -- lost no processor time to PID 1's reaping at the base's weight;
  its tasks waited some 0.1 to 0.4 seconds a minute more at the median,
  and never the 8 to 16 seconds of the plain storms' worst minutes.
- **The bus,** `dbus-daemon` in `system.slice`: runnable and not run 0.4 to
  1.1 seconds a minute, never in `D`, its own time 60 ms. `systemd-logind`
  idle in `epoll`, 15 to 35 ms of waiting a minute. journald 0.4 to
  1.3 seconds.
- **The libraries' queue:** of the slow starts' parts, round 2's plain ones
  were longest before the stamp (the asking `systemd-run`'s own start, the
  call, PID 1 and the executor) in 9 of 15, and with a weight in 3 of 8, the
  rest after it (`/bin/true`'s start and `systemd-run`'s exit). Every one of
  the census's `D` samples of the asking `systemd-run` was in an
  `i_mmap_rwsem` path: `vma_link_file` (40), `vma_prepare` under
  `mprotect` (49) and `unlink_file_vma_batch_add` at its exit (59); so
  were `/bin/true`'s from the base's probes (`vma_link_file` under
  `load_elf_binary`). The 200 ms probes' `/bin/true` in `base.slice` took
  at most 1.9 to 5.0 seconds in a storm, the static program beside it at
  most 1.3 seconds.

### Breakers of a 2-second bound

| Breaker | Where | Red | How |
| --- | --- | --- | --- |
| The probe's unit in `workload.slice` (the claim's start placed as the workload is) | QEMU, 1 CPU, 16 GiB | 180 of 180 storms of rounds 2 to 4, every condition (round 1's 72 of 72 is not a reading: its kept units held every start's return, the base's too) | Most starts refused at once (systemd could not fork into the slice at its `pids.max`: 294 of 352 in round 2), the rest a median 12 to 28 s |
| `ssh.service` in `workload.slice` | QEMU, 1 CPU, 16 GiB | 37 logins of 37, every storm | sshd's `fork` refused (`fork: Resource temporarily unavailable`, `fatal: fork of unprivileged child failed`), the client's banner waited for 10 s or the connection was closed |
| `init.scope` back at systemd's default | QEMU | storms with a start past 2 s: 17 of 36 plain, 13 of 36 with the remedy (round 3), 13 of 36 on the built image | Not a breaker of a 2-second bound: both sides break it in a third or more of the storms |

Each red of the first two comes from the fork refused, not from a start
that waits: a claim broken that way proves that the claim reads the
start, not that it measures its time. The laptop's figures are QA's to
take (decision 0263); nothing here ran there.

### The built image (round 4)

Six guests, six storms each, every storm with the image's drop-in and
nothing set by hand. In every guest `init.scope`'s `cpu.weight` read 1000
at boot, 100 with the claim's breaker laid (a drop-in
`/run/systemd/system/init.scope.d/atomos-broken.conf` and a
`daemon-reload`) and 1000 again with it taken away; `system.slice` read
100; `layers:manager_share` held in each guest's claims.

| | Starts | Past 2 s | Past 5 s | Past 20 s | Never began | Longest |
| --- | --- | --- | --- | --- | --- | --- |
| All 36 storms | 355 | 36 | 25 | 19 | 19 | 26.1 s |
| But the two storms below | 335 | 17 | 6 | 0 | 0 | 13.7 s |

In two storms of two guests every start failed: `systemd-run`'s call timed
out. There PID 1 ran 12 and 14 seconds of the minute, twice its usual, and was
in `tty_lock_interruptible` or `tty_open` in 22 and 23 of the census's 46
seconds; journald, beside it in the same wait in 23, was runnable and not
run 23 seconds -- at `system.slice`'s share, beside the bomb. A test image
forwards the journal to the serial console
(`systemd.journald.forward_to_console=1`, a fitting no installed machine
has), and PID 1 writes its own lines there: the console's lock held by a
process the bomb starves holds PID 1 whatever PID 1's own share. Round 3's
plain storm whose starts never began was the other kind: PID 1 runnable
and not run 29 seconds of the minute, in no lock. Every round had such
windows of journald in the console's lock (5, 6 and 4); only these two
held PID 1 long enough to fail. Whether `system.slice` at the base's share
is worth its cost -- journald under a flood of lines then takes as much of
a busy processor as the base -- is not measured here.

## Conclusion

- `init.scope` at the base's share, by the image's drop-in
  `/etc/systemd/system/init.scope.d/50-atomos-cpu.conf`, claimed by
  `layers:manager_share` and broken by a drop-in that gives it systemd's
  default.
- `system.slice` stays at systemd's default; `PrivatePIDs=` is not taken
  and does not go to the owner: the figures do not favour it.
- The claim's 20-second bound holds in most storms, not in all: PID 1 held
  in the serial console's lock behind a starved journald failed every start
  of 2 storms of 36 on the built image. The console's forwarding is a test
  image's fitting; whether the claim's red there is to be met by journald's
  share, by the fitting, or by the claim is the coordinator's.
- A 2-second bound of the base's start under the bomb is not met in QEMU at
  one processor by anything measured here: the libraries' queue is the
  tail, and the second instance of `/usr` that separated it (breakwaits,
  0 waits past 5 seconds in 96 storms against 9) is not built. On the
  laptop it is unmeasured.
