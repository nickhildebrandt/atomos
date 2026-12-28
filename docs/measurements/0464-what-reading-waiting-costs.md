# 0464 — What reading waiting costs

**Date:** 2026-12-28
**Question:** The readers of waiting (roadmap M7.93) read what a machine
and each of its control groups wait on: the pressure files, a walk of
every thread's state, each group's figures and events, the machine's
reclaim, network and block counters. The study that asked for them
(the whyslow report, §2.4) measured the same files with a probe of its
own; what do the readers as built cost a pass, a thread and a group --
so that the collector knows what it may read at rest and what only
while something waits? And what does the kernel's delay accounting
cost its scheduler, which the study recommends leaving off?
**Answer:** **The machine-wide set -- every reader that reads the
machine as a whole -- costs 0.96 to 1.2 ms a pass** on a build VM of 64
processors (the probe's larger set: 1.65 ms); **a pressure file 14 to
17 us** (`irq`, one line, 3 to 4 us), the kernel summing every
processor's state at each read; **a thread 19 to 21 us** in the walk
(the probe: 27 us); **a group 117 to 126 us for every figure** -- its
three pressures, throttling, reclaim, `memory.events`, `pids.events`,
`io.stat` and `cgroup.events` -- (the probe's nine light files: 141 us)
and **43 to 48 us for its three pressures**. Keeping each process's
group from one walk to the next saves nothing measurable: the thread's
own `stat` is the walk's cost. A pressure trigger armed in a guest
woke **not once in half an hour at rest**. **Delay accounting's cost is
not measured here**, and nothing below recommends its switch as
measured: it is judged on hardware alone, by the hardware harness's
claim `delay-accounting` on the test laptop, run by QA. Whether a
group's pressure is cheaper from systemd's CGroup provider is **open**:
the provider's cost a call was not measured.

---

## Input

`the_readers_of_waiting_on_this_machine` in
`crates/atomos-hardware/tests/waiting_cost.rs`, an ignored test run in
the release build, unprivileged, on the VM's own `/proc`, `/sys` and
control groups:

- **the machine-wide set**, 60 passes: the four pressure files
  (`pressure::machine`), `/proc/loadavg` and `/proc/stat`
  (`usage::load`, `usage::scheduler`), `/proc/vmstat`
  (`usage::reclaim`), every cpufreq policy (`usage::frequencies`; none
  on these VMs), `/proc/net/netstat` and `snmp` (`network::tcp`),
  `softnet_stat`, conntrack's two counts, every block device's `stat`
  and `inflight` (`storage::devices`), and `statvfs` of `/`;
- **each pressure file** alone, 60 passes;
- **the walk** of every thread (`processes::Walker::walk`), 20 passes,
  once with one walker kept -- each process's group read once and kept
  -- and once with a new walker each pass;
- **the groups**: every directory below `/sys/fs/cgroup`, each read
  for every figure (`cgroups::figures`) and for its three pressures
  (`cgroups::pressure`), 20 passes;
- **a trigger at rest**: the QEMU test
  `pressed::a_pressure_trigger_stays_quiet_through_half_an_hour_at_rest`
  (`crates/atomos-cli/tests/qemu/pressed.rs`), the pooled machine booted,
  `atomos-testd pressed memory some 100000 2 1800` run by an account
  without capabilities, every wake-up of the kernel's printed.

Each set's fastest, median and slowest pass on the monotonic clock; the
cost an item is the median over the items. The study's probe
(`~/tcc/offload-scratch/whyslow/costprobe`, std-only Rust) is the
comparison: the same machines' kind, the same kernel, its own sets.

## Hardware and software

- **Machines:** atomos-build8 and atomos-build3, Azure VMs of 64 vCPUs of
  an AMD EPYC 9V45, kernel `6.12.122+deb13-cloud-amd64`.
- **Load:** build8 ran other lanes' work: load average 40 at the start,
  35 at the end (0.55 to 0.63 a processor). build3 was nearly idle at
  the start (0.50) and 38.6 a minute at the end, the run's own build
  among it.
- **Tasks:** build8 8,246 threads, 7,592 of them the kernel's, 1,369
  control groups; build3 past the walk's bound of 10,000 threads (9,590
  of the kernel's among the first 10,000; the walk said it was cut), 901
  groups. The walk then counted the kernel's threads to its bound; since
  the review's round of 2026-12-28 it counts processes' threads alone,
  the kernel's under the list's bound of 32,768 entries
  (`processes::MOST_LISTED`), so build3's processes are no longer left
  out. The cost a thread is the same read.
- **Build:** the workspace's release profile, the tree of the block
  waitreaders (`refs/qa/joint1-e25717ca8` and its staged change).
- **The trigger at rest:** atomos-build19, the block's tree of
  2026-12-28 09:22 (the trigger's first three wake-ups then held to the
  total; the wake-ups printed whether held or not), the guest booting
  Linux 7.3.10.

## Command lines

Through `~/tcc/atomos-coordination/vm-run.sh` (under `nice -n 19`), in
the block's tree on the VM:

    cargo test --release --locked -p atomos-hardware --test waiting_cost -- \
      --ignored --nocapture --test-threads=1

and through `vm-qemu.sh`, the test then ignored, a measurement -- so
`--ignored` then:

    cargo test -p atomos-cli --features qemu --test qemu --locked -- \
      pressed::a_pressure_trigger_stays_quiet_through_half_an_hour_at_rest \
      --ignored --nocapture

Since the review's round it is no longer ignored but the release tier's
(`RELEASE_TIER_TESTS`, stage 3); run by hand, the same line without
`--ignored`, with `--exact`.

## Raw numbers

Microseconds; median [fastest - slowest] of the passes, and the median
over the items:

| Set | Items | build8 | build3 | Per item (build8, build3) | Probe (build18) |
| --- | --- | --- | --- | --- | --- |
| machine-wide set | -- | 1,196.8 [1,176.2 - 1,788.0] | 959.0 [904.6 - 5,601.4] | -- | 1,650 (a larger set) |
| `/proc/pressure/cpu` | 1 | 16.7 [16.4 - 21.7] | 14.2 [14.1 - 17.6] | 16.7, 14.2 | 27 a file |
| `/proc/pressure/memory` | 1 | 16.8 [16.5 - 30.4] | 14.1 [14.0 - 17.2] | 16.8, 14.1 | |
| `/proc/pressure/io` | 1 | 16.8 [16.6 - 22.7] | 14.3 [14.2 - 15.9] | 16.8, 14.3 | |
| `/proc/pressure/irq` | 1 | 4.1 [3.4 - 7.0] | 3.1 [3.1 - 6.1] | 4.1, 3.1 | |
| threads, walker kept | 8,246; 10,000 | 173,048 [161,668 - 224,078] | 200,395 [195,627 - 269,826] | 20.99, 20.04 | 27 (`task/<tid>/stat`) |
| threads, walker anew | 8,246; 10,000 | 164,731 [156,821 - 177,239] | 193,745 [189,891 - 199,813] | 19.98, 19.37 | |
| groups, every figure | 1,369; 901 | 171,829 [167,506 - 190,442] | 105,802 [103,517 - 117,581] | 125.51, 117.43 | 141 (nine light files) |
| groups, three pressures | 1,369; 901 | 65,827 [64,917 - 70,372] | 39,091 [38,635 - 40,422] | 48.08, 43.39 | 81 (3 x 27) |

The trigger at rest: armed at 122,779,885 us of the guest's clock, **0
wake-ups in 1,800 s** -- no `fired` line and no early one --, the test
passed in 1,995.76 s (exit 0).

The probe's machine-wide set read more than the readers do -- each
processor's `thermal_throttle`, hwmon, meminfo, file-nr, net dev and
sockstat --, of which the thermal counts are `throttling`'s reader
(M7.83) and the rest no reader of waiting's.

## What it means

- **At rest the machine-wide set is cheap; the walk and the groups are
  not.** One pass of the machine-wide set at the collector's slow clock
  (decision 0324: 60 s, 120 s on battery) is some 1 ms a minute, under
  0.002 % of one processor. A walk of 1,100 threads (an idle laptop,
  whyslow §2.4) is about 22 ms, 120 groups' every figure about 15 ms:
  some 37 ms a pass, 1.9 % of one processor at the investigation's 2 s
  pace -- the study's bound held, on a 64-processor VM's costs. They are
  read while something waits, never at rest, and the pressure triggers
  (`pressure::Trigger`, the kernel's wake-up) say when.
- **A pressure file costs by the processors.** The kernel sums each
  processor's state at each read (psi.c, `collect_percpu_times`): 14 to
  17 us at 64 processors, so about 2 us on a laptop's eight; `irq`, of
  one line, a quarter of that.
- **Keeping a process's group is no saving here.** The walk with its
  groups kept was as fast as, or slower than, the walk that read them
  anew (20.99 against 19.98 us a thread on build8): on these machines
  most threads are the kernel's, whose group is never read, and the
  thread's own `stat` is the cost. The cache stays: on a desktop most
  threads are processes' and a process's `cgroup` is one file more for
  each of its threads; whether it pays there is the test laptop's to
  say (below).
- **Which source of a group's pressure is cheaper is open.** systemd
  263's CGroup provider (`List`) serves each group's cpu, memory and io
  pressure; it takes no filter, so each call answers every family of
  every group, by reading the same files. Its cost a call was not
  measured -- 06-systemdproviders owes that measurement --, so nothing
  here says it is dearer or cheaper than this reader's 43 to 48 us a
  group. Until it is measured, `cgroups::pressure` stays, read only for
  the groups an episode names. For the figures the provider does not
  serve -- throttling, `memory.events`, `pids.events`, writes -- this
  reader is the one source in any case.
- **A trigger stays quiet at rest.** Armed in a guest at rest, it woke
  not once in half an hour: the kernel updates a trigger only where
  the stall it watches grew (psi.c, `update_triggers`), and at rest it
  does not. The collector may keep its triggers armed all the time.
- **Not measured here:** delay accounting's cost, judged on hardware
  only. The claim `delay-accounting` of the hardware harness (decision
  0263, amended 2026-12-28) measures it under two loads: threads woken
  through pipes, the scheduler's path, and 4 KiB reads of the machine's
  own disk past the page cache (`O_DIRECT`, read-only), each a wait in
  `io_schedule` that the switch times as block I/O; that the reads
  reached it is proved by the reading thread's `delayacct_blkio_ticks`
  growing with the switch on, or the run is `invalid`. Writes would not
  do: atomos's `/var` is a layer in memory, and ZFS's commit waits
  outside `io_schedule`. The waits for a swap-in, for reclaim, for thrashing and for
  compaction stay unmeasured: no load of the claim's reaches them. QA
  runs `cargo xtask hardware run --program <harness> delay-accounting`
  on the test laptop and records it as this measurement's second part.
  **Until a machine has run it, this measurement recommends nothing
  about the switch as measured**; the study's "leave it off" stays the
  study's. A desktop's walk -- some 350 processes,
  1,100 threads, most of them processes' -- is measured where the
  collector first runs it (03-collectorunit); the VMs' kernel threads
  stand in for it here.
