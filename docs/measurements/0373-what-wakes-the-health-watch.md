# 0373 -- What wakes the health watch

**Date:** 2026-12-25
**Question:** How often does `atomos-node-health` (roadmap M7.16) wake an
idle machine -- the router on QEMU, as measurement 0166 measured what wakes
an idle router -- and how often where the machine has what the watch reads
on a timer: memory controllers, sensors, or both? What does reading the
memory's error counters on the sensors' minute cost? And how does that
compare with the shell loop it replaced?
**Answer:** **On the idle router on QEMU the watch woke 40 times an hour,
the watchdog's alone, and took 7.4 ms of the processor an hour;** QEMU's
machine has neither a hardware monitor nor a memory controller, so the
watch runs no timer there and wakes only to tell systemd it is alive, every
half of its three minutes. Where the machine has what the timer is for, it
wakes once a minute instead, **60 times an hour, with memory controllers,
sensors or both:** the memory's error counters are read on the sensors'
minute, so where the machine has sensors they cost no wake of their own
and some 15 ms of the processor an hour (two controllers of four modules
each: 0.37 ms a round against the sensors' 0.13 ms); where it has memory
controllers and no sensor, the minute is theirs, 20 wakes an hour above
the watchdog's 40, and 22 ms. The shell loop it replaced
woke some 240 times an hour and started 60 programs on every machine, the
same with sensors or without.

---

## Input

- **The router on QEMU:** the router of `crates/atomos-cli/data/machines/wired`
  (`acceptance::router`, the gate's router test's), built and booted by the
  measurement test
  `woken::an_idle_router_s_health_watch_is_woken_as_its_hardware_asks`
  (`crates/atomos-cli/tests/qemu/woken.rs`) on the worktree of
  hardwarewatch's fix round 1, based on develop `c533a1e053`. Its way out a
  wire nobody joins, so that nothing of the world reaches it and nothing it
  asks is answered: idle once its daemon has answered for it. 0166 measured
  the router of the `behind` fixture; the watch does the same on either, as
  what it reads is the hardware's, and QEMU's is the same for both.
- **The armed cases:** the release build of `atomos-node-health` from the
  same tree, run against four trees of the kernel's files laid over `/sys`
  -- none; two memory controllers of four modules each; two hardware
  monitors with three temperatures and their critical marks; and both --
  in the layout `crates/atomos-hardware`'s tests use (`mc<N>/ce_count`,
  `ue_count`, `mc_name`, `dimm<N>/dimm_label`, `dimm_location`,
  `dimm_ce_count`, `dimm_ue_count`; `hwmon<N>/name`, `temp<N>_input`,
  `temp<N>_crit`).
- **The shell loop:** `atomos-sensors.service`'s text as develop
  `c533a1e053` has it (`crates/atomos-modules/src/health.rs`,
  `SENSORS_WATCHED`), measured on 2026-12-24 by hardwarewatch's first step
  as its unit ran it.

## Hardware

atomos-build11 and atomos-build3: Azure `Standard_D64alds_v7`, AMD EPYC
9V45, 64 processors, Debian 13, kernel `6.12.122+deb13-cloud-amd64`; QEMU
10.0.13 on build11. The router on KVM (`-accel kvm -cpu host -smp 1`,
`q35`), 2 GiB, Debian 13's kernel as the image installs it.

## Method

**On the router: the watch's own counts, read where only the machine sees
them.** 0166 read the whole idle router's counts -- the local APIC timer's
interrupts, the idle loop's entries, the soft interrupts, the processes
created -- from its per-processor areas over QMP, twice a span of its own
time apart. The watch's 40 or 60 wakes an hour are lost among the some
150,000 timer interrupts an hour 0166 counted in the idle router, so the
same reading at either end of a span is taken of the watch's own threads,
by the test daemon inside the machine, asked on its line once it has
answered for the machine (`woken atomos-node-health.service 1800`,
docs/boot/testd.md): every thread of the unit's control group
(`cgroup.threads`), its `voluntary_ctxt_switches` -- a thread that sleeps
until it is woken switches out once, voluntarily -- and
`nonvoluntary_ctxt_switches` from `/proc/<thread>/status`, the group's
processor time (`usage_usec` of its `cpu.stat`), and the processes the whole
machine created (`processes` of `/proc/stat`) -- 0166's count of them --,
the span by `/proc/uptime`. Run [as a QEMU test is
run](README.md#running-a-records-commands):

```
cargo test --locked -p atomos-cli --features qemu --test qemu -- --ignored --exact \
    woken::an_idle_router_s_health_watch_is_woken_as_its_hardware_asks --nocapture
```

**The armed cases: the shipped program over trees of its own.** No build VM
and no QEMU machine has a hardware monitor or a memory controller of EDAC's
(the hardware of the test laptop is QA's, roadmap M7.16). The program as
the image ships it was started four times side by side, each in a user and
mount namespace of its own (`unshare -rm`) with its tree bound over `/sys`
(`mount --bind <tree> /sys`) -- what it reads of `/sys` is the hardware
monitors' class and EDAC's controllers alone, and the kernel's
announcements still reach it --, its watchdog named as its unit names it
(`WATCHDOG_USEC=180000000`), and the same counts read of its process at
either end of an hour of the host's time: `voluntary_ctxt_switches` and
`nonvoluntary_ctxt_switches`, and the processor time from
`/proc/<pid>/schedstat`.

## Raw numbers

The router on QEMU, atomos-build11, 2026-12-25, the line the test printed:

```
TESTD woken atomos-node-health.service 180000 20 0 3702 87
per hour: 40 woken, 0 switched out by the scheduler, 7404 us of processor, 174 processes created by the whole machine
```

-- 1,800.00 s of the machine's own time; 20 voluntary switches, one every
90 s, the watchdog's half; none at the scheduler's word; 3.7 ms of the
processor; 87 processes created by the whole machine, none of them the
watch's, which starts none.

The armed cases, atomos-build3, 2026-12-25, each program's process read at
either end of 1,200.02 s of the host's time (`/proc/uptime`), its trees on
a tmpfs:

| Tree | Voluntary switches | Per hour | At the scheduler's word | Processor | Per hour | A round |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| none | 13 | 39 | 0 | 0.34 ms | 1.0 ms | -- |
| two memory controllers of four modules | 20 | 60 | 3 | 7.38 ms | 22.1 ms | 0.37 ms |
| two hardware monitors, three temperatures with their marks | 20 | 60 | 0 | 2.57 ms | 7.7 ms | 0.13 ms |
| both | 20 | 60 | 2 | 7.47 ms | 22.4 ms | 0.37 ms |

-- the processor time the first field of `/proc/<pid>/schedstat`; a round
the processor time over the twenty rounds of the span. No program wrote
anything to its standard error: nothing past a limit, no count, nothing
to say.

A first hour of the same four (3,600.03 s), the trees bound over `/sys`
from the build VM's disk rather than copied onto a tmpfs, switched out 42,
208, 88 and 231 times: the files' pages, let go of by the page cache under
the other lanes' builds, were read from the disk again, and a read that
waits on a disk is a voluntary switch -- which no file of sysfs, made by
its driver as it is read, ever waits on. Its tree without files woke 42
times, 40 the watchdog's and two by kernel announcements of other devices
of the build VM, each of which the watch reads to match.

The shell loop, from hardwarewatch's first step (atomos-build13,
2026-12-24, ten minutes under `/usr/bin/time -v`, its unit's text run as
its unit ran it, the machine with neither sensors nor memory controllers):
40 voluntary switches and ten `sleep`s started -- some 240 wakes and 60
programs an hour. Its loop reads every file it globs with the shell's own
`read` and sleeps a minute by `sleep` whatever it finds, so a machine with
sensors costs it the same wakes and programs; the memory's counters it
read once a day besides, a timer's unit and a `cat` for each count.

## What it means

- **Which case a number covers.** 40 wakes an hour is a machine with
  neither sensors nor memory controllers -- every virtual machine measured
  here, QEMU's and the build VMs' -- where the watch runs no timer and
  wakes for its watchdog alone. 60 is every machine with either: a minute's
  round, the watchdog told on it, as half the watchdog's three minutes is
  longer than the minute. A driver's alarm and a kernel's announcement wake
  it besides, each once.
- **Against the shell loop**, on any machine: 40 or 60 wakes an hour
  against some 240, and no program started against 60 an hour.
- **The memory's counters on the sensors' minute** cost no wake where the
  machine has sensors -- nearly every real machine -- and a fraction of a
  millisecond of the processor a round. Where they alone arm the minute, a
  longer period of their own would save at most 20 wakes an hour against
  the watchdog's 40 and hear a rise later; the minute stays, a rise heard
  within a minute rather than within the day of the timer it replaced
  (roadmap M7.16).
- **The cost is the watch's own and small:** some 7 ms of the processor an
  hour on the idle router, 22 ms with two memory controllers on the build
  VM.

## What is not measured here

- A real machine's hardware: the armed cases stand the kernel's files in
  for it, which the program reads as it reads sysfs; a driver that notifies
  an alarm (`POLLPRI`) wakes the watch besides, once for each, and that only
  when an alarm is raised. The test laptop's capture (roadmap M7.16, stage
  3) is the first real tree.
- The whole machine's wakes with the watch against those with the shell
  loop: the two are not in one image, and the difference -- some 200 wakes
  and 60 programs an hour -- is below what 0166's counts of the whole idle
  router resolve.
