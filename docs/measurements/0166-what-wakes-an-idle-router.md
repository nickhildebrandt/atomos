# 0166 — What wakes an idle router

**Date:** 2026-12-17, and 2026-12-21
**Question:** On QEMU's virtual clock an idle machine's time leaps to its
next timer, so how far it ages in the long run's 45 minutes (Q-266) is set
by how often something wakes it: measurement 0078's router aged 61 to 1,
the router of the `behind` fixture some ten to one (measurement 0108,
which left open what wakes it). What wakes it, and what of that is the
image's own doing rather than the emulator's?
**Answer:** **Three things of the image's own, each found in the running
router and each made to stop:** `atomos-lease-names` started eight programs
every ten seconds whether or not a lease had changed (decision 0076's
poll); every one of the firewall's two dozen sets whose elements expire was
collected by the kernel once a second, its default whatever the timeout;
and KFENCE's gate timer, every tenth of a second at the sample interval
atomos sets, woke the idle processor ten times a second. Taken away one by
one in the long run on the same host, the router's own time per minute of
the host's went from 13 to 18 to 45 to 47 to one. On develop's long run as
it is -- the prober's lease a minute, the world's time servers there -- the
three alone take the router from some eight hours of its own in the 45
minutes (measurement 0108) to twenty: 72,051 s, 26.7 to one. What wakes it after that
is mostly the kernel's own housekeeping and the emulator: QEMU's main loop
took about 70 % of a host processor beside the emulated processor's 50 %,
each leap of the clock a round of its own.

---

## Input

The router of `crates/atomos-cli/data/machines/behind` in the long run of
`crates/atomos-cli/tests/qemu.rs` (then
`a_router_lives_a_day_and_a_half_on_the_virtual_clock_and_every_claim_holds`,
now `a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds`):
every disturbance but `time` and the breaking run left out. The block
`fix/stage3-l-p-r` on develop `ea0d39c0` (2026-12-17), whose long run then
also handed the prober's lease for an hour on the virtual clock, read the
machine's clock once a minute -- which keeps testd's line open -- and took
the world's time servers away while the machine lived, so that its wall
clock was not stepped back at each renewal; the same block rebased on
develop `18a03c1b6` (2026-12-21), the long run as develop has it.

## Hardware

atomos-build: an Azure `Standard_D64alds_v7`, AMD EPYC 9V45, Debian 13,
QEMU 10.0 (as measurement 0108). The router's kernel Debian 13's as the
image installs it: `6.12.122+deb13-amd64` on 2026-12-21, on 2026-12-17 the
one trixie carried then. The router on TCG on one host thread,
`-accel tcg,thread=single -icount shift=auto,sleep=off -cpu max`; the
prober on KVM.

## Method

The test as the release tier runs it, [as a QEMU test is
run](README.md#running-a-records-commands), with `ATOMOS_TIER=release`
added:

```
cargo test --locked -p atomos-cli --features qemu --test qemu -- --exact <the long run> --nocapture
```

**The pace.** The router's wall clock, read once a minute of the host's
over its console (`clock`, [testd](../boot/testd.md)), its time servers
gone so that nothing stepped it back: seconds of its own per minute of the
host's.

**Where the emulated processor is.** Sampled over the router's QMP socket,
a few times a second for minutes: `human-monitor-command` `info registers`,
its `RIP` named by the `System.map` of the Debian kernel the image installed
(its `linux-image-*-dbg` package), the address space layout's slide taken
from the halted processor's `RIP` against `pv_native_safe_halt`; for a
sample in the kernel, the task it runs for -- its `comm` and thread group
-- read from the guest's memory with the human monitor's `x`, the current
task found through the per-processor area at the `GS` base `info registers`
shows (`pcpu_hot` at `0x35200`; `comm` at 2976 and `tgid` at 2436 in the
task) -- the offsets those of that kernel's DWARF.

**What it counts.** Read from the same per-processor areas twice, with the
same `x`, a span of the router's own time apart -- measured by the
kernel's `jiffies_64` between the two readings: the local APIC timer's interrupts,
the idle loop's entries and those with the tick stopped, the `TIMER` and
`RCU` soft interrupts, high-resolution timer events, the processes
created; and the timer wheel walked bucket by bucket for the functions its
timers run. And the trace event `apic_local_deliver` over the human
monitor's `trace-event`, its log counted per second.

## Raw numbers

The long run on atomos-build, 2026-12-17, each run with the last's changes
and one more; the pace over its lived stretch:

| Run | Changed | Router's seconds per host minute | Ratio |
| --- | --- | ---: | ---: |
| 3 | -- (atomos-node's five-second round already gone) | 795 | 13 : 1 |
| 4 | the firewall's sets collected every tenth of their timeout | about 1,100 | 18 : 1 |
| 5 | `atomos-lease-names` told by Kea's file, not every ten seconds | 2,700 (33.8 h in 45 min) | 45 : 1 |
| 6 | -- (the counters below read; stopped) | about 2,600 | 43 : 1 |
| 7 | KFENCE's timer deferrable | 2,840 (35.5 h in 45 min) | 47 : 1 |
| 8 | -- (a second run of 7's) | 2,860 (35.7 h in 45 min) | 48 : 1 |

Run 5 was sampled over QMP for part of its stretch, which slowed it.

The long run as develop has it at `18a03c1b6`, with the three changes and
nothing else of the block's, on atomos-build7, 2026-12-21 (run 11; its
scenario's deadline raised to two hours for the run alone, as the fifteen
minutes of `Timeout::Scenario` end it inside the disturbance): the
router's first round over at 693.9 s of its uptime, the clock's exchange
before the second at 72,745.3 s -- 72,051 s, 20.0 hours, in the
disturbance's 45 minutes of the host's (the step 53 min 40 s with the
exchange and the round), 26.7 to one; measurement 0108's router, the same
fixture and harness without the changes, had run 28,409 s at the exchange.
Its first round held every claim; the second lost five of those 0108 names
as judged by a clock outside the machine -- both DHCP floods and three of
the writer's -- and held `time:synchronised`, `updates:units` and
`updates:writer_unreached` this time. A run before it on atomos-build2 (run
10) lost `time:synchronised` and `firewall:answers/lan` in its first round,
the latter's NTS key exchange and update receiver unanswered at the
prober's scan, which run 11's first round and run 9's held.

Where the processor was in run 4, before `atomos-lease-names` changed: the
largest share in processes started every ten seconds -- `unbound-control`,
`awk`, `sort`, `comm` and the shell around them, all of
`atomos-lease-names` -- and the kernel's time beside them in `clear_page`
and `memset` (every page given and taken back wiped, `init_on_alloc=1`,
`init_on_free=1`), in loading programs and in measuring them (IMA).

Counted in run 6, per second of the router's own time, idle:

| Count | Per second |
| --- | ---: |
| Local APIC timer interrupts | 42.8 |
| Idle entries | 21 |
| -- with the tick stopped | 20 |
| `TIMER` soft interrupts | 16.7 |
| `RCU` soft interrupts | 1.3 |
| Processes created | 0.05 |

The timer wheel in run 6: KFENCE's `toggle_allocation_gate` every 100 ms,
not deferrable -- the most of any; `clocksource_watchdog` and `kcompactd`
about twice a second, `psi_avgs_work` about four times, `dev_watchdog`.
In run 7, KFENCE deferred: 28.6 timer interrupts and 12.3 idle entries a
second of the router's.

The QEMU process of run 7, by `top` on the host: its main thread about 70 %
of a processor, the emulated processor's thread about 50 %.

## What it means

- **What the image does while idle costs its age on the virtual clock**,
  and only that: a timer the router does not need, or a program it starts
  for nothing, is a leap of the clock not taken. The three found are fixed
  in the image itself -- the lease names told when Kea writes a lease, at
  their start and at a reload of Unbound's
  ([decision 0076](../decisions/0076-lease-names-read-from-kea-s-leases.md),
  amended); the firewall's sets collected every tenth of their timeout
  ([firewall](../modules/firewall.md)); KFENCE's sample taken when the
  processor is awake anyway ([hardening](../modules/hardening.md)) -- and
  each is as true of a router on hardware, whose idle processor sleeps
  deeper for it.
- **What is left is the kernel's and the emulator's.** At 47 to 1 the
  router's own work barely moves the pace; QEMU's main loop does, a round
  for every leap. The next lever is the emulator's, not the image's.
- **A day and a half in 45 minutes is not reached on this host**: 35.5 and
  35.7 hours with every change of 2026-12-17, 20 hours on develop's harness
  with the image's three alone, where the owner's 36 hours (Q-266 as widened
  on 2026-12-20, roadmap M0.78) needs the harness's own wake-ups gone as well
  -- the prober's minute lease renewed by the machine, testd's line left
  unread -- a longer run, or a faster emulator.

## What is not measured here

How much each of the harness's own wake-ups costs on develop's long run --
the prober's minute lease, testd's line -- one by one; whether a fixed `icount` shift paces the emulator better than `auto`; what
of `clocksource_watchdog`, `kcompactd` and `psi_avgs_work` an image may
quiet without losing what they are for.
