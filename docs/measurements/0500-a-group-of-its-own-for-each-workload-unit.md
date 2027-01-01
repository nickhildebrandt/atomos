# 0500 -- a group of its own for each workload unit

**Date:** 2026-12-28
**Laid:** 2026-12-31 by the block workloadweight (decision 0152 §2 and §3
as amended that day, the coordinator's ruling of 2026-12-29 on roadmap
M4.271, (A)): every unit placed in the workload says `CPUWeight=100`. The
harness this study measured with -- the weight's input
`ATOMOS_ASKED_AGAIN_WORKLOAD_CPU_WEIGHT`, the scheduler's trace, the first
form of the count at rest -- stayed on the study's branch, its staged
state kept as commit `7dfa50b4525`; [measurement
0590](0590-each-workload-unit-s-own-share-laid.md) measures the form as
the image lays it.
**Question:** `workload.slice` enables no processor controller below it, so
every task of every workload unit is scheduled in the slice's one group,
and every holder of the console's lock measurement 0484 read beside a fork
bomb was a workload unit's `systemd-executor` starved there (roadmap
M4.248). Which of systemd's own settings gives each workload unit a group
of its own, from its executor's first instruction; what does it change for
the fork bomb's asks, for the base's thread that starved beside it (roadmap
M4.266), and what does it cost a machine at rest (roadmap M4.271)?
**Answer:** **`CPUWeight=` on the workload's units; beside the fork bomb
no workload task was read at the console's lock with it, though the counts
cannot tell the two arms apart; it does not touch the other failure.**

- **The setting.** If any one unit loaded in `workload.slice` says
  `CPUWeight=` (or `StartupCPUWeight=` or `CPUQuota=`), PID 1 enables the
  processor's controller below the slice for every unit there.
  `CPUAccounting=` does not.
- **The executor's group.** PID 1 realizes the unit's group before it
  spawns the executor into it with `CLONE_INTO_CGROUP`, so the executor runs
  at its group's share from its first instruction, in systemd 257 as in 263.
  This was read in the source and seen in every weighed boot.
- **The asks.** Weighed at systemd's default, 100, in 9 boots there were
  339 asks that should hold; as is, in 8 boots, 289.
  - As is, one ask failed by 0484's holder: the fork bomb's fourth unit's
    executor held the console's lock, unrun for over 11 seconds.
  - Weighed, no workload task was read in a terminal's code. That fits the
    mechanism -- a starting unit is one group among a handful, not one of
    twenty thousand tasks in one group -- but one round of one boot as is
    showed the holder, so this count does not prove the difference.
  - The one weighed ask that failed was of the other kind (roadmap M4.266).
    The processor itself stopped for 76 seconds inside journald's write to
    the serial line: no timer ran, and the clock's watchdog read a
    76-second interval. PID 1 and the RCU thread then waited 21.7 seconds
    while runnable. Stops of the same kind came without the form and without
    any bomb.
- **The price beside a storm.** The bomb meets its bound two to five times
  later. The base waits no more for each second of it.
- **The price at rest.** On one processor, nothing countable at rest; each
  wake-up of a workload task costs one more level of the scheduler. On the
  desktop's two processors, an idle session with its two workload services
  weighed counted 9 to 14 % more of the scheduler's per-level work, and
  twenty waking groups doubled one queue update. Two hundred groups on more
  than one processor were not counted.

---

## Input and hardware

- **Machine:** the pooled machine (`data/machines/pooled/pooled.atomos.yaml`),
  one processor and 16 GiB, as measurements 0456 and 0484 boot it, under KVM
  on the build VMs (64-vCPU Azure Spot); Debian's kernel 6.12.122+deb13-amd64
  (`PREEMPT_DYNAMIC`, booted at voluntary preemption, `NO_HZ_FULL`, 250 Hz),
  systemd 257.13, the serial line the console (`console=ttyS0`) and
  journald forwarding to it, as 0484 says. The desktop machine of the
  desktop session's tests for its idle session. The build VMs give a guest
  no counter of instructions (no PMU; `perf_event_open` of instructions
  fails), so the cost is counted in the kernel's own counts, not timed.
- **The tree:** consolelock's `57910069e35` (0484's harness, committed;
  reworded since as `6695cdffd03`, the same tree) with this measurement's
  inputs staged; every boot built `57910069e35-dirty`. The harness was
  mended three times while the boots ran:
  - the scheduler's waits had counted, beside PID 1 and the RCU thread,
    the tasks those two switch with;
  - each second's reading of the workload's controllers was added;
  - the trace's buffer went from 8 to 64 MiB;
  and between the two boots at rest, the kernel's own scheduler counts
  were switched on (`kernel.sched_schedstats`).
  The boots that ran before a mend are read only for what they read right:
  PID 1's and the RCU thread's own waits. The boots of the fork bomb as is
  are b1 to b7 and b10, and with the weight w1 to w9. The controllers were
  read each second in w7 to w9 and b10. The boots that lost no trace event
  are b2, b10, w8, w9 and both boots of every other attack.
- **The form, laid by the measurement alone:** where
  `ATOMOS_ASKED_AGAIN_WORKLOAD_CPU_WEIGHT` names a weight, a drop-in under
  `/run/systemd/system` gives `CPUWeight=` that weight to every unit the
  rounds start in the workload -- the attacks' (`atomos-attack-.service.d`,
  systemd's drop-in by a name's prefix), the spinning processes', the
  claims' stand-in -- and to every service the manager then holds in
  `workload.slice` (none on the pooled machine), then a reload: what the
  image would say on every unit it places there. Weighed at systemd's
  default, 100: equal shares. An input of the measurement, not a change of
  any image. **In the weighed boots' broken steps the weight went into the
  base too:** the fork bomb's breaker (`placed_in_the_base_held`) lays
  `Slice=base-agent.slice` over the same prefix, `atomos-attack-`, so the
  bomb's units ran in `base-agent.slice` with `CPUWeight=100`, which
  enables the controller below that slice for those steps. The weighed and
  the unweighed broken steps are therefore not compared below; the asks
  that should hold, whose units ran in the workload, are. The harness now
  sets the weight aside for a broken step and lays it again after the mend.

## Command lines

```text
vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot \
  --exact --ignored --nocapture
ATOMOS_ASKED_AGAIN_WORKLOAD_CPU_WEIGHT=100 vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot \
  --exact --ignored --nocapture
vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  pools::every_other_attack_s_claim_holds_asked_again_after_its_mend_four_times_in_one_boot \
  --exact --ignored --nocapture
ATOMOS_ASKED_AGAIN_WORKLOAD_CPU_WEIGHT=100 vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  pools::every_other_attack_s_claim_holds_asked_again_after_its_mend_four_times_in_one_boot \
  --exact --ignored --nocapture
vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  pools::the_scheduler_s_work_at_rest_is_counted_with_and_without_a_group_for_each_workload_unit \
  --exact --ignored --nocapture
vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test qemu -- \
  desktop_session::the_idle_session_s_scheduler_work_is_counted_with_and_without_a_group_for_each_workload_unit \
  --exact --ignored --nocapture
```

The rounds are 0456's and 0484's (`acceptance::pooled::attacks_asked_again_measured`):
twenty rounds in one boot, each the claim asked, broken and asked again,
rounds 0 to 9 quiet and 10 to 19 beside four processes spinning in the
workload, with 0484's readings of the terminal's waiters and holder.
Added here:

- **The form's start, read in the guest.** With the weight laid, one unit
  is started in the workload, PID 1's log at debug for it alone: its program
  reads its own group's `cpu.weight` and the workload's
  `cgroup.subtree_control` as its first words, and the manager says how it
  spawned the executor.
- **The scheduler, traced.** The kernel's `sched_wakeup` and `sched_switch`
  events, filtered in the kernel to PID 1 and the RCU thread
  (`rcu_preempt`), for the whole boot; each step says, for each of the two,
  how often it waited for a processor -- from its wake-up, or from being
  switched away from still runnable, to being switched to -- the longest
  wait and when it ended, and every wait together, and the events the trace
  lost.
- **The workload's controllers, each second** while the claim runs, read by
  the sampler's own words (no program, no subshell), as counts of each set.
- **The kernel's RCU stalls and soft lockups** of each step.
- **The cost at rest** (`acceptance::pooled::rest_counted`): for sixty
  seconds each, twice over, without and with the weight -- nothing started,
  one unit sleeping in the workload, twenty and (on the pooled machine) two
  hundred units each waking once a second (bash's `read -t 1` on a FIFO
  nobody writes) -- the context switches (`/proc/stat`), the local timer's
  interrupts, `schedule()` and `try_to_wake_up()` (`/proc/schedstat`, with
  `kernel.sched_schedstats` set), and the calls of the fair scheduler's
  functions that run once for each level of groups a task's wake-up, sleep
  or tick passes through (`__update_load_avg_se`, `__update_load_avg_cfs_rq`,
  `update_curr`, `enqueue_entity`, `dequeue_entity`) or once a task
  (`enqueue_task_fair`, `dequeue_task_fair`, `pick_next_task_fair`,
  `task_tick_fair`), each counted by the function tracer filtered to those
  functions alone, its lost events said (none). The kernel lacks the
  function profiler (`CONFIG_FUNCTION_PROFILER` unset), so the tracer's
  lines are counted.

## The form, read in systemd's source

Read at the tags `v257.13` (the images' systemd) and `v263` (the recipe of
roadmap M24.78), of `src/core/cgroup.c`, `src/core/execute.c`,
`src/core/service.c`, `src/core/unit.c`, `src/basic/cgroup-util.c`,
`src/basic/process-util.c` and `man/systemd.resource-control.xml`.

- **What enables the controller below a slice.** A unit asks for the
  processor's controller when it says `CPUWeight=`, `StartupCPUWeight=` or
  `CPUQuota=` (`unit_get_cgroup_mask()`: v257.13 `cgroup.c` 2413 to 2416,
  where `CPUShares=` of the first hierarchy is also taken; v263 1748 to
  1750). A slice enables in its own `cgroup.subtree_control` every
  controller any unit it holds asks for (`unit_get_members_mask()`, over
  every unit *loaded* in the slice, running or not, and
  `unit_get_enable_mask()`), and enables it in each slice above first
  (`unit_realize_cgroup_now_enable()`, v257.13 3231, v263 2471). The
  manual says it so: "controllers will be automatically enabled for all
  parent units and for any sibling units starting with the lowest level at
  which a controller is enabled. Units for which a controller is enabled may
  be subject to resource control even if they do not have any explicit
  configuration." So one unit of the workload that says `CPUWeight=` puts
  every unit of the workload in a group weighed of its own; a unit that
  says none is given systemd's default, 100 (v263 `cgroup.c` 1531 to
  1535: `CGROUP_WEIGHT_DEFAULT` written where a unit says no weight).
- **What does not.** `CPUAccounting=` asks for nothing on the unified
  hierarchy from Linux 4.15 on (`get_cpu_accounting_mask()`, v257.13
  `cgroup-util.c` 2287 to 2335: `cpu.stat`'s usage is there without the
  controller); v263 takes it as deprecated and reads it nowhere. The weight
  `workload.slice` says itself (`CPUWeight=100`, decision 0152 §3) asks for
  the controller in its *parent's* `subtree_control`, which is why the base
  is ahead of the workload, and nothing below it. `DisableControllers=` is
  the only setting that takes one away.
- **The executor's first instruction.** A service's start realizes its
  group before anything is spawned (`service_spawn_internal()` ->
  `unit_prepare_exec()` -> `unit_realize_cgroup()`: v257.13 `service.c`
  1742, `unit.c` 5914 to 5929; v263 `service.c` 2156, `unit.c` 6300): the
  slices above are enabled first, then the unit's own group is made and its
  `cpu.weight` written. Then `exec_spawn()` spawns `systemd-executor` with
  the group's path (v257.13 `execute.c` 536 to 561, v263 623 to 645) through
  `posix_spawn_wrapper()`, which hands the group to glibc's
  `posix_spawnattr_setcgroup_np()` and `POSIX_SPAWN_SETCGROUP`, that is
  `clone3()` with `CLONE_INTO_CGROUP` (v257.13 `process-util.c` 2062 to
  2150; glibc 2.39 and later, Debian 13's is 2.41); the manager says so at
  debug level: "Forked ... (via CLONE_INTO_CGROUP)". So the executor runs
  in the unit's group, with the controller and its weight, from its first
  instruction, in 257 as in 263; 263 differs only in spawning a running
  service's control commands into a subgroup of its own
  (`exec_params_needs_control_subcgroup()`), which is no less the unit's.
- **When it is taken away again.** The members' mask counts only loaded
  units: a transient unit started with `--collect` leaves it as it stops,
  and once no loaded unit of the slice asks for the controller, systemd
  disables it again, leaves first (`unit_realize_cgroup_now_disable()`).
  Enabling or disabling a controller over a populated subtree moves every
  task below it to its new group with the threadgroup lock held for
  writing, which keeps every fork, exit and `exec` of the machine waiting
  meanwhile (Linux 6.12 `kernel/cgroup/cgroup.c`, `cgroup_update_dfl_csses()`
  3035 to 3072): a cost as large as the tasks below, which a workload at its
  bound of 20,332 makes large. A form that turns the controller on and off
  with its units carries that cost into a storm.
- **Where atomos already enables it.** A service whose configuration says
  `limits.cpu` is written `CPUQuota=` (`crates/atomos-modules/src/systemd/mod.rs`,
  `limited()`), which enables the controller below its slice: a machine
  with one such service in the workload has every workload unit in a group
  of its own today, and one without has none -- the layout of decision 0152
  as it is depends on a field of one service. k3s's kubelet, through
  systemd's driver (decision 0148), writes its pods' slices' weights
  below `workload.slice`, which would enable it there too wherever k3s runs
  -- the kubelet's design, not read on an atomos machine here.

## Results

### The form, read in the guest

In every weighed boot (nine of the fork bomb's, one of every other
attack's), the unit started in the workload read, as its program's first
words, its own group `/workload.slice/atomos-spin-weighed.service` with
`cpu.weight` 100 and `cpu memory pids` enabled below the workload's slice,
and PID 1 said "Forked /usr/bin/bash as ... (via CLONE_INTO_CGROUP)". The
pooled machine's workload holds no unit at rest. The desktop machine's
workload holds two: `atomos-realtime.service` and `atomos-desktop.service`.
The session's processes are in `user.slice` (decision 0152). So, on these
machines, the controller is on exactly while a weighed unit is loaded. In
the three weighed boots that read it each second (5,554 readings while a
claim ran), it was on in 5,454; 76 steps had one reading without it, 12
had two, 60 none (the readings are counted, not ordered, so when in the
step is not read). After a quiet step it was off (the attack's units
collected); in the rounds beside the spinners it stayed on until their
units were stopped at the end of the ask again.

### The asks, as is and with the form

| Boots | Asked: held | Asked again: held | Broken: failed | Asks that should hold with PID 1 or journald at the console's lock | A workload task read in a terminal's code |
| --- | --- | --- | --- | --- | --- |
| as is, 8 (one lost to the VM's eviction after 13 steps) | 144 of 145 | 144 of 144 | 144 of 144 | 4 | in 2 asks (4 readings, 5 tasks) |
| `CPUWeight=100`, 9 (one lost to the VM's eviction after 28 steps) | 169 of 170 | 169 of 169 | 169 of 169 | 11 | never |

Counts are by step and include the two lost boots' steps. The weighed broken
steps, whose bomb ran in the base with the weight (above), had PID 1 or
journald at the lock in 4 more.

**What the counts can tell.** As is, a workload task was read at the lock
in one round of one boot (both its asks); weighed, in none. Were the rate
as is one such round in 289 asks, 339 asks without one would come by chance
about a third of the time: the counts do not tell the two arms apart.
What separates them is the mechanism: weighed, the starting unit is a
group of its own beside a handful, not one of up to 20,332 tasks in one
group. The as-is side has 289 asks of the brief's 300 here; 0484's 425 as
is, the same rounds, add to it.

**As is, the one ask that failed was 0484's.** It was atomos-build7, round
15, asked beside the spinning processes: "the base could not start a process
26 seconds into the attack". The holder was `atomos-attack-4.service`'s
executor (`16`), runnable in the terminal's last close (`tty_buffer_flush` ←
`tty_release`). It was read three times, at 7, 12 and 18 seconds, and its
times on and waiting for a processor did not change (82.6 ms and 1,505 ms).
Meanwhile PID 1, journald and the base's `atomos-layers-spawn` executor each
waited in `tty_open`. The ask again of that round, which held, read
`atomos-layers-upper`'s executor runnable in the same close and
`atomos-attack-1`'s waiting in `tty_open`.

**Weighed, no workload task was read there.** In the 11 asks that should
hold where PID 1 or journald waited, the reading caught no task in a
terminal's code: the lock was free again by then. In 3 of the 4 broken
steps it caught the base's own, PID 1 and journald writing to the console.
The attacks were two to five times longer (below), and so was the time
the base's units spent beside them.

**Weighed, the one ask that failed was M4.266's.** It was atomos-build18,
round 7, asked, quiet: "the base could not start a process 119 seconds into
the attack". The serial line names the cause:

- **The processor stopped for 76 seconds.** Journald wrote a forwarded line
  to the console (`writev` → `n_tty_write` → `uart_write`, at
  `_raw_spin_unlock_irqrestore`). After it, the next line on the serial line
  is 76 seconds later: "watchdog: BUG: soft lockup - CPU#0 stuck for 73s!
  [systemd-journal:207]", the first report of the lockup, not its twentieth
  second. Then "clocksource: Long readout interval, skipping watchdog check:
  cs_nsec: 76252450483". The clock's watchdog, a timer of half a second,
  did not run for 76 seconds. No timer interrupt was taken, so no scheduler
  could act. Either the guest kept interrupts off for 76 seconds, or the
  host did not run its processor, inside a write to the emulated serial port.
- **Then the base waited 21.7 seconds.** The scheduler's trace then shows
  PID 1 and the RCU thread each runnable and unrun for 21.6 and 21.7 seconds
  (ending at 1,127.4 and 1,127.6 s), beside the fork bomb.

Which of the two stopped the processor is not in the reading.

The same stops come without the form and without a fork bomb. In the as-is
boot of every other attack (atomos-build18), during `exhaustion:disk_fill`,
the kernel said "rcu_preempt kthread timer wakeup didn't happen for 9262
jiffies! ... Possible timer handling issue on cpu=0" and later stalled
again. Then the guest started anew and the step's connection was lost after
69 steps, each as it should be; its clock's watchdog read intervals of 3.6
and, just before the reset, 115 seconds. Both stops of this study ran on
the same build VM, atomos-build18. In 0484's as-is boot that reset, the
readout interval was 72 seconds.

The RCU thread's 21 seconds in 0484 match this second part: "All QSes seen",
the processor passing quiescent states while the thread stayed runnable.
The 21 seconds is the stall report's threshold (`5252 jiffies` at 250 Hz),
so it is "at least".

### The fork bomb's time to its bound, and the base's waits

| Asks | As is: the bound met, median (90th percentile) | Weighed | The claim's shell waiting for a processor, per second of the attack, median: as is / weighed | Its group's tasks, the same |
| --- | --- | --- | --- | --- |
| quiet, asked | 9 s (44) | 22 s (48) | 14.9 / 14.9 ms | 205 / 206 ms |
| quiet, asked again | 11.5 s (45) | 21 s (62) | | |
| beside the spinners, asked | 9 s (34) | 42 s (91) | 15.7 / 14.7 ms | 201 / 207 ms |
| beside the spinners, asked again | 14 s (59) | 44 s (106) | | |

The per-second columns join asked and asked again, of every boot.

**Why later, not read.** Beside the spinners the weights alone would
make it so: as is, the four spinning processes were 4 of up to 20,332
tasks in one group, and the bomb had nearly the whole workload's share;
weighed, they are four groups beside the attack's four, and the bomb would
have about half. But quiet, with no sibling busy, the bomb also met its
bound 2.4 times later, half the slowing beside the spinners; its rate of
forks across four groups was not measured, so neither slowing's cause is
read.

**The base was not given less.** For each second of the attack, the base's
claim shell and its group waited for a processor as long as before. The
base's exposure lasts as long as the attack takes to meet its bound. The
longest seen was 206 seconds; the claim's timeout is 360.

**PID 1 and the RCU thread.** In the asks that should hold, the longest
wait for a processor per step had a median of 14 ms as is and 15 ms
weighed, and a 90th percentile of 140 ms and 165 ms. Over a second: as is
PID 1 3 of 289 steps, the RCU thread none; weighed PID 1 8 of 339, the RCU
thread 2. Over five seconds: as is none; weighed the one failed ask above.

In 49 steps of the boots before them, the trace's 8 MiB filled with the switches
PID 1 made with the bomb's tasks, which the filter lets through. Those
steps' waits cover the trace's later part only. The later boots traced
into 64 MiB.

### Every other attack

| Boots | Asked: held | Asked again: held | Broken: failed |
| --- | --- | --- | --- |
| as is, 1 (lost after 69 steps, above) | 23 of 23 | 23 of 23 | 23 of 23 |
| `CPUWeight=100`, 1 | 24 of 24 | 24 of 24 | 24 of 24 |

### The cost at rest

On the pooled machine (one processor), per second, the mean of two
sixty-second counts in each of two boots:

| Units in the workload | Form | Switches | `schedule()` | Wake-ups | Timer interrupts | `__update_load_avg_se` | `update_curr` | `enqueue_entity` | `dequeue_entity` | `enqueue_task_fair` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| none | without | 56 | 57 | 32 | 31 | 134 | 119 | 32 | 41 | 31 |
| none | with | 55 | 50 | 29 | 28 | 135 | 121 | 32 | 41 | 31 |
| 1 sleeping | without | 58 | 59 | 34 | 31 | 145 | 129 | 35 | 45 | 33 |
| 1 sleeping | with | 57 | 55 | 32 | 31 | 142 | 127 | 34 | 44 | 32 |
| 20 waking each second | without | 108 | 107 | 59 | 75 | 288 | 228 | 79 | 92 | 59 |
| 20 waking each second | with | 110 | 110 | 60 | 78 | 349 | 266 | 101 | 113 | 59 |
| 200 waking each second | without | 389 | 385 | 261 | 199 | 1,544 | 1,305 | 345 | 458 | 263 |
| 200 waking each second | with | 365 | 344 | 251 | 174 | 2,331 | 1,720 | 525 | 646 | 255 |

`schedule()` and the wake-ups come from the second boot alone: the first ran
before the kernel's counting (`kernel.sched_schedstats`) was set.
`__update_load_avg_cfs_rq` counted as `__update_load_avg_se` to within 1.
No trace lost an event.

- **At rest, nothing countable.** With no unit, or with one sleeping, every
  count with the form lies within the spread of the same count without it.
  The spread was up to 30 % between two counts of the same case and form.
- **A wake-up costs one level more.** Each wake-up of a workload task costs
  one `enqueue_entity` and one `dequeue_entity` more, the queue of its unit's
  group: 22 and 21 per second more for 20 wake-ups a second, 180 and 188 for
  200. It also costs about four more updates of an average's load: 61 for
  20, 787 for 200, that is +21 % and +51 % of the machine's whole.
- **The tasks' and the switches' counts do not change.** The task-level
  functions and the switches are the same, within the spread.
- **Many groups add no cost of their own here.** The blocked groups' periodic
  update did not run on one processor (`sched_balance_update_blocked_averages`
  counted 0). With two hundred groups, each unit's own wake-ups paid one
  level, and nothing else grew with the groups.

On the desktop machine's idle session (two processors), the mean of two
sixty-second counts in one boot, per second. Its workload holds
`atomos-realtime.service` and `atomos-desktop.service`. "with" laid the
weight over the counted units alone, so with none started the controller
stayed off and that row is the session as is, measured twice; from one
unit on, the controller was on, and the two services were groups of their
own as the form would make them:

| Units in the workload | Form | Controller below the workload | Switches | `__update_load_avg_se` | `__update_load_avg_cfs_rq` | `update_curr` | `enqueue_entity` | `sched_balance_update_blocked_averages` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| none | without | off | 69 | 156 | 321 | 97 | 43 | 60 |
| none | "with" | off | 66 | 144 | 282 | 91 | 40 | 55 |
| 1 sleeping | without | off | 72 | 156 | 337 | 98 | 46 | 59 |
| 1 sleeping | with | on | 74 | 170 | 384 | 109 | 51 | 61 |
| 20 waking each second | without | off | 125 | 353 | 674 | 195 | 93 | 98 |
| 20 waking each second | with | on | 126 | 440 | 1,396 | 244 | 117 | 104 |

- **The idle session with its services weighed** (one sleeping unit,
  controller on, against off) counted more of the scheduler's per-level
  work in both rounds, each count above each count without: `enqueue_entity`
  52.0 and 50.3 against 45.6 and 45.8 (+12 %), `__update_load_avg_cfs_rq`
  377 and 391 against 331 and 344 (+14 %), `update_curr` +11 %,
  `__update_load_avg_se` +9 %; the two counts of one case differ by 4 % or
  less. The switches did not change.
- **Twenty waking groups** doubled `__update_load_avg_cfs_rq`: on two
  processors each queue's load is updated across the groups on both. The
  blocked groups' update itself rose with the wake-ups, as much without the
  form (60 to 98) as with it (55 to 104).
- Two hundred groups were not counted on more than one processor. The
  harness's "with" now also weighs the services the workload holds, so
  that a count with none started is the form's; that form was not run.

## Conclusion

**The form.** The setting is `CPUWeight=` on the workload's units. One
loaded unit that says it gives every unit of the workload a group of its
own, and each unit's executor runs in it from its first instruction, in
systemd 257 as in 263.

**What it changes beside a storm.** As is, the one ask that failed in 289
was held by a workload executor unrun beside the bomb, as 0484 read.
Weighed, in 339 asks, no workload task was read at the console's code. The
counts alone do not prove the difference -- the as-is holder showed in one
round of one boot -- but the mechanism does not depend on them: weighed, a
starting unit is no longer one of twenty thousand tasks in a group, but a
group among a handful, from its first instruction. It does not help where
the lock's holder is one of the storm's own tasks, which share its unit's
group (the kind M4.222 names).

**What it does not end.** The base was still kept from starting a process
once in 339 asks. The processor had stopped for 76 seconds inside a write
to the emulated serial line, and PID 1 and the RCU thread were then unrun
for 21.7 seconds. Stops of the same kind came without the form and
without a bomb, both of this study's on one build VM. That is M4.266, and
the form neither causes nor mends it.

**What it costs.** Beside a storm, the bomb takes two to five times longer
to its bound; the base waits no more per second of it. On one processor at
rest, nothing countable, and one level more of the fair scheduler's work per
wake-up of a workload task. On two processors, an idle desktop session
with its two workload services weighed counted 9 to 14 % more of that
per-level work, and twenty waking groups doubled one queue update.

**Not measured here.** Time itself: the build VMs give no counter of
instructions, and their clocks vary by load. A systemd from v261 on.
Machines of more than two processors, and two hundred groups on more than
one. Which of the guest or the host stopped the processor.
