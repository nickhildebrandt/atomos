# 0590 -- each workload unit's own share of the processors, laid

**Date:** 2026-12-31 to 2027-01-01
**Question:** With every unit atomos places in the workload saying
`CPUWeight=100` beside its slice (decision 0152 §2 as amended 2026-12-31,
the form (A) of [measurement 0500](0500-a-group-of-its-own-for-each-workload-unit.md)),
does `exhaustion:fork_bomb` hold when it is asked again after its mend, on a
quiet and on a loaded host; is the console's lock, which a workload unit's
task held runnable and unrun in measurement 0484, still held so where the
holder is forced to be there; what does the form cost an idle desktop; and
which lock did the hung task of the project image's attack (the
coordinator's finding coord-10) wait for?
**Answer:** **The form holds where it was meant to.** Forced, a workload
unit's `bash` holding the console's write lock runnable and unrun made the
base's starts wait up to 19.7 s in 11 of 180 starts unweighed and in none
of 180 weighed (longest 0.33 s), in either order of the arms; asked again,
`exhaustion:fork_bomb` held 240 of 240 times, 120 on a quiet and 120 on a
loaded host, and failed broken 120 of 120, with no red left to name. On an
idle desktop it costs 6.8 % more of the scheduler's per-level work, 9.3 %
with a sleeping workload unit, in a busy time of a permille or less either
way -- far below 1 %. **What it does not end:** coord-10's hung task
waited for a mapped file's `i_mmap_rwsem` in `dup_mmap()` -- neither the
fork's own address space nor the control groups' lock -- which every
program of either layer shares through the C library; the claim's own
shell, outside the workload, waited there in 22 of the 360 asks, among the
longest, all of which held -- accepted as measured (coord-10). No wait at
the terminals' `tty_mutex` was read here.

## Input and hardware

- **The tree:** the block workloadweight on develop `2e09ef8e6bc`, the
  form laid by the image itself: `Layer::placement` says `Slice=` and, in
  the workload, `CPUWeight=100`; `systemd::placed` writes it into every
  service the unit builder writes, every confined daemon and every placed
  package service; the claims' stand-in, attacks and probes in the
  workload are started with the same properties.
- **The machines:** QEMU guests on the build VMs (Azure, 64 cores each,
  KVM nested), Debian's 6.12 kernel of the image, systemd 257.13.
  - The pooled machine at the shape `ATTACKED`: one processor, 16 GiB.
  - The desktop machine (`a_desktop_machine`): two processors, its
    person's session at rest, nobody at the seat.
- **The harness:** `acceptance::pooled::asked_again` (forkbombbase's and
  measurement 0484's), with its reading of the console's lock now taken
  wherever PID 1 or journald waits in a terminal's open, at the console's
  own lock (`tty_lock`) or at the terminals' `tty_mutex` (`tty_open`), and
  shared with the forced sighting (`TERMINAL_READINGS`).
- **The unweighed arm** of the forced sighting and of the count at rest is
  the breaker of `layers:workload_units_weighed`: a drop-in
  `/run/systemd/system/service.d/zz-measured-unweighed.conf` saying
  `CPUWeight=` empty, read after each unit's own, and a reload. Every
  count says the workload's `cgroup.subtree_control` beside it: `memory
  pids` unweighed, `cpu memory pids` weighed, in every reading.

## Command lines

All through `vm-qemu.sh <tree> -- -p atomos-cli --features qemu --test
qemu -- --ignored <test> --nocapture`:

| Run | Test | Host | VM |
| --- | --- | --- | --- |
| forced1 | `pools::the_console_s_holder_beside_a_fork_bomb_is_forced_with_and_without_each_workload_unit_s_share`, without the spinning unit | quiet | atomos-build10 |
| forced2 | the same, with 512 spinning processes, read after each start | quiet | atomos-build18 |
| forced3 | the same, read while each start waits | quiet | atomos-build17 |
| forced4 | the same, the arms in the order ABBA, each start's exit status said | quiet | atomos-build18 |
| rest1 | `desktop_session::the_idle_session_s_processor_time_is_counted_with_and_without_each_workload_unit_s_share`, `without` first in both rounds | quiet | atomos-build16 |
| rest2 | the same, `without` first in the first round, `with` first in the second | quiet | atomos-build7 |
| rest3 | the same as rest2, each count held to its form | quiet | atomos-build15 |
| quiet1, quiet2, quiet3 | `pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot` | quiet | atomos-build17, 15, 18 |
| loaded1, loaded2, loaded3 | the same | loaded | atomos-build7, 10, 16 |

The loaded host is `ATOMOS_ASKED_AGAIN_HOST_LOAD=16`: sixteen threads
spinning on the VM beside the guest for the whole boot, measurement 0520's
l4 load, whose steal matched the failing runs'. The hung task's lock was
resolved with Debian's `linux-image-6.12.122+deb13-amd64-dbg`, downloaded
and unpacked in a scratch directory on atomos-build21, never installed
(`addr2line -i` and `objdump` at `copy_process+0x16e1`).

## Results

### The console's holder, forced

A bounded unit of the workload (`TasksMax=4`) opens `/dev/console`,
writes a line and closes it without end; beside it the fork bomb's four
units fill the workload's 20,332 tasks. The base starts `true` in
`base-agent.slice` two seconds after its last start ended, thirty starts
an arm, the arms in turn unweighed, weighed, unweighed, weighed in forced1
to forced3, and unweighed, weighed, weighed, unweighed in forced4, each
form as often first as last. A start
still waiting after a second is read while it waits: PID 1's and
journald's stacks and every task in a terminal's code, its group and its
`schedstat` (time run, time waited runnable, slices).

| Run | Arm | Starts | Past 1 s | Longest | Median |
| --- | --- | --- | --- | --- | --- |
| forced1 | unweighed | 60 | 1 (3.87 s) | 3.87 s | 0.05 s |
| forced1 | weighed | 60 | 0 | 0.42 s | 0.04 s |
| forced2 | unweighed | 60 | 5 (1.17, 1.88, 3.74, 4.81, 17.73 s) | 17.73 s | 0.06 s |
| forced2 | weighed | 60 | 0 | 0.23 s | 0.06 s |
| forced3 | unweighed | 60 | 3 (4.03, 9.74, 19.73 s) | 19.73 s | 0.05 s |
| forced3 | weighed | 60 | 0 | 0.33 s | 0.04 s |
| forced4 | unweighed | 60 | 3 (3.50, 4.46, 4.80 s) | 4.80 s | 0.05 s |
| forced4 | weighed | 60 | 0 | 0.14 s | 0.05 s |

- **forced1, without spinning processes,** forced almost nothing: at the
  bomb's bound its tasks mostly wait for a fork, and the console's unit is
  given a processor soon in either form.
- **forced2 to forced4, with 512 processes spinning in a unit of the
  workload beside it,** forced the wait: 11 of 180 unweighed starts took
  over a second, none of 180 weighed (one-sided Fisher's exact test, p <
  0.001). forced2 and forced3 ran one order of the arms, and every slow
  start of theirs fell in the second unweighed arm, after the first
  weighed, once the serial line was backlogged (1.75 and 1.6 MB sent by
  then) -- an order that set the backlog against one form (the review of
  this block). forced4 runs each form as often first as last: one slow
  start fell in its first arm, the line 0.4 MB behind, two in its last,
  and its two weighed arms between them had none, the longest 0.14 s --
  the wait goes with the form, not with the order. Alone, forced4's 3 of
  60 against 0 of 60 is no proof (p = 0.12). Every start of forced4 said
  its exit status, and each was 0: no start was refused or failed and so
  counted fast; forced1 to forced3 did not read it.
- **The holder, read while the start waited (forced3):** at the 19.73 s
  and the 9.74 s start, PID 1 and journald slept in `file_tty_write` --
  waiting for the console's write lock -- while the console unit's `bash`
  (`/workload.slice/atomos-forced-console.service`) held it, `R` in
  `n_tty_write`: 2.45 s waited runnable over 43 slices at the first
  reading, 24.85 s over 47 at the second, 21 s later -- 22.4 s of waiting
  for 0.76 ms run. That is 0484's holder forced: a workload task given the
  lock and then no processor among the workload's twenty thousand. At the
  4.03 s start the holder was journald itself, `R` in `n_tty_write`, with
  no workload task in a terminal's code: the base's own writer draining
  the line, 1.9 MB sent by then, which no share of the workload's reaches.
  No slow start of forced3 or forced4 was read waiting at `tty_open`,
  though the console's unit opens `/dev/console`, and so takes the
  terminals' `tty_mutex`, for every line it writes.
- **forced4's readings:** at the 3.50 s and the 4.80 s start the same
  holder, the console unit's `bash` `R` in `n_tty_write`, PID 1 and
  journald asleep behind it in `file_tty_write`. At the 4.46 s start PID 1
  waited elsewhere: in `cgroup_mkdir` at `cgroup_kn_lock_live`, for the
  one lock all changes of the control groups take (`cgroup_mutex`), while
  journald was `R` in `n_tty_write`; who held `cgroup_mutex` was not read.
- forced2's readings were taken only after each start had ended, at two
  seconds or more; they named the same `bash` runnable in `file_tty_write`
  (78.3 s waited over 51 slices) and journald behind it, and at the 3.74 s
  start no task in a terminal's code. forced3 reads within the wait.

The same holder came unforced, on a tree without the form: releasereds'
reading of row 7c920d21c0
(`atomos-releasereds-cons-qemu-20261231T224443-996866`, build18, cut 7
with `consoles_held`) named the fourth attack unit's `systemd-executor`,
`R` in `tty_buffer_flush` <- `tty_port_close_start` <- `tty_release`,
660.7 ms runnable in 4 slices, while PID 1, journald and the base's start
waited at `tty_open+0x245` (`tty_lock_interruptible`). That is measurement
0484's holder: a task of a workload unit, runnable in the workload's one
group among twenty thousand. Cut 7's q7 sighting waited at
`tty_open+0x195`, the terminals' one `tty_mutex`. Its holders are a
console's first open and last close, and every open of `/dev/console`:
under it `tty_lookup_driver()` asks `console_device()`, which takes the
console's lock and, releasing it, prints the kernel's waiting messages to
the serial line (Linux 6.12, `tty_io.c` and `printk.c`) -- PID 1's and
journald's own opens among them, while the bomb's refused forks write such
messages. No holder was read there. The form reaches that wait where its
holder is a workload task waiting for its turn; where it is the base's own
open printing the kernel's backlog, it does not, and nothing here tells
which held it.

### The fork bomb asked again

Each boot asks `exhaustion:fork_bomb` twenty rounds: first, broken by its
breaker, again after its mend -- forkbombbase's harness as measurement 0520
left it, the image's own claim with every attack unit started at
`--property=Slice=workload.slice --property=CPUWeight=100`.

| Host | Boots | Holding asks held | Broken asks failed | Wall, median | 90th | Longest | Past 120 s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| quiet | 3 | 120 of 120 | 60 of 60 | 37.7 s | 105.0 s | 161.9 s | 6 |
| loaded | 3 | 120 of 120 | 60 of 60 | 34.5 s | 86.8 s | 208.1 s | 7 |

No ask that should hold failed, and so no red is left to name by its
stacks; every broken ask failed. The kernel reported no task blocked, no
RCU stall and no soft lockup in any boot. In four asks, one of loaded1's
and three of loaded2's, PID 1 or journald was sampled waiting in a
terminal's open; each time the reading that followed found no task left in
a terminal's code, and each of those asks held. With the unweighed rates
measured before -- 1 of 425 and 1 of 360 asks (0484), 1 of 40 on a quiet
host (0520) -- 240 asks without a failure are what the form predicts but
do not by themselves tell the two forms apart (an unweighed rate of 1 in
400 leaves none in 240 with a probability of 0.55); the forced sighting
above does, and 0500's 338 of 339 weighed asks join these: 578 of 579.

### What the form costs an idle desktop

The desktop's session at rest holds three services in the workload
(`atomos-desktop.service`, `atomos-realtime.service`,
`atomos-session-places-ada.service`), each saying `CPUWeight=100`, so the
controller is on below the workload with no unit of the count's started --
measurement 0500's `with` arm corrected. Each count: 60 s of the
processor's time untraced (`/proc/stat`), then 60 s of the scheduler's
work traced; each run counts every level and form twice, rest1 `without`
first both times, rest2 and rest3 `without` first and then `with` first.
rest3 ran the harness as the review of this block left it: a unit started
and ended in the workload after the count's own has systemd realise the
slice again, and a count goes on only where the controllers below the
workload are its form's. Six counts a cell, rest1's, rest2's and rest3's
in turn:

| Units | Form | Busy, of the processors' time | Wake-ups | Per-level calls | `enqueue_entity` per `enqueue_task_fair` |
| --- | --- | --- | --- | --- | --- |
| 0 | without | 0.1, 0.0, 0.1 (\*), 0.1, 0.0 % | 2,202; 2,357; 2,270 (\*); 2,251; 2,182 | 50,069; 54,598; 53,620 (\*); 51,811; 50,181 | 1.45; 1.43; 1.43 (\*); 1.45; 1.46 |
| 0 | with | 0.0, 0.0, 0.1, 0.0, 0.0, 0.1 % | 2,172; 2,254; 2,275; 2,307; 2,269; 2,279 | 53,020; 55,973; 56,709; 55,002; 54,595; 58,428 | 1.58; 1.56; 1.55; 1.56; 1.56; 1.55 |
| 1 sleeping | without | 0.0, 0.1, 0.0, 0.0, 0.0, 0.0 % | 2,196; 2,257; 2,248; 2,265; 2,260; 2,260 | 50,610; 53,411; 52,849; 51,386; 51,010; 53,076 | 1.44; 1.43; 1.43; 1.45; 1.45; 1.45 |
| 1 sleeping | with | 0.0, 0.1, 0.0, 0.0, 0.1, 0.0 % | 2,253; 2,224; 2,274; 2,251; 2,254; 2,297 | 58,282; 55,762; 56,846; 55,301; 56,524; 58,716 | 1.56; 1.57; 1.55; 1.57; 1.56; 1.56 |
| 20 waking | without | 0.1, 0.1, 0.1, 0.2, 0.2, 0.1 % | 3,921; 3,842; 3,838; 3,905; 3,838; 3,827 | 102,315; 103,757; 101,920; 106,338; 103,303; 101,540 | 1.57; 1.58; 1.59; 1.57; 1.58; 1.59 |
| 20 waking | with | 0.1, 0.1, 0.1, 0.1, 0.1, 0.1 % | 3,778; 3,903; 3,853; 3,977; 3,899; 3,860 | 155,431; 165,056; 162,652; 166,256; 159,916; 156,516 | 2.01; 1.97; 1.98; 1.95; 1.96; 1.98 |

(\*) rest2's second count `without`, the first after a count `with`, is
left out: the drop-in and the reload had taken every share away, but the
controller stayed on below the workload (`cpu memory pids`, 1.57 entities a
wake-up, 55,097 per-level calls -- a count `with`). That count started no
unit of its own; in every count that started one after the reload, the
controller was off. rest3's same count, after the unit that realises the
slice, said `memory pids`, as did every count of its `without`. Every
count kept says the controllers its form names.

Per-level calls are the sum of `__update_load_avg_se`,
`__update_load_avg_cfs_rq`, `enqueue_entity`, `dequeue_entity`,
`update_curr`, `sched_balance_update_blocked_averages` and
`pick_next_task_fair`; the tracer lost no event. Busy is user, nice,
system and interrupts against every tick, at one permille's resolution
(12,000 ticks a minute on two processors).

- **The idle desktop:** 6.8 % more per-level calls on the means (2.5 to
  16.4 % round by round), 9.3 % with a sleeping unit of the workload
  beside it (4.4 to 15.2 %), one level more for a workload task's wake-up,
  and its whole busy time 0.0 to 0.1 % of the processors' in both forms,
  in either order: the form's share of an idle desktop's processor time is
  below what the kernel's account resolves, a permille, and so far below
  the brief's 1 %.
- **Twenty units waking each second:** 56.0 % more per-level calls on the
  means (51.9 to 59.6 %), as 0500 counted on the pooled machine, with the
  busy time 0.1 to 0.2 % in both forms.

### The hung task of coord-10

On the project image of `atomos_test_boots_a_project_s_machines_beside_each_other`
(0812144e646, build16), the kernel reported `bash:13910` blocked over 120 s
in `rwsem_down_write_slowpath` <- `down_write` <- `copy_process+0x16e1`
<- `kernel_clone`, a plain fork (`clone` flags `0x1200011`), during the
fork bomb's attack. On 6.12.122+deb13 that return address is
`i_mmap_lock_write()` inlined in `dup_mmap()` (`kernel/fork.c:743`): the
write lock of a mapped file's `i_mmap_rwsem`, which a fork takes for every
file-backed mapping it copies. It is neither the new address space's own
lock (`mmap_write_lock_nested`, `fork.c:656`, which nobody else can hold)
nor a lock of the control groups (`cgroup_threadgroup_rwsem` is a per-CPU
semaphore a fork takes for reading in `cgroup_can_fork()`, where a waiter
shows `percpu_rwsem_wait` and `__percpu_down_read`). Whose task it was is
not in the console: its group was not read. A plain fork of `bash`,
blocked from before the bomb's first refused fork (126.7 s) and so from
the bomb's first seconds, it may be the bomb's own, which forks nothing
but `bash`, or the claim's own shell, which waits there too (below).

**The base can wait on the same lock.** Every process mapping the same
file shares its `i_mmap_rwsem` -- the C library and the loader are mapped
by every program of either layer -- and a fork, an `mmap` of the file and
an exit each take it for writing. A start in `base.slice` execs its
program, maps the C library and so queues on it behind the bomb's
thousands of forks and exits; the lock is free while the first of them,
woken, waits for a processor among the bomb's tasks to take it, and each
writer ahead is one such turn. This is breakwaits' `i_mmap_rwsem` (roadmap
M4.222, measurement 0491: the base's slow starts wait in the queue of the
libraries both layers map), and it is what decision 0152 §3 as amended
2026-12-31 names as what the form does not end: the writers ahead are the
storm's own tasks, which share the storm's unit's group whatever its
weight. The proof's asks show it. The harness reads, once a second, every
task of the claim's own unit, which runs outside the workload
(`atomos-test.slice`); in 22 of the 360 asks -- 20 that held, 2 broken --
the claim's own `bash` was read at the same `copy_process+0x16e1`, 11 to
148 readings an ask. Those asks are the long ones: a median wall of
105.1 s against 34.4 s for the 220 holding asks without, and half of the
20 longest of all. None of them failed: the claim's own starts in the
base met their bound while its shell's forks waited. How long the base's
own starts waited there is not read here: the harness samples the claim's
shell, and the claim says only that each start met its twenty seconds.

## Conclusion

- Each workload unit's share of its own ends the wait 0484 found and the
  forced sighting reproduces: a workload task holding the console's lock
  is given a processor in its own unit's group, not among every task of
  the workload. Forced, 11 of 180 unweighed starts against 0 of 180
  weighed waited past a second, with the arms in either order; where the
  base's own journald drained a backlogged line (4.03 s), or PID 1 waited
  for the control groups' own lock (4.46 s), the slow start is none the
  form reaches.
- The fork bomb's claim held 240 of 240 asks on both hosts. Together with
  0500's 338 of 339 that is 578 of 579 weighed; the asks alone do not tell
  the forms apart at the unweighed rate of about 1 in 400, the forced
  sighting does.
- The idle desktop pays a permille or less of its processor time either
  way: the brief's 1 % is not reached.
- The terminals' `tty_mutex` (cut 7's q7) was not seen held in any of
  these runs. The form reaches it where its holder is a workload task
  waiting for its turn, and not where it is the base's own open of
  `/dev/console` printing the kernel's backlog; which of the two held it
  in q7 is not known.
- The shared libraries' `i_mmap_rwsem` stays a wait of the base under a
  fork bomb: a fork or a start outside the workload queues there behind
  the bomb's own tasks, whatever their weight. It lies in the kernel's
  fork under the attack and ends with it; here every one of the 360 asks
  met its bound, the 22 that waited there among them. The coordinator
  accepted it as measured on 2027-01-01 (coord-10). A mend would cost: the
  one measured, a second instance of `/usr` for the workload (breakwaits:
  0 waits past 5 s in 96 storms against 9, measurement 0491; about 28 MB),
  is refused by the owner (D-20261229-1348-5); a lower bound of the
  workload's tasks shortens the queue (breakwaits' dose, 19,078 down to
  1,000 tasks) at the cost of what a workload or a cluster may run.
