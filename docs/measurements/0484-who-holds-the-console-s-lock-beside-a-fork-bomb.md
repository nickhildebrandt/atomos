# 0484 -- who holds the console's lock beside a fork bomb

**Date:** 2026-12-28
**Question:** Beside a fork bomb in the workload, the base could not start
a process in 3 of 120 and 1 of 240 asks that should hold, while PID 1,
journald and the base's new process each waited to open the console's
terminal (`tty_lock_interruptible` in `tty_open`;
[measurement 0456](0456-the-attacks-asked-again-after-their-mend.md),
roadmap M4.248). Who held the terminal's lock, why was it given no
processor, and what ends it?
**Answer:** **Mostly a unit's start in the workload; once, journald.**
systemd 257 starts every unit's program through `systemd-executor`, which
runs inside the unit's group and opens `/dev/console` before it knows where
to log, then closes it once it does. Where the holder was read as is (5
asks, 8 readings in 11 boots), it was such an executor of a workload unit
started beside the bomb, preempted in the terminal's last close and holding
the terminal's lock, waiting up to 36.7 seconds for a processor in the
workload's one group of up to twenty thousand tasks, while PID 1, journald and the
base's own unit starts waited behind it. Upstream ended the early open in
v261. On 257 the manager's environment `SYSTEMD_LOG_TARGET=journal-or-kmsg`
(an official setting) ends it: with it no executor opened a terminal and no
workload task was found holding the lock. It does not end the failure: in
9 boots with it the base still could not start a process in 1 of 360 asks
that should hold (as is: 1 of 425), the lock then held by journald, itself
in the terminal's last close, while the kernel reported its own RCU
thread unrun for 21 seconds beside the bomb. That second
holder's processor is not the executor's question (roadmap M4.266).

---

## Input and hardware

- **Machine:** the pooled machine (`data/machines/pooled/pooled.atomos.yaml`),
  one processor and 16 GiB, as measurement 0456 boots it, under KVM on the
  build VMs (64-vCPU Azure Spot); Debian's kernel 6.12.122+deb13-amd64
  (`PREEMPT_DYNAMIC`, booted at voluntary preemption), systemd 257.13. Its
  command line names the serial line as the console (`console=ttyS0`, a
  test image's; on any virtual machine `console=tty0 console=ttyS0`,
  `VM_CONSOLE` of the engine's `deliver.rs`), so `/dev/console` is
  `ttyS0`; journald forwards every line to it
  (`systemd.journald.forward_to_console=1`, a test image's) and PID 1 shows
  its units' status on it (no `quiet` on the line, so systemd's
  `ShowStatus=yes`).
- **The tree:** forkbombreask's `2f69fbbf32` (its claim prelude's mend, on
  train O's pin `refs/qa/foldtraino3-a2e39698d`) with this block's harness
  staged; every boot built `2f69fbbf32-dirty`. The harness grew while the
  boots ran: the ten first boots as is read the terminal's waiters and
  holder but not who opens a terminal, the first six of them not the
  manager's streams; one boot as is (atomos-build3) and every boot with the
  setting read all of it. Its last changes -- the tracer's reset on every
  exit, the count of units started, the setting's check -- came after the
  boots and change no reading.
- **The bounds:** the workload's `pids.max` 20,332, its `memory.high`
  11,659,329,536 to 11,659,341,824 bytes by boot (read where the base's
  start waited); `cgroup.subtree_control` of `workload.slice` empty, or
  `memory pids` while a unit of the attack ran -- no processor controller
  below it in any of 600 readings (every step of the ten boots that read
  it), so every task
  of every workload unit is scheduled in the slice's one group, at its
  `CPUWeight=` beside the base's ten times larger.

## Command lines

Each [as a QEMU test is run](README.md#running-a-records-commands), from
the root of a checkout of the tree:

```text
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot \
  --ignored --nocapture
ATOMOS_ASKED_AGAIN_MANAGER_ENVIRONMENT=SYSTEMD_LOG_TARGET=journal-or-kmsg \
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  pools::the_fork_bomb_s_claim_holds_asked_again_after_its_mend_twenty_times_in_one_boot \
  --ignored --nocapture
```

The measurement is 0456's (`acceptance::pooled::attacks_asked_again_measured`):
twenty rounds in one boot, each the claim asked, broken and asked again,
rounds 0 to 9 quiet and 10 to 19 beside four processes spinning in the
workload. Added here:

- **The terminal's waiters and holder.** While a claim runs, its sampler
  reads PID 1's and journald's kernel stacks every second; where either is
  at a terminal's lock (`tty_lock`), it reads every task of the machine
  whose kernel stack is in a terminal's, the serial driver's or the
  console's code -- its name, group, state, `schedstat` (time on a
  processor, time runnable and waiting for one, slices) and the system call
  it is in -- up to three times, the next four seconds after a reading
  ends (5 to 7 s apart here). bash's own words read them, so the reading
  starts no program; in these boots each reading forked one subshell, for
  the serial line's count, which the harness no longer does.
- **Who opens a terminal at a unit's start.** Before the rounds, the
  kernel's function tracer on `tty_open` alone while five units start in
  the base, one after the other (`systemd-run --wait /bin/true`), each
  opener named.
- **The setting.** Where `ATOMOS_ASKED_AGAIN_MANAGER_ENVIRONMENT` names
  assignments, they are laid as the manager's own environment before the
  probe and the rounds (`ManagerEnvironment=` of systemd-system.conf(5), a
  drop-in under `/run/systemd/system.conf.d`, then a reload). It is an
  input of this measurement, not a change of any image.
- The serial line's count of bytes sent (`/proc/tty/driver/serial`) before
  and after each claim, and the manager's default standard streams.

## Results

### Who opens a terminal while five units start

| Boots | `tty_open` by the units' executors | by PID 1 | by journald |
| --- | --- | --- | --- |
| as is, 1 (atomos-build3) | 5 | 5 | 10 |
| `SYSTEMD_LOG_TARGET=journal-or-kmsg`, 9 | 0 in each | 5 in each | 10 in each |

An executor is named `16` by the tracer: PID 1 starts it as
`/proc/self/fd/16`, its pinned copy of `systemd-executor`, and it renames
itself after its program (`(true)`) only later -- the tracer names a task
by its last name, so two of the five read `(true)`. PID 1 opens the console
once for each unit's status line, journald once for each line it forwards.
The manager's default standard streams were `journal` and `inherit` in
every boot that read them: no unit's output was the console's.

### The waiters and the holder, as is

In 11 boots as is, 425 asks should have held and 424 did; 212 broken asks
failed, as they should. The sampler found PID 1 or journald at the
console's lock in 9 asks in 4 boots: 7 that should hold and 2 broken, all
in rounds beside the spinners. In 4 of them the lock was free again before
the reading. In the other 5, all asks that should hold, the reading caught
the holder, 8 readings in all, each time a workload unit's executor:

| Boot | Ask | The holder's group | State | On a processor | Runnable, not run | Slices | Its kernel stack |
| --- | --- | --- | --- | --- | --- | --- | --- |
| atomos-build10 | round 11, asked | `workload.slice/atomos-layers-upper.service` | R | 300 ms | 50 ms | 4 | `tty_buffer_flush` ← `tty_ldisc_flush` ← `tty_port_close_start` ← `tty_port_close` ← `tty_release` ← `close` |
| atomos-build13 | round 13, asked | `workload.slice/atomos-attack-4.service` | R | 7.5 ms | 68.9 ms | 3 | the same |
| atomos-build15 | round 12, asked | `workload.slice/atomos-attack-4.service` | R | 15.7 ms | 36,706.7 ms | 6 | the same, read twice, 7 s apart, unchanged |
| atomos-build15 | round 16, asked again | `workload.slice/atomos-attack-4.service` | R | 21.0 ms | 15,270.2 ms | 5 | the same, from `do_exit`: killed with the attack, it closed the console as it ended |
| atomos-build2 | round 16, asked again | `workload.slice/atomos-attack-4.service` | R | 89.8 ms | 3,518.6 ms | 4 | the same, read three times over 11 s, its times unchanged |

On atomos-build2 that hold is the one ask that failed ("the base could not
start a process 25 seconds into the attack"): PID 1, journald and the
base's `atomos-layers-spawn` executor each in `tty_lock_interruptible`
from `tty_open`, beside a workload executor given no processor in 11
seconds. Beside the holder, another workload unit's executor waited at the
same lock in one ask (atomos-build10, `atomos-attack-1`), the base's
`atomos-layers-spawn` executor in two (atomos-build13, atomos-build2).
Every holder was the executor of a unit
started in the workload during an attack: the attack's fourth unit,
started last, whose executor runs while the three before it already fork,
or the claim's stand-in.

**Why no processor.** The executor runs in its unit's group from its first
instruction (PID 1 spawns it into the group). The workload's slice enables
no processor controller below it, so the executor is one of the slice's
tasks in one group -- 20,332 at its bound -- and that group's share is a
tenth of the base's; runnable and preempted inside the close, it waits for
a turn that comes after its siblings': up to 36.7 seconds here, over 3.5
seconds in three of the five asks. The lock it holds is the terminal's own
(`tty_lock`, a mutex): whoever opens the console waits for it, whatever its
share.

**Why an executor opens the console.** systemd 257's `src/core/executor.c`
(v257.13, lines 198 to 208): `log_set_always_reopen_console(true)`, then
`log_setup()`. Its target is `auto` until the options are read; `auto`
takes the journal only for PID 1 or where standard error is the journal's,
and the executor is neither, so `log_open()` falls to
`log_open_console()`, which opens `/dev/console` because the console is to
be reopened. Once the options give the target (`--log-target`, the
manager's: `journal-or-kmsg`), `log_open()` takes the journal and closes
the console. On a console nobody else holds open, that close is the
terminal's last, which flushes the line under the terminal's lock. The
open happens at every unit's start, before the unit's sandbox and program,
so no setting of a unit keeps its executor off the console; a workload
reaches the console's lock through it. Upstream moved
`log_set_always_reopen_console(true)` after the option parsing in
`961e92854aac` ("executor: move reopening of the console after option
parsing", 2026-04-13), first in v261 (read at the tags: v257.13 and v260
open first, v261-rc1 and v261 do not); atomos's recipe of v263 (roadmap
M24.78) has it.

**What the setting does.** `log_setup()` reads `$SYSTEMD_LOG_TARGET`
before its `log_open()`; the executor is spawned with the manager's
environment, so with `journal-or-kmsg` there it opens `/dev/kmsg`, not the
console (the journal's socket is not for it before its options are read).
For PID 1 the value is its own default target, so nothing of PID 1
changes; systemd-shutdown is handed `--log-target=kmsg` by the manager
(`src/core/main.c`, its `become_shutdown`), which overrides it. An
executor's error before its options are read goes to the kernel's log,
which the console shows at its level, instead of straight to the console.

### The asks, as is and with the setting

| Boots | Asked: held | Asked again: held | Broken: failed | PID 1 or journald at the console's lock |
| --- | --- | --- | --- | --- |
| as is, 11 (one lost in round 12) | 213 of 213 | 211 of 212 | 212 of 212 | in 9 asks; a workload executor the holder in each of the 5 read; the base did not start a process in 1 |
| `SYSTEMD_LOG_TARGET=journal-or-kmsg`, 9 | 179 of 180 | 180 of 180 | 180 of 180 | in 3 asks; journald ahead of PID 1 in each; the base did not start a process in 1 |

With the setting no workload task was read at the console's lock. The
three asks where PID 1 waited:

- **atomos-build13, round 7, asked (quiet; held in 45 s).** The sampler
  found PID 1 or journald at the lock; by the reading, PID 1 was in
  `file_tty_write` and journald, runnable, writing a forwarded line
  (`n_tty_write`): the serial line's own pace, both in the base.
- **atomos-build20, round 15, broken (the bomb in the base).** journald
  in the terminal's last close (`tty_buffer_flush` ← `tty_release`,
  runnable), PID 1 in `tty_open`; the ask failed, as a broken one should.
- **atomos-build20, round 16, asked: failed**, "the base could not start a
  process 52 seconds into the attack". journald again runnable in its own
  last close of the console, PID 1 waiting in `tty_open` for its status
  line. The kernel's serial log shows the base's own kernel thread as
  starved: `rcu: INFO: rcu_preempt detected stalls`, `rcu_preempt kthread
  starved for 5252 jiffies` (21 s, the thread runnable) at 1,918 s and
  again at 1,967 s. On the processor at the first was a `bash` forking --
  the bomb's program; the report names no group -- (`anon_vma_interval_tree_insert` ← `anon_vma_clone` ←
  `anon_vma_fork` ← `copy_process` ← `clone`), at the second a `bash` in
  its own code. Why a runnable thread of the base, at no group's share but
  its own, got no processor for 21 seconds beside the workload's one group
  is not in the reading. Earlier in that boot (1,074 s, round 8's quiet
  ask again, which held in 133 s) the kernel reported its processor
  stalled in its own printing to the console (`console_flush_all` from a
  timer, PID 1 the task it interrupted) and the RCU thread's timer wakeup
  late by 8,547 jiffies (34 s).

That holder's starvation is not explained by the workload's share -- the
kernel's own thread waited as long -- and no executor's open is in it. It
is roadmap M4.266.

### A broken ask's reset

One boot as is (atomos-build13) was lost in round 12's broken ask, the bomb
in the base: the guest reset. Its serial line says nothing for 74 seconds
after PID 1's "Stopping atomos-layers-upper.service" (1069.4 s), then
"soft lockup - CPU#0 stuck for 69s! [systemd:1]" with PID 1 in
`tty_release` ← `tty_port_close_start` ← `uart_wait_until_sent` ←
`serial8250_tx_empty` -- closing the console after a status line, waiting
for the line to drain -- and the clock's watchdog's "Long readout
interval" of 72 seconds, then the firmware. A broken ask's storm runs in
the base on purpose, the kernel's out-of-memory reports fill the serial
line before it (breakwaits' finding of 2026-12-26: 6 to 10 seconds a
report), and what stopped the processor for 72 seconds is not in the
reading. It is not the workload's hold.

## Conclusion

Where the holder of the console's lock was read as is, it was the
workload's own unit starts: systemd 257's `systemd-executor` opens
`/dev/console` and closes it inside its unit's group before it runs
anything of the unit, and one preempted in that close beside a fork bomb
holds the terminal's lock as long as the workload's one group keeps it from
a processor -- up to tens of seconds -- while PID 1, journald and every unit
start of the base wait for it. It is not the queue secondusr's B4 names
(claimed as M4.222, not yet in the roadmap) but the same kind of wait: a
kernel lock held by a task starved in the workload. A systemd from v261 on
ends the executor's open; on 257 the manager's environment
`SYSTEMD_LOG_TARGET=journal-or-kmsg` ends it, and is needless from v261 on.
The executor off the console does not end the failure alone: with the
setting the base failed once in 360 asks, against once in 425 as is,
behind journald's own last close of the console -- journald opens it for
the test images' forwarding (`systemd.journald.forward_to_console=1`,
where the tests read the lines; decision 0256) --
while the bomb's tasks held the processor and the kernel's RCU thread
went unrun for 21 seconds (M4.266). 300 asks with none held are not met by
anything measured here; a systemd from v261 on was not measured.
