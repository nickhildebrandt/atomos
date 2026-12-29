# 0530 -- a step's waits for a loaded machine

**Date:** 2026-12-29
**Question:** A stage's limit is wall time, credited only for its waits
for the build's files (decision 0051, amended 2026-12-27), and on a
loaded build machine steps that still progressed were ended: at a load of
416 on 64 processors ten image builds ("Build the image's caches", limit
30 s, median 1.2 s, p90 9.4 s, max 24.5 s over 183 green builds; "Install
NetworkManager", 2 min 14 s, median 4.0 s, max 50.3 s over 38;
foldtrainb4's count over 800 logs). Which of the kernel's accounts of
waiting -- pressure stall information of a group or of the machine, a
thread's run delay, delay accounting -- says how long a step's programs
waited for a processor and for the disk, without privileges, on every
machine `atomos build` runs on; what does each cost; and which of them
credits a loaded machine's waits without crediting a hang?
**Answer:** **The `full` line of a group that holds the step's programs
alone.** Its processor time (`cpu.pressure`) matched a lone program's run
delay to the millisecond (11,902 ms both) and left the program's own work
as what remained of the wall: 2.9 to 3.1 s of 14.5 to 15.3 s, the program
taking 2.8 to 3.2 s alone. A sleep under the same load counted nothing.
Two programs spinning on one loaded processor kept `some` at the wall's
every second (38.1 of 38.2 s) -- a hang that `some` would never end --
while `full` left exactly their own 7.6 s; their run delays together came
to 68.6 s in those 38.2 s, every second counted twice. The machine's own
file holds `full` at nought for the processor by definition. Delay
accounting is off (`kernel.task_delayacct` 0) on the build machines, and
on a person's Debian or atomos machine as the kernel starts it; turning it
on takes root. A group of the step's own is made only where the build's
group was delegated to it.

---

## Input and hardware

- **The machines.** Build VMs atomos-build12 and atomos-build19 (Azure,
  64 processors, Debian 13, Linux 6.12.122+deb13-cloud-amd64), as the
  lane's slot user, no root, at loads of 0.3 to 2.2 a core. The kernel:
  `CONFIG_PSI=y` and not disabled at start, `CONFIG_SCHED_INFO=y`,
  `CONFIG_TASK_DELAY_ACCT=y` with `kernel.task_delayacct` 0,
  `CONFIG_TASK_IO_ACCOUNTING=y`. atomos's own kernels -- the base line's
  Debian 6.12.122 configuration and its 7.3.10 fixture -- set the same.
- **The groups.** A scope of the slot user's service manager, delegated
  (`systemd-run --user --scope -p Delegate=yes`): it hands down `cpu`,
  `memory` and `pids` (its `user@.service` delegates those three, never
  `io`), so a group's processor weight can be set and its disk's cannot.
  In it: the probe's shell in `runner/`, the load in `load/` at
  `cpu.weight` 400, the step in `step/` at 100.
- **The load.** Four programs spinning, each held to the last processor
  (`taskset`), beside the step's program held to the same processor: the
  step has a fifth of it where both want it. One processor of 64 is
  loaded; no load is laid on the shared disk.
- **The work.** A shell counting to 1,500,000 (`bash`, one process),
  about 3 s alone; for the two-at-once rows, two such counts.
- **Read.** The step group's `cpu.pressure` and `io.pressure` before and
  after (their `total`, microseconds), the wall's time, and the program's
  own `/proc/<pid>/schedstat` as it ends (its time on a processor and its
  run delay, nanoseconds). Read at once as the program ended and again
  2.2 s later, the totals agreed to the microsecond: the kernel gathers
  them as the file is read (`psi_show`), not on its two-second averaging.

## The rounds (atomos-build19)

| Run | Wall | `some` | `full` | Wall less `full` | Run delay | Own time |
|---|---|---|---|---|---|---|
| alone 1 | 2,963 ms | 5 ms | 5 ms | 2,958 ms | 5 ms | 2,952 ms |
| alone 2 | 3,224 ms | 5 ms | 5 ms | 3,219 ms | 6 ms | 3,157 ms |
| alone 3 | 2,817 ms | 0 ms | 0 ms | 2,817 ms | 0 ms | 2,765 ms |
| a fifth 1 | 14,911 ms | 11,902 ms | 11,902 ms | 3,009 ms | 11,903 ms | 2,975 ms |
| a fifth 2 | 15,282 ms | 12,190 ms | 12,190 ms | 3,092 ms | 12,191 ms | 3,048 ms |
| a fifth 3 | 14,533 ms | 11,587 ms | 11,587 ms | 2,946 ms | 11,588 ms | 2,898 ms |
| a fifth, asleep 5 s | 5,059 ms | 0 ms | 0 ms | 5,059 ms | - | - |
| a fifth, asleep 3 s then counting | 30,267 ms | 21,783 ms | 21,783 ms | 8,484 ms | - | - |
| two on the one processor | 38,191 ms | 38,128 ms | 30,553 ms | 7,638 ms | 34,245 + 34,327 ms | 3,785 + 3,807 ms |
| two, each on a loaded processor | 22,191 ms | 17,677 ms | 17,677 ms | 4,514 ms | - | - |
| two, each alone, 1 and 2 | 4,713 and 5,087 ms | 115 and 420 ms | 115 and 420 ms | 4,598 and 4,667 ms | - | - |

The first round, on atomos-build12 at a load of 1.8 a core, agreed:
alone 2.7 to 2.8 s; a fifth 15.4, 17.2 and 21.2 s with `full` 12.4, 14.0
and 17.0 s, wall less `full` 3.0 to 4.2 s; asleep 0 ms; two on one
processor `some` 40,681 of 40,768 ms, `full` 32,897 ms; two each on a
loaded processor wall 22.6 s, `full` 18.0 s.

**What the rows say:**

- For one program, `full` is its run delay: the step's clock, less it,
  counts the program's own work, the same on a quiet and a loaded
  processor within 0.3 s of 3 s.
- A sleep is credited nothing: an idle task is in no count.
- A sleep and then the count left 8.5 s of the wall uncounted in both
  rounds (8,484 ms here, 8.4 s on atomos-build12), 2.5 s more than its
  3 s asleep and the 3 s of work: not explained here. The residual lies
  on the safe side -- the stage is credited less than it waited, and
  ended sooner, never later -- and is the question for a round that reads
  the program's own `schedstat` in that row too.
- `some` credits two spinning programs every second of the wall: a stage
  holding them would never end. `full` leaves their own time: they are
  ended by it. The sum of run delays counts 68.6 s in 38.2 s.
- For work spread over two processors, `full` is the processors' share
  of the time none of the group's programs ran on them, weighted by how
  busy the group kept each (the kernel's aggregation); the wall less it
  stayed within 0.2 s of the work alone.

## The disk

`io.pressure`'s `full` of the step's group counted 54 ms of a 343 ms
write of 1 GiB with `O_DIRECT`, and 60 ms of a 305 ms buffered write
with `fsync`, on the build machines' NVMe array, unloaded: the disk's
waits are counted the same way. The disk was not loaded: the user's
service manager is delegated no `io` controller, so a weight or a bound
for the step's disk cannot be set without root, and a load on the
machine's shared array would be other lanes' load. A slow or stopped disk
was not measured; the reader's tests stand in for it with the kernel's
texts.

What a stopped disk looks like is the programs' bytes: a process's
`/proc/<pid>/io` counts the bytes it read from storage and dirtied for it,
and a child's are added to its reaper's as it is reaped -- measured: a
shell that reaped `dd` writing 256 MiB with `O_DIRECT` said
`write_bytes: 268435456`, as did one that reaped a buffered write with
`fsync`, and one that reaped a reader with `O_DIRECT`
`read_bytes: 268435456`. A wait for the disk across which no byte moved
is no progress.

In the build sandbox that is narrower: the sandbox's own processes, which
lay the tree, run the programs and reap them, make themselves undumpable
(`docs/build/sandbox-security.md`, R5), and the kernel refuses the
person building their `/proc/<pid>/io` (`EACCES`; seen in the sandbox
test's first run on atomos-build17, 2026-12-29, where the whole run's
bytes were then not read). The programs they start are dumpable again and
read while they run; a program that ends between two looks leaves its
bytes to its reaper, unread. So the reader passes the refused processes
over: a disk's wait is credited only while a running program's bytes
move -- a credit missed, never one too many. A run that thrashes its
memory moves bytes too, paging back in what it was short of; its
`memory.pressure` `full` is taken off its disk's wait.

## What each source costs, and where it is

| Source | Without privileges | Where | What reading it costs |
|---|---|---|---|
| A group's `cpu.pressure`, `io.pressure` | Yes, read; a group of the step's own needs a group the build may make groups in | every kernel with `CONFIG_PSI` and no `psi=0` | 28 us a read against 18 us for `/proc/loadavg`: the kernel sums 64 processors' counts as the file is read; the accounting itself runs whether read or not |
| `/proc/pressure/*`, the machine's | Yes | the same | the same; and it counts every other program's waits |
| `/proc/<pid>/task/<tid>/schedstat` | Yes, for one's own processes and those of a user namespace one owns | `CONFIG_SCHED_INFO`, on whatever `kernel.sched_schedstats` says (0 on the build machines; read all the same) | 18 us a read, a read a thread: lost as each ends |
| Delay accounting (`/proc/<pid>/stat` field 42, taskstats) | No: off by default since Linux 5.14, on by `kernel.task_delayacct` or `delayacct`; taskstats asks `CAP_NET_ADMIN` | nowhere at start | a clock read at every switch where on |

## What was chosen

A group of each run of the build sandbox, beneath the build's group where
the service manager delegated that to the build; the time a stage's
clock leaves out is that group's `full` for a processor, and for the disk
while its programs' bytes move or once the run has ended (decision 0051,
amended 2026-12-29; `atomos_engine::stalls`). Where no such group can be
made the clock is the wall's. What a stage is credited for the machine
is held to ten times its limit: the rounds drew a fifth of a processor's
work out five to seven times, and a step that never stops waiting -- a
script that reads the disk in a loop -- is still to end. The machine's own file and the threads' run
delays were not taken: each credits a sleeping stage, or one second
twice. Delay accounting is not there. Nor was a group of the build's own
made where its group is not delegated to it: on a build machine's slot
the unit's group can be written (that is how these rounds ran), and so
can a person's terminal's, but a group there is the service manager's to
keep and to remove, not the build's; and a delegated group above the
build's own holds another program's processes and groups. An acceptance
run gives each program a test runs a group of its own, marked delegated
(`atomos_testkit::run`), and a test that needs one lays it by
`atomos_testkit::control_group`.

## How to repeat it

As the slot user of a build VM, through `vm-run.sh`, in a delegated
scope: make `runner/`, `load/` and `step/`, move the shell to `runner/`,
hand `cpu` down, set the weights, and for each row move a program into
`step/` before it starts its work (a shell that writes its own ID to
`step/cgroup.procs` and then becomes the program), held to one processor
with `taskset -c`; read both pressure files before and after, and the
program's `/proc/<pid>/schedstat` as it ends.
