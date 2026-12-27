# 0432 -- the cost of a process and the workload's task bound

**Date:** 2026-12-26
**Question:** How much of the workload's memory does one process of a
fork bomb hold, and how many tasks may the workload hold so that a bomb
that fills its bound still dies at once when it is killed? On memorystall's
base (36a6e1a062) a kiosk of 16 GiB reset in the exhaustion round: its
workload held 80 % of the kernel's tasks, the bomb's processes sat above
the workload's throttle, and PID 1, ending them one at a time, let the
machine's watchdog run out.
**Answer:** **280 KiB a process, and as many processes as half of the
throttle holds.** One process of a bash fork bomb held 259 KiB of the
workload's memory on the base of 2026-12-26 and 273 KiB on memorystall's,
whose throttle is lower; a thread 41 kB. With 80 % of the kernel's tasks --
101,752 on 16 GiB -- the bomb's processes reached the throttle, its
`memory.events` `high` counted 2,674, and after the attack's group was
killed about 21,000 of them were still there two minutes later; PID 1's
stop wrote a line for each on the console and the hardware watchdog,
pinged by PID 1, reset the machine in both boots. With the bound at the
processes half the throttle holds -- 9,242 on that kiosk -- the bomb fills
its bound below the throttle, its processes die when they are killed, and
every claim of the round held in five boots of five, the fork bomb's in
14 to 21 seconds against 22 to 58 before; at its least memory, 150 tasks,
in two of two. The bound is tighter than the 80 % on every machine, and the
workloads atomos runs held a few tasks of it.

---

## Input and hardware

- **Machine:** the lobby's kiosk (`examples/lobby/kiosk01.atomos.yaml`),
  one processor, booted with 16 GiB and with its least memory, 1.25 GiB,
  on KVM on the build VMs (64-vCPU Azure Spot, AMD EPYC 9V45), the guest
  kernel Debian's 6.12.122+deb13-amd64, systemd 257.13.
- **The layers on it** (`atomos_init::layers`): at 16 GiB, with the seat
  session's 38 %, the workload's throttle 5.30 GB on memorystall's base
  (11.66 GB before it, without the seat's share).
- **The storm:** `exhaustion:fork_bomb`'s attack, a shell forking itself
  twice over in a unit of the workload, run by a script of this block's
  experiments (never shipped) that sampled every second the workload's
  `memory.current`, `pids.current`, `memory.events` and pressure, the
  watchdog's time left and PID 1's console; the same with the watchdog let
  go over the bus (`RuntimeWatchdogUSec=0`), two guests each
  (`evidence/breakwaits-reset16/`).
- **The workloads' own tasks:** each unit of `workload.slice` sampled
  every two seconds for 90 seconds once the machine had started, on the
  1.25 GiB kiosk, the seated desktop and a member of the cluster.

## Results

### What a process holds

| Base | Workload's `memory.current` at the storm's height | Its tasks | A task |
| --- | --- | --- | --- |
| 253b89060d (the base of 2026-12-26) | 6.96 GB | 26,213 | 259 KiB |
| 36a6e1a062 (memorystall) | 5.93 GB | 21,182 | 273 KiB |

A thread of `exhaustion:thread_bomb` holds about 41 kB: the lobby's kiosk
at its least memory held 2,243 threads in 92 MB. Processes are the bound's
case, and the bound holds them at 280 KiB.

### The reset at 16 GiB, 80 % of the kernel's tasks

| | 253b89060d | 36a6e1a062 | 36a6e1a062, watchdog let go |
| --- | --- | --- | --- |
| workload `memory.high` / `memory.max` | 11.66 / 12.50 GB | 5.30 / 6.14 GB | same |
| at the storm's end: `memory.current`; `memory.events` `high`; pressure `some` | 6.9 GB; 0; 0 % | 5.93 GB; 2,674; 70-100 % | same |
| the attack's tasks after its group was killed | none within 15 s | about 21,100, unchanged for 2 min | about 20,000, 1,000 fewer in 4 min |
| PID 1's "Killing process ... with signal SIGKILL" lines | 1 | 18,740 and 14,436 | 30,615 and 31,418 |
| the watchdog's time left | at least 51 s | 0 twice, then the machine reset (363 and 351 s) | 60 s throughout |

### The exhaustion round at 16 GiB

| Workload's task bound | `fork_bomb` | the claims after it | Boots |
| --- | --- | --- | --- |
| 26,213 (80 % of the kernel's first `pid_max`) | held, 31.5 and 21.6 s | held | 2 of 2 |
| 101,752 (80 % of `threads-max`, `pid_max` set first) | held, 34.4 and 57.9 s | held in one; in the other its units were still loaded, and the five claims after it failed | 1 of 2 |
| 9,242 (half the throttle, with the seat's share) | held, 13.6 to 21.1 s; `thread_bomb` 1.5 to 2.4 s | held; PID 1's kill lines 0 in four boots, 1 in one | 5 of 5 |
| 150 (the same, at 1.25 GiB) | held, 2.0 and 2.3 s, its four units all started | held | 2 of 2 |

### The early groups' bound, with and without the command line's word

At 16 GiB, the kernel's first `pid_max` 32,768, the default 19,078 once
`systemd-sysctl` ran:

| | `init.scope` | the journal's unit |
| --- | --- | --- |
| with `sysctl.kernel.pid_max=`, at boot and after a reload | 19,078 | 19,078 |
| without it, at boot | 4,915 | 4,915 |
| without it, after `systemctl daemon-reload` | 19,078 | 4,915 |

A reload makes `init.scope`'s bound anew; the journal's unit keeps the one
it was made with until it is started again -- which other claims do, so
that its bound is no witness of the start in any round after one that
started the journal again (A's effect of 2026-12-26 on da2d046caf: the
vault's copy opened, the installer, the keeper, the gateway and a member
of the cluster). So `layers:tasks_from_the_start` holds what lasts the
whole boot: the command line's word, the kernel's lines saying no refusal
of it, the kernel's present `pid_max`, and systemd's file setting the
same. The kernel applies the word before it starts the first program,
and systemd works out every share from `pid_max` and `threads-max` anew
each time it applies a unit's group (`system_tasks_max`,
src/basic/limits-util.c:113-160, read through `cgroup_tasks_max_resolve`,
src/core/cgroup.c:59 and :2316, systemd v257.13). The claim does not
prove that an early unit really had the bound. No round reads a group
early enough: the test daemon reloads systemd for its own claims first,
and after a reload the next unit started in a slice makes its siblings'
bounds anew -- a reload makes every unit's runtime with each mask
invalidated (src/core/cgroup.c:5245), an empty mask is not carried over
(:5323), and a start enqueues every sibling not realized (:3445-3465).
An operator's test that held the journal's `pids.max` to
`DefaultTasksMax` on 8 GiB held with the word taken off the command line
as well (the breakwaits breaker of 2026-12-26). The table's last row read
the group right after the reload, before anything started. The reading of
the early groups before the daemon's first reload is the daemon's own
line as it starts (`TESTD early-tasks`, roadmap M4.231), which the QEMU
test `plane_floor` holds on 8 GiB: the journal at the default, made before
`systemd-sysctl`, and no reload since.

### The workloads' own tasks

| Machine | Its memory | Task bound | The workload's tasks at most | Of them |
| --- | --- | --- | --- | --- |
| the seated desktop | 2.81 GiB, with a seat | 367 | 3 | `atomos-realtime.service` 3 |
| the lobby's kiosk | 1.25 GiB (`MemTotal` 1.15 GiB), with a seat | 150 | 0 | -- |
| a member of the cluster | 1.89 GiB, without | 1,591 | 24, over 270 s | `k3s.service` 24 |

A person's session -- the kiosk's browser, the desktop's compositor and
its programs -- runs in `user.slice`, under the memory module's shares,
and holds none of the workload's bound (196 tasks on the desktop, 118 on
the kiosk). What the units may hold by their own configuration is more
than what they held: the desktop's ceilings -- `atomos-search-feed@`'s 64
connections, `atomos-scand`'s 194 tasks, `atomos-realtime`'s 4 and
`atomos-wake`'s 2 -- add up to 264, under the 988 of a desktop's least
memory, 5 GiB, worked out of the `MemTotal` it reads (the review of
2026-12-27: 1,123 of the installed memory, which the machine never gets);
k3s and its pods, and an operator's services, carry no
ceiling (roadmap M4.227 and the build's finding of the sum).

## The bound

`atomos-init` works it out with the memory's bounds, in one function
(`atomos_init::layers::of`), and lays it in the same drop-in:

```text
tasks = max(1, (MemoryHigh / 2) / 280 KiB)
```

Half, so that a bomb filling its bound leaves the other half of the
throttle to what runs beside it; one at the least, as systemd reads
`TasksMax=0` as no bound at all (`config_parse_tasks_max`). No other
floor: the bound is the memory's.

| Memory | Tasks | With a seat | 80 % of the kernel's, before |
| --- | --- | --- | --- |
| 1.25 GiB | 1,053 | 163 | 7,146 |
| 6 GiB | 5,991 | 1,722 | 26,213 from boot, 37,317 once made again |
| 16 GiB | 20,971 | 9,586 | 26,213 from boot, 101,752 once made again |

## Proposals

- **The cost measured again** where the kernel or the C library changes:
  a process of a fork bomb is its kernel stack, its page tables and its
  private pages, all of which those set.
- **A workload at its bound a finding of the health check** (roadmap
  M4.227): the slice's `pids.events` `max`, which only the exhaustion
  claims read today.
