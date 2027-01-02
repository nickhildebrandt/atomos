# 0409 -- The logins kept and weighed, against attacks beside and inside them: tried and not taken

**Date:** 2026-12-25
**Question:** Measurement 0406 showed what helps a desktop session beside
a workload at its bounds: the logins' 30 % kept as `MemoryMin=`, and the
workload weighed before the apps. Built as a mechanism, does that hold on
the built image? The mechanism:

- the logins' share kept as `MemoryMin=`;
- every process weighed by what the machine must not lose: the workload 0,
  a person's apps -200 (the share as the kernel counts it, against memory
  and compressed swap together), their service manager -300, and the base,
  the services that must survive and the session's compositor -900.

It was tried against these attacks:

- the workload's sustained memory bomb;
- an app leaking without end beside a database-like service in the
  workload;
- fork bombs in a login and as an app;
- the bomb beside the logins' file cache.

It was also tried in decision 0152's own attack round.

**Answer:** **It nearly holds for the session and breaks the base's
budget, so it was not taken.**

Against nearly every attack the session was kept:

- the workload's attackers alone were killed, on every machine;
- the logins fell below their share only once, after a kill took one of
  their apps;
- the leaking app alone was killed, and the service ran on.

It was not kept whole every time. In run 2 (the logins at 0) a fork bomb
as an app killed root's SSH login on 3 of 10 machines. In run 3 (the
logins at -300) it cost the session System Monitor on 2 of 10, and the
bomb beside the file cache cost it System Monitor on 1.

And the kills of the workload's bomb and of the leaking app were the
kernel's out-of-memory killer for the whole machine, not a bound of their
own: the workload's slice never met its bound (its `memory.events` read
`max 0`, `oom 0`, `oom_kill 4` on all 20 machines), nor did ada's slice in
the leak (`oom 0`). The attack round's one console line that says it reads
`constraint=CONSTRAINT_NONE` (f1). Only the fork bombs met a bound of their
own, ada's account's (`oom` in the thousands). At the whole machine's
kills the base stalled for memory up to 3.4 s. Decision 0152's budget is
200 ms. The memory test's attack round went red 4 of 4:

- `exhaustion:memory_bomb` stalled the base 258, 432 and 692 ms;
- `exhaustion:memory_files` stalled it 2,267 ms;
- on one machine the killer took the test daemon itself (weight 0).

The cause: with 30 % unreclaimable, the workload at its throttle, its swap
at its bound, and the compressed swap's own memory charged to no slice, the
machine runs out before the workload meets its own bound. That brings back
the path measurement 0140 chose `MemoryHigh=` to avoid.

Keeping only what is left beside the others unreclaimable was worked out
and does not help. That remainder is the memory less:

- the workload's throttle;
- the base's floor;
- the workload's compressed swap at its size;
- the logins' swapped pages in compressed memory;
- a kernel margin, assumed to be T/32 and at least 64 MiB.

On the test machine it is 341 MiB if the logins' swap does not compress,
and 629 MiB at 3:1. From 8 GiB up it is 0 to 9 % of the memory.
a60c5cd08c's `MemoryLow=` already left the session 611 to 713 MB under
the same bomb (measurements 0404 and 0406).

This would be worth measuring again only if one of two things changed:
the compressed swap's memory charged to the slice whose pages it holds, or
a machine that keeps a session's share by its configuration.

The mechanism is kept, so that nobody measures it again:

- tree `bef84fcc902e8a02048dea9e266fc784662e057d` on `a60c5cd08c`;
- [startpressure-e-mechanism.patch](0409-the-logins-kept-and-weighed/startpressure-e-mechanism.patch),
  3,359 lines.

## Input

- The tree: `bef84fcc90` (block startpressure, not landed).
  - The mechanism is in `atomos_config::memory`: `Shares::logins_weight`,
    `managers_weight`, `login_starters_weight`, `COMPRESSED` and
    `PROTECTED_WEIGHT`, with `Layer::weight`. Two drop-ins carry it,
    `user@.service.d` and the survivors' `20-atomos-weight`.
  - The claim `memory:services/weighed` checks it.
  - The measurement test is
    `a_desktop_machine_s_logins_kept_and_weighed_against_attacks_beside_and_inside_them`
    (`crates/atomos-cli/tests/qemu/desktop_session.rs`, `#[ignore]`). Its
    readers are `a_workload_attacks` and `kept_and_weighed`. They stay on
    the tree, and measure whatever the image keeps.
- The readers were mended after the runs, so that a later run reads what
  these could not: the login's bomb is now stopped by its own scope, as
  the login says it (the stop by a count of its tasks missed it twice);
  the workload's service counts as kept only if it ran before the attack;
  a sampling login killed leaves its readings `None`, not 0; and each kill
  keeps the console's `constraint=`.
- The machine is the desktop test's: 3 GiB (`MemTotal` 2942848 kB), two
  processors, and a logins' share of 904 MB. Each machine started from a
  copy of one built disk, without the attack round. Each was at rest, with
  every app of the kit running.
- The attacks ran in this order on each machine:
  1. The round's memory bomb (four units of `atomos-testd fill-memory` in
     `workload.slice`), for 45 s.
  2. The workload's service: `atomos-testd fill-memory --held 192` under
     `MemoryMax=384M` and `MemorySwapMax=0`. It stayed for every attack
     that followed.
  3. An app leaking: `systemd-run --user atomos-testd fill-memory` as
     ada, for 30 s.
  4. A fork bomb in ada's SSH login, for 30 s.
  5. The same fork bomb as her app, for 30 s.
  6. Her app reading every file over 64 KiB under `/usr`, then the memory
     bomb again.
- Read before, after, and each second during each attack:
  - the console's `oom-kill` lines;
  - the session's processes;
  - the service's run;
  - the base's stall (`base.slice/memory.pressure`, `some total`);
  - ada's account's `pids.peak`, `pids.events` and `memory.events`.
- Two runs of 10 machines on atomos-build16 and atomos-build10, 5 side by
  side:
  - **run 2:** sshd and the consoles at 0;
  - **run 3:** sshd and the consoles at -300, so that a login weighs below
    every app.
- The attack round: the memory test
  `a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory`,
  4 runs on the tree of run 3 (atomos-build19, 2, 13 and 3).

## Results

The workload's bomb (run 2, 9 machines read whole; run 3, 10). Run 2's
machine 2 was not read whole: the fork bomb as an app killed root's login
that sampled it, and the reader of that run stopped at the missing stall.
It counts among the 3 of 10 below, not in the 9.

| | Run 2 | Run 3 |
| --- | --- | --- |
| The attackers alone killed | 9 of 9, 3.3 to 5.6 s in | 10 of 10, 4.3 to 5.1 s in |
| The session lost a process | 0 | 0 |
| The logins' least (MB of 904) | 909.5 to 912.5 | 906.6 to 912.1 |
| The base's stall | 0 to 1,921 ms | 251 to 3,429 ms |
| With 785 to 948 MiB of file cache: attackers alone killed | 9 of 9 | 10 of 10 |
| With file cache: the logins' least (MB of 904) | 911.9 to 988.6 | 841.6 (after System Monitor's kill) to 973.2 |
| With file cache: the base's stall | 0 to 2,599 ms | 200 to 1,786 ms |
| With file cache: the session lost a process | 0 | 1 (System Monitor) |

Inside the logins:

| Attack | Run 2 | Run 3 |
| --- | --- | --- |
| An app leaking: killed alone, the service kept | 9 of 9, 1.4 to 2.9 s in | 10 of 10, 2.5 to 8.8 s in |
| A fork bomb in an SSH login | killed inside its scope at ada's account's bound; nothing else killed while it ran | the same |
| The same bomb after its stop | outlived it on machine 5, killed in the next attack's first 2 s | outlived it on machine 9, the same |
| A fork bomb as an app: root's SSH login killed | 3 of 10 (machine 2 its sampler) | 0 of 10 |
| A fork bomb as an app: the session lost a process | 0 | 2 (System Monitor; the kill fell on the session manager's unit, weight 0) |

The attack round (run 3's tree), the base's stall for memory, budget
200 ms:

| Run | `memory_bomb` | `memory_files` | Else |
| --- | ---: | ---: | --- |
| f1, build19 | 258 ms | -- | the killer took `atomos-testd` itself; no summary |
| f2, build2 | 432 ms | 0 ms | |
| f3, build13 | 9 ms | 2,267 ms | |
| f4, build3 | 692 ms | 0 ms | |

The remainder that could be kept unreclaimable, in MiB, without the
workload losing anything (kernel margin assumed T/32, at least 64):

| Memory | Throttle | Floor | Workload's zram | Logins' zram, incompressible / 3:1 | Kernel | Remainder | 30 % |
| ---: | ---: | ---: | ---: | --- | ---: | --- | ---: |
| 2,048 | 922 | 256 | 256 | 307 / 102 | 64 | 243 / 448 | 614 |
| 2,874 | 1,293 | 359 | 359 | 431 / 144 | 90 | 341 / 629 | 862 |
| 4,096 | 1,843 | 512 | 512 | 614 / 205 | 128 | 486 / 896 | 1,229 |
| 8,192 | 4,710 | 1,024 | 1,024 | 1,229 / 410 | 256 | 0 / 768 | 2,458 |
| 16,384 | 11,469 | 1,024 | 2,048 | 2,458 / 819 | 512 | 0 / 512 | 4,915 |

## What follows

- **Nothing of the mechanism is taken.** The base's budget at the kills
  stays (decision 0152). Taking the logins' share from the workload's
  bound on every machine was ruled out, because it takes memory from the
  workload where nobody is logged in.
- **The weights do not stand without the kept share.** With the apps at
  -200 and nothing kept, the workload falls before a leaking app gives
  anything back. Under a60c5cd08c the apps stand at +200 and every login
  at 0, so an app already falls before an administrator's login.
- **Roadmap M22.357** stays open as it was: one person's filling against
  another person's apps.

## Evidence

The logs below are not in the repository; each is named, as it was kept,
by its size and SHA-256 digest in
[logs.tsv](0409-the-logins-kept-and-weighed/logs.tsv).

- `startpressure-m0409-2.log` and `startpressure-m0409-3.log` (every
  `MEASURED` line, every sample and readout).
- The attack round: `startpressure-mem-f1.log` to `-f4.log`, and their
  serial logs, of the QEMU runs
  `atomos-startpressure-qemu-20261225T2129*` and `...T213000-1465936`.
- The memory test on the tree of run 2 (sshd at 0):
  `startpressure-mem-e1.log`. Root's held login was killed for root's own
  service manager's pieces at -200.
- `startpressure-m0409-1.log`: the first run. Its workload's bomb killed
  the attackers alone on 5 of 5. The rest did not run, because of a fault
  in the test's reading, mended for run 2.
