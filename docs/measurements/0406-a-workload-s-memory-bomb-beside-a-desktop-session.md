# 0406 -- A workload's memory bomb beside a desktop session, the logins kept three ways

**Date:** 2026-12-25
**Question:** Decision 0152 promises that a workload at its bound never
presses the person's session below its share. Measurement 0404 found the
attack round's memory bomb taking the logins below their `MemoryLow=` into
swap. Kept as a60c5cd08c keeps it -- the logins' 30 % as `MemoryLow=`, a
workload's process weighed 0 and each app 200 -- what does a sustained
memory bomb in the workload do to a desktop session at rest, and what do
the two halves of the way examined change: the share as `MemoryMin=`, and
that with the attacker weighed 1000, the kernel's first choice?
**Answer:** **As kept, the promise fails every time; kept as `MemoryMin=`
and the attacker weighed first, the attackers alone are killed every time,
the logins within 6.2 MB of their share.**

- **`MemoryLow=`, attacker 0** (a60c5cd08c): 9 of 9 attacks killed apps of
  the session, never the attacker -- the first 4.4 to 65 s after the bomb
  began; the logins were reclaimed below their share (to 618 to 713 MB of
  904 MB) and into swap to its bound, 452 MB; the machine stalled for
  memory 76 to 185 s of the 45 s attack and the minutes after it, the
  bomb running on throughout.
- **`MemoryMin=`, attacker 0:** 9 of 9 killed apps -- every app of the
  kit, one after another, the first 3.9 to 6.5 s in -- never the attacker:
  the share kept, the kernel ran out of memory sooner and weighed each app
  (200) above the attacker (0), the logins down to 641 to 704 MB as their
  apps went. Stalled 107 to 182 s.
- **`MemoryMin=`, attacker 1000:** 9 of 9 killed the four attackers alone,
  3.9 to 7.7 s in, one after another; ada's session lost no process (the
  three `dbus-daemon` lost were nobody's user bus, account 65534, ending by
  itself); the logins held at least 897.8 to 903.5 MB of their 904.0 MB,
  what they held above it in swap up to its bound; the machine stalled
  5.7 to 12.9 s (some task) and 4.8 to 10.0 s (every task).

So `MemoryMin=` alone moves the kill onto the session; the attackers alone
are killed only with
the weights ordered: the workload before an app that holds no more than the
logins' share. Measurement 0409 built that and measured it -- and why it
was not taken: the machine then ran out of memory as a whole, and the base
stalled past decision 0152's budget at the kills.

## Input

- The tree: `a60c5cd08c` with the test
  `a_workload_s_memory_bomb_beside_a_desktop_session_kept_three_ways`
  (`crates/atomos-cli/tests/qemu/desktop_session.rs`, `#[ignore]`) and its
  reader `a_workload_attacks` (`crates/atomos-cli/tests/acceptance/desktop_memory.rs`).
- The machine: the desktop test's -- 3 GiB (`MemTotal` 2942848 kB), two
  processors, the logins' share 904 MB -- built once, each machine started
  from a copy of its disk without the attack round, at rest, every app of
  the kit running.
- The attack: the round's memory bomb -- four units of `atomos-testd
  fill-memory` in `workload.slice`, what does not compress, written as
  fast as the memory takes it -- for 45 s, read each second (`user.slice`'s
  `memory.current` and `memory.swap.current`) and before and after (a whole
  readout, the session's processes, the console's `oom-kill` lines).
- The variants, laid over the running machine before the attack:
  `systemctl set-property --runtime user.slice MemoryLow=0 MemoryMin=30%`
  for `MemoryMin=`, and `-p OOMScoreAdjust=` on the attackers' units.
- Started on atomos-build7, 9 machines side by side in each of three
  rounds, the three variants alternating.

## Results

| Variant | Attacks | Killed the attacker alone | Killed an app | Session lost a process | First kill (s) | Logins' least (MB of 904) | Stalled, some (s) |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `MemoryLow=`, 0 | 9 | 0 | 9 | 9 | 4.4 to 65.2 | 618 to 713 | 76 to 185 |
| `MemoryMin=`, 0 | 9 | 0 | 9 | 9 | 3.9 to 6.5 | 641 to 704, the apps killed | 107 to 182 |
| `MemoryMin=`, 1000 | 9 | 9 | 0 | 0 | 3.9 to 7.7 | 897.8 to 903.5 | 5.7 to 12.9 |

Under `MemoryLow=` the bomb units each ended `success` -- stopped by the
test after 45 s, never killed; under `MemoryMin=` and 1000, each
`oom-kill`.

## Evidence

- The run's log, `startpressure-m0404-0406.log` (each attack's `MEASURED`
  line, every sample and readout), 7,588,107 bytes, SHA-256
  `d95fa9c203588fe089cc15684993347e73d7d8d523057a47c23f6ca5d83ea9db`, is
  not in the repository: too large, and it names the measuring account.
