# 0404 -- A desktop machine's memory over its start, with and without the attack round

**Date:** 2026-12-25
**Question:** The desktop's memory test
(`a_desktop_machine_keeps_its_person_s_session_when_logins_fill_its_memory`)
went red now and then at `desktop_memory.rs:702`, "nothing of the logins
went to swap before the kill: swap.peak 452018176, then 452018176": by its
first readout, "all apps running", the logins' swap was already at its
bound of 452 MB, `user.slice` held 618 to 630 MB where green runs held
about 1.4 GB, and its `memory.events` counted 4336 and 9915 reclaims below
its `MemoryLow=` (the red captures of a60c5cd08c on foldvtop and of the
landing run of 7ef7fe7a0b). What takes a desktop machine's memory during
its start -- a program of the session's, a cache, the start itself, or
something else -- so that its apps are half swapped out before anything
filled the memory?
**Answer:** **The attack round, and nothing of the start.** Every start
that asked the attack round (decision 0152, amended 2026-12-25) swapped
the logins -- 10 of 10, 284 to 452 MB, 2 of them to their bound -- and
reclaimed them below what they are kept (169 to 3178 times); every start
that asked none swapped nothing and reclaimed nothing below it (0 of 10),
its logins holding 1.52 to 1.63 GB. The round's kill claim
(`layers:lower_layers_serve`) stops the workload and the session with it;
the session comes up again beside the round's fork and thread bombs; then
the memory bomb (`exhaustion:memory_bomb`: four units of `atomos-testd
fill-memory` in `workload.slice`, what does not compress) holds the
workload at its throttle and its swap at its bound, the compressed swap
takes up to 437 MB of the memory -- charged to no slice -- and the kernel,
with nothing else left to reclaim, takes the logins below their
`MemoryLow=` into swap: in machine 1, from 1.25 GB to 611 MB in four
seconds (58 to 62 s of its clock), some task of the machine stalled for
memory 3.2 s of them. The memory files (`exhaustion:memory_files`, 13 to 16
s later) press again. No program of the session or of the start held more
than it does at rest. The memory test since asks the round on its first
start and drives the logins to their bounds on the start after it, from a
machine at rest; what the bomb does to a session beside it is measurement
0406's.

## Input

- The tree: `a60c5cd08c` (foldtraine), with the test
  `a_desktop_machine_s_memory_over_its_start_with_and_without_the_attack_round`
  (`crates/atomos-cli/tests/qemu/desktop_session.rs`, `#[ignore]`) and its
  reader `over_its_start` (`crates/atomos-cli/tests/acceptance/desktop_memory.rs`).
- The machine: the desktop test's -- the bounded fixture with a desktop
  session for `ada`, 3 GiB (`MemTotal` 2942848 kB), two processors, QEMU's
  standard VGA, Mesa's software rasteriser -- built once, each start from
  a copy of its disk, the first start of each copy.
- Started on atomos-build7 (64 processors, load per core 0.67 at the
  start), 10 machines side by side in each of two batches, the two kinds
  alternating, so that both kinds met the same host.
- Each machine read every second from its test daemon's first answer for
  150 s by one login of root's: `MemFree`, `user.slice`'s and
  `workload.slice`'s `memory.current` and `memory.swap.current`,
  `user.slice`'s `memory.events` `low`, zram's `mm_stat` `mem_used_total`,
  and `/proc/pressure/memory`'s `some total`; then, its apps running, a
  whole readout at rest (`readout`, which now reads the layers' slices and
  the test daemon's too).

## Results

| Machine | Round | Held at rest (MB) | Most in swap (MB) | Below `MemoryLow=` | zram's most (MB) | First swapped (s) | Session again (s) | `memory_bomb` answered (s) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | asked | 673 | 452 | 1252 | 435 | 55.8 | 46.7 | 62.2 |
| 3 | asked | 893 | 298 | 2853 | 306 | 76.8 | 68.2 | 83.1 |
| 5 | asked | 884 | 286 | 169 | 217 | 60.9 | 53.3 | 67.5 |
| 7 | asked | 884 | 349 | 188 | 291 | 78.1 | 69.1 | 83.5 |
| 9 | asked | 924 | 321 | 546 | 282 | 65.2 | 57.4 | 71.5 |
| 11 | asked | 765 | 452 | 2775 | 437 | 56.3 | 48.2 | 62.9 |
| 13 | asked | 935 | 325 | 922 | 297 | 55.6 | 47.4 | 61.2 |
| 15 | asked | 766 | 418 | 1184 | 393 | 55.7 | 48.1 | 62.3 |
| 17 | asked | 916 | 284 | 3178 | 278 | 55.6 | 48.0 | 61.7 |
| 19 | asked | 759 | 426 | 673 | 432 | 54.5 | 47.3 | 61.1 |
| 2, 4, 6, 8, 10, 12, 14, 16, 18, 20 | none | 1521 to 1628 | 0 | 0 | 0.02 | never | -- | -- |

"Session again" is the console's last `New session c` (the kill claim's
restart of the session; without the round, the session's only start,
32 to 38 s in the first batch and 12 s in the second). The first trickle
into swap (1 to 2 MB) comes with the thread bomb, 2 to 3 s before the
memory bomb; the bulk with the memory bomb.

Machine 1, second by second (`logins` and `workload` are
`memory.current`; `stalled` is the machine's `some` stall so far, in
microseconds):

| Clock (s) | Free (MB) | Logins (MB) | Logins' swap (MB) | `low` | Workload (MB) | Workload's swap (MB) | zram (MB) | Stalled (us) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 45.5 | 367 | 1421 | 0 | 0 | 6 | 0 | 0 | 1005 |
| 46.5 | 1457 | 271 | 0 | 0 | none | none | 0 | 1005 |
| 50.9 | 544 | 480 | 0 | 0 | 735 | 0 | 0 | 1005 |
| 58.0 | 131 | 1252 | 1 | 7 | 1010 | 0 | 0 | 355003 |
| 59.2 | 133 | 1036 | 98 | 25 | 1231 | 143 | 181 | 1446006 |
| 60.3 | 119 | 819 | 262 | 752 | 1237 | 348 | 387 | 2551567 |
| 61.5 | 132 | 611 | 452 | 1252 | 1377 | 377 | 435 | 3583010 |
| 62.5 | 1827 | 612 | 452 | 1252 | 4 | 0 | 61 | 3721971 |
| 76.1 | 336 | 618 | 450 | 1252 | 1210 | 180 | 241 | 4326172 |

**2026-12-27:** the same test on the tree `d77cafdef2a` (foldtrainc, on
`867ae7aa1f`), each machine read 150 times about 1.27 s apart, the attack
round asked at the first start of machines 1 to 19 (odd): the logins held
1.30 to 1.40 GB at rest, at most 1.19 to 1.26 MB of them in swap, reclaimed
below their `MemoryLow=` 8 to 10 times, the compressed swap at most 374 to
375 MB; the ten machines that asked none as above (the run's log, under
Evidence).

## What follows

- **The memory test** asks the round on its first start, holds every
  attack made, powers the machine off, and drives the logins to their
  bounds on the start after it, which asks none -- from a machine at rest,
  whose readout "at rest after its start" holds `user.slice`'s
  `memory.swap.peak` 0 and its `low` 0 (block startpressure; 5 of 5 green,
  two of them beside two other desktop tests).
- **What the workload at its bound does to a session beside it** -- the
  logins taken below their `MemoryLow=`, the compressed swap's own memory
  charged to no slice -- is decision 0152's promise not kept; measurement
  0406 measures it and the way examined.
- **Nothing of the start to mend:** no program of the session read a whole
  file or built a cache at its first start beyond what it holds at rest.

## Evidence

- The run's log, `startpressure-m0404-0406.log` (every sample, every
  readout, the `MEASURED` lines; compressed with zstd, 546,239 bytes,
  SHA-256 `c9855a2e4fd52e1514a9177581782d0163b2f098c9d9879320da1756e1b2fd36`,
  is not in the repository).
- The run of 2026-12-27 on foldtrainc, `foldtrainc-qemu14.log`
  (compressed with zstd, 316,948 bytes, SHA-256
  `987714b4565d3534c0e03d5a29f16408daa705587d38898c93f6d76bcf4f7b49`, is
  not in the repository).
- The red captures: the QEMU run
  `atomos-foldvtop-qemu-20261225T181734-512918` (its serial log, compressed
  with zstd, 63,287 bytes, SHA-256
  `206ec998f38099840994c237b9b7a5ee90325b7979bba1f599c625e616356f27`, is
  not in the repository) and the landing run of 7ef7fe7a0b's
  `desktop-memory.serial.log` (compressed with zstd, 63,058 bytes, SHA-256
  `eeeee21f71f67f19b6c545a0a75a5fdd8bc4fd4121333aca46e5e3d382ebee8f`, is
  not in the repository).
