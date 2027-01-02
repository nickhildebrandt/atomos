# 0458 -- What a machine holds of its own beside its workload

**Date:** 2026-12-27
**Question:** On the flagship router (`office/gw01`, 1.25 GiB, `MemTotal`
1,235,243,008 bytes), the breaking boot of train C and of `develop` ran the
machine out of memory once a workload filled its bound: the kernel's killer
took the workload's processes, then Unbound, Kea and the test daemon
(evidence `cpin-033012c925-flagship`, `xnew-00fd99bd09-flagship`, and
foldtrainc's control run b3 on `develop`,
`atomos-foldtrainc-b3-qemu-20261227T091417-138913`). Is it a leak, or does
the sum the bound leaves not hold? And what does the machine hold of its own
beside its workload?
**Answer:** **The sum, not a leak.** Decision 0152's rule left the
floor and the room, 463 MB, beside a bound of 618 MB and a swap of 154 MB
held in memory at its worst. The kernel alone held 207 MB of that 463 MB
(unreclaimable slab 156 MB, the watermark 45 MB, stacks and page tables
7 MB), and the base's services 131 MB. The slab stayed flat from the start
to the end of the breaking boot (152 to 191 MB, its peaks during the fork
bomb), so it is not leaking. The requirements' measured model of what the
machine holds of its own, counted at the numbers measured, gives 679 MB
within the flagship's `MemTotal`. The bound that leaves it is 402 MB (decision
0152 §5 as amended 2026-12-27).

## How it was read

Each attack claim's script was given a probe that noted the machine's
memory by slice three times: before the attack, at the bound, and once
judged. For `base.slice`, `workload.slice`, `system.slice`, `user.slice` and
`init.scope` it read `memory.current`, `memory.swap.current` and
`memory.stat`'s anonymous, file, shared, kernel and unreclaimable slab
memory. Beside them it read `/proc/meminfo`, zram's `mm_stat`,
`min_free_kbytes`, the dying groups and the eight largest slab caches. The
flagship test (`the_flagship_bound_by_atomos_test_holds_every_claim`) ran
with it on `develop` 9cf6fc5870 on atomos-build14 (probe1; its serial
logs, not in the repository as they carry e-mail addresses and the
measuring account: `image.serial.log`, 504,342 bytes, SHA-256
`b8fb85e05d532cbd7e12231aa0b31519a89db8ee6bde100dd164aa02c3ccb159`, and
`broken-image.serial.log`, 1,986,886 bytes, SHA-256
`fb91e26569fd351aff4d338ac2a205411851b465840419afda3cb9bafdf515b1`). The
probe became the claims' line `accounted` (each slice's memory, zram's
account, free, available and slab memory, the watermark): a line of its
own before each attack and at its bound, and inside each failure that a
kill outside the workload makes.

**The hardware and the command line.** The flagship's QEMU guest: one
processor, 1.25 GiB of memory (the image's least), Linux
6.12.122+deb13-amd64, zram half the memory. It ran on the Azure build VM
atomos-build14, started from a checkout of the tree
[as a QEMU test is run](README.md#running-a-records-commands), exactly:

```
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
  the_flagship_bound_by_atomos_test_holds_every_claim --exact --nocapture
```

**Reproducing.** The same command on a tree with this block: the claims'
line `accounted` writes every number of the table below to the guest's
journal and serial console, "before:" and "at the bound:" for each attack.
The term-by-term figures are `atomos_config::requirements::own` of the
example `office/gw01.atomos.yaml`, reckoned by `Own::within`. A test of
the modules (`every_example_s_workload_swap_and_own_fit_from_its_least_memory_on`)
recomputes them for every example.

## What the flagship held

At the first memory attack's bound (156 s; bytes unless said):

| What | Held |
| --- | --- |
| `workload.slice` | 575 MB, 430 MB of it shared memory (`/tmp`, `/dev/shm`) |
| the workload's swap | 154.4 MB |
| zram, `mm_stat` | 222 MB given, compressed to 193 MB, 194.5 MB of memory held: what does not compress takes its size and more |
| `base.slice` | 130.7 MB (at rest 118 MB) |
| `system.slice`, `init.scope` | 4.9 MB, 4.2 MB |
| `SUnreclaim` | 155.8 MB, 6 MB of it charged to any slice |
| `VmallocUsed` | 68 to 85 MB |
| `MemFree` against the minimum watermark | 67 MB against 46 MB (`min_free_kbytes` 45,056) |
| `MemAvailable` | 41 MB |

The runs that failed went further: in b3 at 672.8 s the free memory was
44.5 MB against a minimum of 44.8 MB, with 156 MB of unreclaimable slab.
The probe's breaking boot reached 789 s with no kill, so the fault does
not come every run. Its slab, read at every attack, stayed between 152 and
191 MB.

## What the machine holds of its own, term by term

What `atomos_config::requirements::own` counts for `gw01` at the
flagship's `MemTotal`, its installed memory read back as 1,342,064,763
bytes:

| Term | As the hardware minimum counts it | As the bound counts it |
| --- | --- | --- |
| the rest of the machine, measured on the gateway at 2 GiB (measurement 0240) | 744,488,960 (595,343,892 and a quarter) | 595,343,892 |
| `gw01`'s parts that peak while it runs: Unbound, Kea for each network, the leases' names, nftables, the ingress program, its attachments and clients, the threat feeds, ZFS's event daemon, the pool, the journal, the updater | 147,849,216 | 113,821,696, as measured |
| the rest's growth, a 39th of the installed memory | 34,411,917 | the same |
| the ARC's floor, a 32nd: `gw01` has a pool, the gateway the rest was measured on had none, so it is not counted twice | 41,939,524 | the same |
| what the kernel keeps before `MemTotal`, which the rest, read against the memory given, holds | -106,821,755 | the same |
| **within `MemTotal`** | **861,867,862** | **678,695,274** |

The quarter is the hardware minimum's alone: it absorbs the spread between
runs (0.5 % between two passes of the gateway) and the rounding to quarters
of a gibibyte. It is not memory the machine holds, and a bound too small
starves a real workload as surely as one too large kills the base (the
coordinator's ruling of 2026-12-27). What stays counted beyond what the
flagship held is the bound's real spare, about 170 MB:

- the watermarks above their minimum, which `MemAvailable` leaves out
  and so the rest counts (73 MiB of high marks and reserve, 55 MiB of low
  marks on 2 GiB), against the 46 MB the kernel really keeps free;
- the slab of the 2 GiB gateway (244 MiB it will not give back), against
  the flagship's 156 MB.

Nothing else is counted twice. The base's floor and the room are compared
with what the machine holds of its own, never added to it, and so are the
floors and protections the image's other slices keep, which protect what
it holds. The workload's swap in zram is its own term, an eighth of the
memory, held raw in memory as at its worst.

## The bound that leaves it

`MemoryMax=` = `MemTotal` − max(floor + room + what the other slices
keep, what the machine holds of its own) − the workload's swap. On the
flagship that is a throttle of 340,380,208 bytes and 593 tasks (555,859,354
and 969 before).

| Machine (example) | Memory | Its own within `MemTotal` | Bound before | Bound now |
| --- | --- | --- | --- | --- |
| `office/gw01`, the flagship | 1.25 GiB | 678,695,274 | 617,621,504 | 402,142,358 |
| `studio/router` | 1.25 GiB | 689,932,650 | 617,621,504 | 390,904,982 |
| `ci/runner` | 1.25 GiB | 601,565,546 | 617,621,504 | 479,272,086 |
| `studio/files` | 1.25 GiB | 627,841,386 | 617,621,504 | 452,996,246 |
| `studio/desk`, `company/laptop` | 1.25 GiB | 567,498,534 | 617,621,504 | 513,339,098 |
| `lobby/kiosk01`, `laptop-desktop` (a seat, 38 % kept) | 1.25 GiB | 567,498,534 | 148,229,161 | 148,229,161 |
| `office/gw01` | 1 GiB | 668,015,736 | 472,973,312 | 182,051,720 |
| `ci/runner` | 1 GiB | 590,886,008 | 472,973,312 | 259,181,448 |
| any of them | 16 GiB | 1.3 to 1.5 GB | 12,495,880,192 | the same |

No least memory of a reference project rises. Every image is held to a
least memory where the bound is there at all, at it and at every size
above it, and each example is tested from its least memory up to 32 GiB in
steps of 4 MiB. A workload that declares what it needs (k3s on a member,
836 MiB) is held to where the bound holds it. That search now reads
`MemTotal`, as `atomos-init` does, which moves a seat member's least memory
from 5 GiB to 5.25 GiB.

## What it does not measure

- **The fault reproduced.** The breaking boots' kills were accounted --
  the slab, the watermark and the base summed against what the bound left
  -- from train C's and `develop`'s runs and one probe run that killed
  nothing (above), not reproduced in ten rounds with the probe in place,
  as the brief asked: the ten acceptance runs of the mend ran with the new
  bound, and none killed outside the workload.
- **zram before and after its remake.** The breaking boots' kills came
  after zram was made again at 552 s; the same claim before and after the
  remake was not compared, so what the remake itself costs is not known.
- **A real workload on a small machine.** No reference project declares
  one but k3s; the flagship's workload holds the claims' stand-in alone,
  0.2 MB. The claim `layers:workload_unpressed` makes a bound too small
  for one a red; a reference project that carries one small service on
  the router is roadmap M4.252.
- **The comparison of zswap with zram** with the workload's bound lowered,
  and against no workload swap: the second block, roadmap M4.251.
- **The kernel's order of the killed in a real shortage.** The order the
  same block built (decision 0152 §5 as amended 2026-12-27, roadmap
  M4.250) is claimed by the kernel's own pick with no allocation behind it
  (`layers:killed_in_order`), not by a shortage of the whole machine, in
  which what no process owns keeps the killer killing past its first pick:
  it proves the pick among the processes there, not that a real
  shortage's memory comes free in time, nor that a second pick follows
  the same order. That a cluster's pods weigh above its agent waits for a
  test whose cluster runs pods, roadmap M4.253.
- **The bound of tasks past 2 GiB** is held to the same step as the bound
  of memory (`least_memory_tasking`, roadmap M4.250), by a test of the
  rule's numbers; no machine of that size was measured for it.
- **The boot image in memory during a push, and the keyring's start**:
  phases a part peaks in alone, outside what the machine holds while its
  workload runs.
