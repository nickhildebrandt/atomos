# 0548 -- The early boot stop on Debian's OVMF and on atomos's

**Date:** 2026-12-30
**Question:** Does atomos's own OVMF -- edk2 at
`60c71ec6935d309e7fb85b0ec2342cc44046840a`, which resends a start-up IPI a
processor missed (decision 0300 §1's exception of 2026-12-30) -- end the
stop the study earlybootstop found on Debian's `ovmf 2025.02-8+deb13u1`:
a machine with two processors, on a loaded host, that hangs before its
kernel and never speaks again (18 stops in 6,461 starts there)?
**Answer:** **Yes. Started in turn with Debian's, in two runs of the lab
on two loaded build VMs, atomos's OVMF reached the kernel in 5,000 of
5,000 starts; Debian's stopped 17 times in 5,000 (0.34 %).** Had atomos's
firmware stopped as often as Debian's did beside it, 5,000 starts
without a stop would come about four times in a hundred million (eight
in ten million at the study's 0.28 %); by the rule of three its rate is
below 0.06 % at 95 % confidence. An earlier run of the lab, its program
since changed in what follows the kernel only, adds 4,408 of 4,408
against 21 stops in 4,407: 9,408 starts of atomos's without a stop. The
kernel came as fast on both: at the median 14.59 s and 16.30 s on
atomos's, 14.80 s and 16.70 s on Debian's.

---

## Input and hardware

- **Machines:** build VMs of Debian 13, 64 cores each, one run each,
  every run a unit of its own: runs 5 and 6 on atomos-build11 and
  atomos-build19 at once (2026-12-30 08:38 to 10:24), run 4 on
  atomos-build13 (03:03 to 05:45). The lab's own load was 40 machines of
  two processors each at once, 80 virtual processors on 64; each VM
  carried other lanes' work beside it, runnable tasks a core as a run
  began and as it ended: 2.34 and 2.12 (run 5), 3.27 and 2.54 (run 6),
  5.71 and 2.17 (run 4).
- **Revision:** the block ovmfsipi on 246ed522347 as staged: runs 5 and 6
  on its tree `d6a7019c84a9` (2026-12-30 08:38), which is the program of
  the test as it stands; run 4 on its tree as staged at 03:03, whose
  program differed in what follows the kernel and in its bounds (below,
  Method).
- **The machine started:** the acceptance tests' desktop machine
  (`crate::acceptance::desktop::its_hardware`): two processors, 3 GiB, a
  TPM 2.0, VGA, its disk a copy of the one built, each start a first
  start of its own disk and TPM, its store enrolling the project's db
  certificate -- as the study's lab started it.
- **atomos's OVMF:** the sysroot's component `ovmf`, held to its pin
  (`crates/atomos-sysroot/data/ovmf.pin`: `OVMF_CODE_4M.secboot.fd`
  `bb9e045ef68eead23d9da730957fbba92c2b7ae0db1d0365a879b813f6f70dd1`).
  Its build's report records `PcdCpuApSipiResendIntervalInMicroSeconds`
  as 10,000 for the platform, `CpuMpPei` and `CpuDxe`.
- **Debian's OVMF:** `ovmf_2025.02-8+deb13u1_all.deb` (SHA-256
  `78e0d54df11fc77406cb7a0bc9a39e5bca6d1cbe06556b91d9a73491c52decdf`),
  its `OVMF_CODE_4M.secboot.fd`
  (`1a46295574430cfb7f825ee3e4dc64b052acbef08e310377ed7c64cb757a9dc1`).
- **The two empty stores** are the same bytes
  (`5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e`), so
  one enrolled store serves both arms; the lab asserts it.

## Method

The ignored test
`early_stop::atomos_s_ovmf_never_stops_before_the_kernel_where_debian_s_does`
(`crates/atomos-cli/tests/qemu/early_stop.rs`), run through `vm-qemu.sh`
in a user unit of its own:

```console
$ vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- \
    --ignored --exact early_stop::atomos_s_ovmf_never_stops_before_the_kernel_where_debian_s_does --nocapture
```

- One run makes 2,500 starts on each firmware, numbered; start *n* on
  atomos's OVMF where *n* is even and on Debian's where it is odd, so the
  arms take turns start by start; 40 machines at once. The measurement
  takes two runs and adds their counts; each run says its counts so far
  every 500 starts, so that a run cut short still adds what it counted.
- A start reached the kernel when its serial line said `Linux version`;
  one that did not while a boot is given its time, the test kit's
  `Timeout::Boot` -- five minutes, the firmware's watchdog's -- is a stop.
  A wait cut because QEMU ended or the machine halted counts as a start
  that failed, not as a stop.
- A machine that reached its kernel ran on until its init's first line,
  `systemd[1]:` (five minutes at most), then was stopped: by that line the
  kernel has made its first audit record and run its own start, clearing
  its memory as the study's machines did. A start that reached its kernel
  counts as reached whatever its console showed after it; the test kit's
  judgement of the console, which a machine says as it ends, stays in the
  run's log.
- Run 4 ran the program before it was so: 10,000 starts asked for, no
  start begun after 120 minutes; a start without its kernel's line in
  90 s watched 300 s more; a machine that reached its kernel held until
  its first audit record and 8 s more. On its figures the classification
  is the same: every start of it that reached its kernel did so in
  169.6 s, and every stop said nothing for 390 s.
- The times to the kernel are said at their median, their 99th percentile
  and their most. Runs 4 to 6 took the first two by the nearest lower
  rank, which is the figures below; the program now takes them from
  `atomos_statistics::Sample` (the median, and Hyndman and Fan's eighth
  quantile), as every other measurement does (2026-12-30, decision 0343),
  so a run taken again may say them a few hundredths of a second apart.
  The counts, which the answer rests on, are the same either way.

## Results

| Run (VM) | Arm | Starts | Reached the kernel | Stopped | Failed to start | The kernel at the median, p99, the slowest |
| --- | --- | --- | --- | --- | --- | --- |
| 5 (atomos-build11) | atomos's OVMF | 2,500 | 2,500 | **0** | 0 | 14.59 s, 42.37 s, 55.00 s |
| | Debian's `ovmf 2025.02-8+deb13u1` | 2,500 | 2,493 | **7** | 0 | 14.80 s, 44.91 s, 60.27 s |
| 6 (atomos-build19) | atomos's OVMF | 2,500 | 2,500 | **0** | 0 | 16.30 s, 47.50 s, 73.83 s |
| | Debian's | 2,500 | 2,490 | **10** | 0 | 16.70 s, 46.10 s, 71.79 s |
| 5 and 6 | atomos's OVMF | 5,000 | 5,000 | **0** | 0 | |
| | Debian's | 5,000 | 4,983 | **17** | 0 | |
| 4 (atomos-build13) | atomos's OVMF | 4,408 | 4,408 | **0** | 0 | 14.62 s, 57.93 s, 169.58 s |
| | Debian's | 4,407 | 4,386 | **21** | 0 | 14.69 s, 56.42 s, 169.60 s |

Runs 5 and 6 made their 5,000 starts each in 3,876 s and 4,233 s and
ended green. Debian's stops, by start: run 5, 41, 463, 1071, 1097, 1343,
2163, 2999; run 6, 133, 605, 895, 1047, 1725, 1737, 1767, 3465, 4659,
4691; run 4, 121, 275, 399, 439, 601, 603, 607, 625, 633, 713, 847, 1441,
1977, 5955, 5959, 6101, 6389, 6411, 6477, 6509, 6791. The lines the runs
wrote at their ends:

```text
MEASURED 0548: one run of the 2 the measurement adds, 5000 starts in 3876 s, 40 at once
MEASURED 0548 atomos's OVMF: 2500 starts, 2500 reached the kernel, 0 stopped, 0 failed to start; the kernel at median 14.59 s, p99 42.37 s, max 55.00 s
MEASURED 0548 Debian's ovmf 2025.02-8+deb13u1: 2500 starts, 2493 reached the kernel, 7 stopped, 0 failed to start; the kernel at median 14.80 s, p99 44.91 s, max 60.27 s
MEASURED 0548: one run of the 2 the measurement adds, 5000 starts in 4233 s, 40 at once
MEASURED 0548 atomos's OVMF: 2500 starts, 2500 reached the kernel, 0 stopped, 0 failed to start; the kernel at median 16.30 s, p99 47.50 s, max 73.83 s
MEASURED 0548 Debian's ovmf 2025.02-8+deb13u1: 2500 starts, 2490 reached the kernel, 10 stopped, 0 failed to start; the kernel at median 16.70 s, p99 46.10 s, max 71.79 s
MEASURED 0548 atomos's OVMF: 4408 starts, 4408 reached the kernel (12 after 90 s), 0 stopped, 0 failed to start; the kernel at median 14.62 s, p99 57.93 s, max 169.58 s
MEASURED 0548 Debian's ovmf 2025.02-8+deb13u1: 4407 starts, 4386 reached the kernel (9 after 90 s), 21 stopped, 0 failed to start; the kernel at median 14.69 s, p99 56.42 s, max 169.60 s
```

## Interpretation

- **The stop is gone with the resend.** At Debian's rate beside it in
  runs 5 and 6, 17 in 5,000, the chance of no stop in 5,000 starts is
  (1 - 17/5,000) to the 5,000th power, 4.0 in a hundred million; at the
  study's 0.28 %, 8.2 in ten million. By the rule of three, atomos's rate
  is below 0.06 % at 95 % confidence: about a sixth of Debian's here.
  With run 4 -- 38 stops of Debian's in 9,407 starts, none of atomos's in
  9,408 -- the bound is 0.032 %.
- **The same moments.** The arms took turns start by start, so each
  spell of load fell on both: Debian's stops came in spells (three in
  starts 1725 to 1767 of run 6, five in starts 601 to 633 of run 4), as
  the study found them, and atomos's starts between them all spoke.
- **No cost.** The kernel's times are the same within half a second at
  the median and within three seconds at the 99th percentile in every
  run; the slowest of run 4, 170 s, is its VM's load, beside the other
  lanes' work.
- **Debian's rate follows the load:** 0.28 % in run 5 and 0.40 % in run
  6, its VM the busier, and 0.48 % in run 4, whose VM carried 5.71
  runnable tasks a core as it began.

## Limits

- Three runs, on three VMs, one day: the study found its stops in spells,
  so a rate from these runs indicates a size, not a law; what they prove
  is the comparison -- the same load, the same moments, the two
  firmwares.
- The two firmwares differ by more than the resend: atomos's is edk2's
  main branch of 2026-12-16, Debian's edk2-stable202502 with Debian's
  patches. The study's mechanism (§2 of its report: the start-up IPI lost
  while a processor was in system management mode) and edk2's own
  injector of a lost IPI name the resend as the cause; this lab does not
  isolate it.
- No machine state is read at a stop (the study's lab did that); a stop
  here is a kernel that never spoke.
- The firmware measured (`bb9e045e...`) is no longer the pin's. Its
  build generated edk2's code in parallel, which made `IScsiDxe`'s buffer
  for `PcdEntryPointOverrideDefaultValue` 3 bytes long in some builds and
  4 in others; the recipe now generates it in one worker
  (`atomos_modulekit::recipes::Ovmf::AUTOGEN_WORKERS`), and the pin names
  the 4-byte build (`4de440e3...`). Both builds come from the same sources
  and switches, and both hold the value `"no"`; the buffer's length is all
  that differs, so this record holds for the firmware pinned now.
