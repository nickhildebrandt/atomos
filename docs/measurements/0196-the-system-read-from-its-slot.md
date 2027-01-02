# 0196 — The system read from its slot: block size, zstd level, the initramfs and FEC again

**Date:** 2026-12-22
**Question:** Three of the image's packing parameters were measured while
the system lay in the UKI and was read from RAM: squashfs's block size of
128 KiB ([Q-024](../QUESTIONS.md), [measurement 0005](0005-block-size.md)),
zstd's level 15 ([decisions 0006](../decisions/0006-zstd-encoder.md) and
[0008](../decisions/0008-link-libzstd.md)) and the uncompressed initramfs
([measurement 0007](0007-the-initramfs-compressor.md)). Since [decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md) the system
is read from a slot of 8 GiB through dm-verity with FEC, and squashfs stays
([measurement 0092](0092-erofs-or-squashfs.md)). Do the three still hold
when a booted machine reads its system from a disk -- its image's size,
the build's time, the boot to `multi-user.target` and to the desktop, the
cold start of large programs, a random 4 KiB read of the system, and the
page cache after the boot? And what does FEC cost, recorded only?
**Answer:** **The block size no longer holds; the level and the stored
initramfs do; FEC costs nothing measurable at run time.** At **64 KiB** a
random 4 KiB read that misses the page cache takes **28 to 36 % less time**
in the median than at 128 KiB (paired by round: 0.64, 0.72 and 0.68 of it on
the desktop, the gateway and the server), reads **41 to 46 % fewer bytes** from
the disk (35 to 40 instead of 63 to 69 KiB) and grows the page cache by **32
to 36 % less** (55 to 79 instead of 83 to 115 KiB); the boot reads 12 to 15 % less
of the slot and leaves 4 to 14 MiB less in the page cache. It costs **1.9 to
3.6 % more image** (5 to 18 MB), which since decision 0061 is disk and
download, not memory -- the argument of measurement 0005 was RAM. 256 KiB
reads 1.1 to 1.6 times slower than 128 KiB, a mebibyte 3.7 to 4.9 times. No
block size from 64 to 256 KiB moved the boot, or a program's cold start
to its version (`--version` and the like: the program and its libraries
loaded, little of either run), beyond the spread of a shared build
machine; a mebibyte made those starts 1.3 to 3.4 times slower. A
program's start to readiness -- its first window, its serving -- is not
measured. **The level** does not change the read
(level 12 and 19 read in 0.86 to 1.00 of level 15's time, paired, all
within the spread): level
19 saves 0.6 to 1.1 % for 1.7 to 2.1 times the packing, level 12 costs 2.6
to 5.0 % and packs in half to two thirds of the time -- 15 stays. **The initramfs compressed** with zstd
makes the UKI 3.3 MB smaller (7.6 %, on the desktop 15.9 %), costs 1.3 to
2.6 s of every build, and gains no boot time measurable here -- stored
stays. **FEC** is 0.80 % of the image (the parity doubles the verity
partition, 2.1 to 4.0 MB), costs no build time measurable, and the same
image read without it read no faster. **Found on the way: dm-verity hashed
with the kernel's generic SHA-256**, not its SHA-NI driver, because
`sha256-ssse3` was not in the initramfs when `atomos-init` loaded dm-verity;
loaded first, it took 10 to 26 % off the median random read at 128 KiB
(roadmap M15.87, since done). Nothing is changed
here; the recommendation is the owner's to decide ([below](#recommendation)).
**Amended 2026-12-24:** decided: **64 KiB** (D-20261222-2056-14, decided
by the coordinator under the owner's delegation; [Q-024](../QUESTIONS.md)
amended, roadmap M15.119). The start to readiness this record left out is
[measurement 0350](0350-a-program-s-start-to-readiness-by-block-size.md).

---

## Input

- `atomos` of develop `73472ece6` (2026-12-22) with benchgate's timeline
  (`ATOMOS_TIMINGS`, roadmap M15.49) applied, release binaries, built on the
  build VM for each campaign; a scratch patch, never committed, makes the
  packing a run's environment ([appendix](#appendix-the-scratch-patches-and-the-driver)).
- Three reference machines, each built from the repository's own fixtures:

  | Machine | Configuration | Root image at 128 KiB, level 15 | UKI |
  | --- | --- | --- | --- |
  | gateway | `examples/office`, `gw01` (PPPoE uplink, Kea, Unbound, nftables, XDP, a ZFS pool) | 307,130,368 B | 43,471,632 B |
  | server | `examples/office`, `files` (a ZFS pool, `/srv`) | 263,282,688 B | 43,420,944 B |
  | desktop | `crates/atomos-cli/data/machines/bounded` with `desktop: users: [ada]`, the release's manual and desktop | 501,293,056 B | 20,733,712 B |

  Each with an operator test (`tests:`) that runs `atomos-testd read-cost`
  ([the test daemon](../boot/testd.md#what-reading-the-system-costs)), and
  every other claim left out by the `atomos.left-out` credential, so that
  the daemon asks nothing else first. The machine's own settings bind its
  networks to its cards, as an installed machine's do.
- The programs started cold, each to say its version and end -- the
  program and its libraries loaded and little of either run, not a start
  to readiness: on the gateway `kea-dhcp4 -V`, `unbound -V`,
  `vim.basic --version`; on the server `zfs version`, `journalctl
  --version`, `perl -v`; on the desktop `atomos-text-editor --version`,
  `atomos-clocks --version`, `journalctl --version`.
- The guest: Debian's kernel `6.12.122+deb13-amd64`, systemd 257, OVMF
  `2025.02-8+deb13u1` with the test's own Secure Boot keys enrolled, swtpm
  `0.7.1`, QEMU `10.0.13`, KVM with `-cpu host`, two processors, 3 GiB.

## Hardware

Three Azure build VMs of the same size (`atomos-build`, `atomos-build3`,
`atomos-build8`): AMD EPYC 9V45, 64 virtual processors, 125 to 251 GiB, a
local NVMe RAID 0 under XFS, Debian 13 with kernel
`6.12.122+deb13-cloud-amd64`. **Not idle:** other lanes built and tested
on them throughout; the one-minute load named with each run went from 25
to 340. One machine per VM, so a comparison never crosses VMs.

## Method

1. **Builds.** Each run copies a seed cache by reflink and builds the
   machine with `atomos build`, every package step from the cache and the
   image packed afresh -- the packing is not a cached step. Timed by
   benchgate's timeline alone, the one build-time instrument (its phases
   "Compress root filesystem" and "Assemble initramfs and unified kernel
   image"), with the host's load. The harness as committed gives the build's
   time as the timeline's route whole (`timeline-ms`); the runs of this
   record were also timed by a wall clock around the build, a second
   instrument since removed, whose column is left out here: every step but
   the two phases came from the cache, so the phases are what the packing
   moves. The sizes are of the build's output.
2. **Boots.** The built disk is copied by reflink, let go from the host's
   page cache (`posix_fadvise(POSIX_FADV_DONTNEED)`), and booted with fresh
   pool disks and a TPM of its own -- a first start every time, the slot
   read from the host's disk. The test image is the build's with the test
   daemon's layer appended (decision 0065).
3. **`read-cost` in the guest**, as root, once the default target is active:
   - the boot, as systemd timed it on the kernel's monotonic clock
     (`UserspaceTimestampMonotonic` -- the kernel and `atomos-init` -- and
     the moment `multi-user.target` was entered), the desktop's moment from
     the compositor's line on the console, and the time before the kernel:
     the host's time from QEMU's start to the report less the guest's
     uptime at the report -- the firmware, the loader and the UKI's load;
   - the page cache after the boot (`Cached` of `/proc/meminfo`) and what
     the dm-verity device has read since the kernel started;
   - each program three times, the page cache, dentries and inodes dropped
     before each (`drop_caches`); the median of the three;
   - 2,048 random reads of 4 KiB over the regular files under `/usr` of the
     system's layer, by a seeded generator (seed 1), so that every packing
     of the same tree is asked the same pages, at most one per mebibyte of
     a file and none in a file a process maps; the cache dropped first, each
     read a miss, timed alone; the reading thread's processor time
     (`schedstat`; dm-verity hashes in a kernel worker, so this is the
     decompression's and the file system's), the page cache's growth and
     the device's reads over all 2,048.
4. **Interleaved rounds.** Each round builds and boots every variant once,
   in the same order; five rounds. A shared machine's load drifts over
   every variant alike. Comparisons are given two ways: the median of the
   five, and the median of the five per-round ratios against the stock
   packing of the same round ("paired").
5. **The first campaign**: block size 64, 128, 256 and 1,024 KiB at zstd
   levels 12, 15 and 19 (twelve variants), the initramfs compressed (zstd
   at level 19 after an uncompressed early archive for the microcode), and
   the parity written as zeros of its size (`noparity`, builds only).
6. **The second campaign**, after the first showed the generic hash: the
   stock packing again, the SHA-NI driver loaded before dm-verity at 64,
   128 and 256 KiB, and the same image read without FEC -- a command-line
   word the scratch `atomos-init` reads to load dm-verity's table without
   its parity. The desktop's and the server's without-FEC runs went in a
   third run with a control of their own (`again2`).

A run's driver and its patches are [in the appendix](#appendix-the-scratch-patches-and-the-driver),
verbatim. The harness is `crates/atomos-cli/tests/qemu/slot_reads.rs`
(ignored; run with `--ignored`), the guest's half `atomos-testd read-cost`.

## Results

### Size

Bytes of the root image, and against 128 KiB at level 15:

| Block, level | gateway | server | desktop |
| --- | --- | --- | --- |
| 64 KiB, 12 | 321,650,688 (+4.7 %) | 273,317,888 (+3.8 %) | 539,340,800 (+7.6 %) |
| 64 KiB, 15 | 314,171,392 (+2.3 %) | 268,283,904 (+1.9 %) | 519,327,744 (+3.6 %) |
| 64 KiB, 19 | 311,709,696 (+1.5 %) | 266,575,872 (+1.3 %) | 513,703,936 (+2.5 %) |
| 128 KiB, 12 | 317,337,600 (+3.3 %) | 270,135,296 (+2.6 %) | 526,561,280 (+5.0 %) |
| **128 KiB, 15** | **307,130,368** | **263,282,688** | **501,293,056** |
| 128 KiB, 19 | 304,979,968 (-0.7 %) | 261,828,608 (-0.6 %) | 495,976,448 (-1.1 %) |
| 256 KiB, 12 | 312,061,952 (+1.6 %) | 266,137,600 (+1.1 %) | 512,241,664 (+2.2 %) |
| 256 KiB, 15 | 302,080,000 (-1.6 %) | 259,473,408 (-1.4 %) | 488,054,784 (-2.6 %) |
| 256 KiB, 19 | 300,191,744 (-2.3 %) | 258,183,168 (-1.9 %) | 483,098,624 (-3.6 %) |
| 1 MiB, 12 | 302,579,712 (-1.5 %) | 258,740,224 (-1.7 %) | 497,418,240 (-0.8 %) |
| 1 MiB, 15 | 301,760,512 (-1.7 %) | 258,101,248 (-2.0 %) | 495,300,608 (-1.2 %) |
| 1 MiB, 19 | 288,968,704 (-5.9 %) | 249,380,864 (-5.3 %) | 462,114,816 (-7.8 %) |

A mebibyte at level 15 is larger than 256 KiB on the desktop: zstd chooses
its parameters by the input's size, and above 256 KiB level 15 takes the
table of larger inputs, whose strategy at 15 searches less.

The verity partition grows and shrinks with the image (4.88 MB on the
gateway at 128 KiB, level 15). Its parity, two roots over 253 blocks:

| | gateway | server | desktop |
| --- | --- | --- | --- |
| image blocks | 74,983 | 64,278 | 122,386 |
| hash tree blocks | 592 | 508 | 966 |
| parity blocks | 598 (2,449,408 B) | 514 (2,105,344 B) | 976 (3,997,696 B) |
| verity partition | 4,878,336 B | 4,190,208 B | 7,958,528 B |
| parity / image | 0.80 % | 0.80 % | 0.80 % |

The UKI: 43,471,632 against 40,170,256 B on the gateway (-3,301,376 B,
-7.6 %), 43,420,944 against 40,119,568 on the server (-7.6 %), 20,733,712
against 17,432,848 on the desktop (-15.9 %) with the initramfs compressed.

### Build

Medians of five, seconds; the packing phase and the UKI's from the timeline:

| | gateway pack | server pack | desktop pack | gateway UKI | server UKI | desktop UKI |
| --- | --- | --- | --- | --- | --- | --- |
| level 12 (64 to 256 KiB, n = 15) | 1.56 | 1.32 | 2.98 | | | |
| level 15 (n = 15) | 2.79 | 1.92 | 6.00 | | | |
| level 19 (n = 15) | 5.79 | 3.82 | 9.98 | | | |
| 128 KiB, 15 | 2.13 | 2.46 | 6.00 | 0.11 | 0.10 | 0.04 |
| initramfs compressed | 3.29 | 3.11 | 6.08 | 1.41 | 2.69 | 1.96 |
| parity as zeros | 3.09 | 2.87 | 6.13 | 0.12 | 0.13 | 0.04 |

The block size moves the packing within the spread (at level 15, n = 5,
gateway, server, desktop: 64 KiB 2.79, 1.92, 5.00 s; 128 KiB 2.13, 2.46,
6.00 s; 256 KiB 3.49, 1.70, 6.63 s; a mebibyte 2.82, 2.13, 4.56 s). The parity is computed on every core at once and is
lost in the spread: the builds that wrote zeros in its place packed no
faster than the stock ones. By its arithmetic -- two multiplications in
GF(2^8) for each byte it covers -- it is about a processor-second for 500
MB, an estimate, not a measurement.

### Boot

Times are medians over every level (n = 15 per block size), in seconds;
the slot read and the page cache are level 15's (n = 5). The boot is
dominated by what the machine starts, not by how its system is packed:

| | kernel and `atomos-init` | `multi-user.target` | desktop | before the kernel | slot read by the boot | page cache after it |
| --- | --- | --- | --- | --- | --- | --- |
| gateway 64 KiB | 2.50 | 37.2 | | 4.99 | 44.7 MiB | 161 MiB |
| gateway 128 KiB | 3.17 | 39.1 | | 6.75 | 51.0 MiB | 166 MiB |
| gateway 256 KiB | 3.65 | 40.2 | | 6.81 | 63.9 MiB | 178 MiB |
| gateway 1 MiB | 4.69 | 41.2 | | 8.59 | 145 MiB | 227 MiB |
| server 64 KiB | 3.17 | 7.63 | | 5.78 | 31.5 MiB | 120 MiB |
| server 128 KiB | 3.51 | 6.91 | | 4.76 | 37.1 MiB | 124 MiB |
| server 256 KiB | 4.60 | 8.70 | | 5.37 | 48.7 MiB | 132 MiB |
| server 1 MiB | 6.00 | 11.0 | | 8.16 | 121 MiB | 164 MiB |
| desktop 64 KiB | 2.87 | 7.49 | 8.92 | 4.77 | 44.9 MiB | 158 MiB |
| desktop 128 KiB | 4.23 | 10.3 | 12.3 | 7.86 | 52.1 MiB | 172 MiB |
| desktop 256 KiB | 2.96 | 7.75 | 9.05 | 5.21 | 65.3 MiB | 189 MiB |
| desktop 1 MiB | 2.91 | 8.84 | 10.3 | 4.80 | 152 MiB | 278 MiB |

The slot read and the page cache are the same in every round to a tenth of
a mebibyte; the times are not, and from 64 to 256 KiB they do not order
themselves. Paired by round, `multi-user.target` at 64 KiB is 1.00, 0.94
and 0.86 of 128 KiB's on the gateway, the server and the desktop -- within
spreads as wide as 0.44 to 2.89 (the server's).

The gateway's 37 to 42 s are its own: with no PPPoE concentrator on its
uplink, `NetworkManager-wait-online` waits its 30 s before
`network-online.target`, which `multi-user.target` waits for. Every
service the gateway runs was started by 13 s.

The initramfs compressed, paired: kernel and `atomos-init` 1.28, 1.19 and
1.18 times as long, before the kernel 1.37, 1.08 and 0.79 -- no gain the
spread shows. The firmware hashes the UKI for Secure Boot and the TPM; 3.3
MB less of it is some tens of milliseconds, below what a shared machine
shows.

### Programs started cold, to their version

Each program run to say its version and end, not to readiness. Median of
three starts per boot, median over the boots of every level (n
= 15 per block size), milliseconds:

| | 64 KiB | 128 KiB | 256 KiB | 1 MiB |
| --- | --- | --- | --- | --- |
| gateway `kea-dhcp4 -V` | 61.9 | 63.9 | 87.0 | 140 |
| gateway `unbound -V` | 26.3 | 26.0 | 34.5 | 69.4 |
| gateway `vim.basic --version` | 43.8 | 41.6 | 45.2 | 55.4 |
| server `zfs version` | 24.0 | 22.2 | 36.5 | 72.6 |
| server `journalctl --version` | 20.9 | 19.1 | 31.3 | 64.5 |
| server `perl -v` | 19.9 | 19.8 | 22.1 | 30.0 |
| desktop `atomos-text-editor --version` | 271 | 299 | 249 | 471 |
| desktop `atomos-clocks --version` | 215 | 233 | 207 | 327 |
| desktop `journalctl --version` | 32.9 | 35.2 | 39.2 | 88.8 |

A start to the version loads a program and its libraries and runs little
of either, reading them mostly in order, so a larger block wastes little
until it is large; 64 and 128 KiB are alike, 256 KiB
is slower on the pool machines, a mebibyte 1.3 to 3.4 times as slow.

### Random reads

The first campaign, medians of five, microseconds per 4 KiB read that
misses the page cache, and what one read takes from the disk and adds to
the cache:

| | p50 | p90 | p99 | processor | disk | page cache |
| --- | --- | --- | --- | --- | --- | --- |
| gateway 64 KiB | 422 | 566 | 1,269 | 408 | 34.8 KiB | 57.1 KiB |
| gateway 128 KiB | 570 | 872 | 1,407 | 349 | 63.2 KiB | 89.3 KiB |
| gateway 256 KiB | 906 | 1,296 | 4,408 | 575 | 121 KiB | 138 KiB |
| gateway 1 MiB | 1,991 | 3,092 | 4,821 | 905 | 496 KiB | 266 KiB |
| server 64 KiB | 377 | 568 | 1,393 | 241 | 37.3 KiB | 54.5 KiB |
| server 128 KiB | 557 | 818 | 1,809 | 355 | 69.1 KiB | 83.5 KiB |
| server 256 KiB | 853 | 1,284 | 2,501 | 439 | 135 KiB | 127 KiB |
| server 1 MiB | 2,735 | 4,778 | 7,164 | 1,070 | 553 KiB | 234 KiB |
| desktop 64 KiB | 416 | 616 | 2,955 | 261 | 39.8 KiB | 78.5 KiB |
| desktop 128 KiB | 618 | 959 | 3,795 | 379 | 67.3 KiB | 115 KiB |
| desktop 256 KiB | 719 | 1,025 | 3,155 | 378 | 117 KiB | 173 KiB |
| desktop 1 MiB | 2,618 | 4,050 | 6,375 | 1,187 | 586 KiB | 418 KiB |

All at level 15. Paired by round against 128 KiB, the median read:

| | gateway | server | desktop |
| --- | --- | --- | --- |
| 64 KiB | 0.72 (0.66 to 1.20) | 0.68 (0.51 to 0.94) | 0.64 (0.50 to 1.05) |
| 256 KiB | 1.63 (1.35 to 3.06) | 1.60 (1.38 to 2.03) | 1.11 (0.96 to 1.84) |
| 1 MiB | 3.75 (3.22 to 7.87) | 4.88 (4.50 to 9.14) | 4.23 (2.86 to 5.77) |
| level 12 | 0.97 (0.71 to 1.40) | 1.00 (0.69 to 1.82) | 0.92 (0.62 to 1.27) |
| level 19 | 0.95 (0.62 to 1.67) | 0.86 (0.69 to 2.01) | 0.89 (0.65 to 1.35) |
| initramfs compressed | 0.98 (0.84 to 1.64) | 1.08 (0.97 to 1.44) | 1.04 (0.88 to 1.33) |

What a read costs is the block it decompresses. The disk's bytes per read
are about one compressed block -- at the gateway's ratio in measurement
0092, 0.48, 61 KiB of a 128 KiB block -- and the hash tree's blocks above
it. The page cache grows
by the pages of the file the decompressed block holds: squashfs fills them
all.

### dm-verity's hash, and FEC

Every boot's kernel said `device-mapper: verity: sha256 using shash
"sha256-generic"`. Debian builds SHA-NI's driver as a module,
`arch/x86/crypto/sha256-ssse3.ko`, which the initramfs did not carry
(`deliver::FOR_THE_DISKS`); dm-verity takes the best driver there is when
its table is loaded and keeps it. Measurement 0092 timed the kernel's
hashing with `sha256-ni`, so its 130 microseconds a random read assumed a
driver the machine did not use. Roadmap M15.87 has since mended it: the
build carries the SHA-256 drivers the kernel's crypto API asks for, and
`atomos-init` loads them before dm-verity's table, so that a machine hashes
with the best its processor has; what follows is the state measured.

The second campaign, paired by round against the stock packing of the same
round, the median read:

| | gateway | server | desktop |
| --- | --- | --- | --- |
| SHA-NI, 128 KiB | 0.74 (0.69 to 0.78) | 0.90 (0.77 to 1.17) | 0.76 (0.59 to 0.82) |
| SHA-NI, 64 KiB | 0.72 (0.38 to 0.83) | 0.65 (0.61 to 0.82) | 0.62 (0.43 to 0.94) |
| SHA-NI, 256 KiB | 1.20 (0.90 to 1.48) | 1.05 (0.96 to 1.77) | 1.18 (0.78 to 1.70) |
| without FEC, 128 KiB | 0.99 (0.96 to 1.54) | 0.95 (0.56 to 1.15) | 1.04 (0.92 to 1.13) |

With SHA-NI the kernel said `sha256 using shash "sha256-ni"`. The reading
thread's processor time did not fall (1.01 of the control's on the
desktop; 1.33, 1.04 to 1.93, on the server, which this measurement does not
explain): the hashing is a kernel worker's, not the reading thread's.
With SHA-NI on both sides, 64 KiB against 128 KiB paired: 0.95 (0.49 to
1.17) on the gateway, 0.72 (0.62 to 0.84) on the server, 0.76 (0.57 to
1.15) on the desktop -- the smaller block keeps most of its lead where the
hash costs less. The gateway's boot looked shorter with SHA-NI (kernel and
`atomos-init` 0.62 of the control's), but so did its time before the kernel
(0.58), which the hash cannot reach: its controls ran under more load, and
the boot's gain is not shown here.

The server's and the desktop's runs without FEC are paired against a
control of their own third run (`again2`), the gateway's against its
second campaign's. FEC's decoding is entered only where a block's hash
does not match (`verity_fec_decode` from dm-verity's error path), so a
sound disk never runs it; the same image read without the parity read no
faster, and `MemAvailable` after the boot was the same to 2 MiB (2,412
against 2,410 on the gateway, 2,488 against 2,489 on the server, 2,503
against 2,502 on the desktop).

## What it means

**The price measurement 0005 put on 128 KiB has changed side.** 0005 found
256 KiB 5.7 % smaller and chose 128 KiB because a random read decompresses
half as much, at 1.5 MB of RAM for an image held in RAM. The image is no
longer in RAM: its size is now a slot's room and an update's download. On
the three machines, 64 KiB is 1.9 to 3.6 % larger -- 5 to 18 MB, 0.06 to
0.2 % of the 8 GiB slot, which the largest plausible system (measurement
0092: 5.0 GiB, at most 6.8) still fits at 3.6 % more -- and every read that
misses the cache does about two thirds of 128 KiB's work and reads half the
bytes, for the life of the machine. That is 0005's own principle,
*compressed once, read countless times*, applied to today's numbers.

**What the block size does not move**: the boot and the programs' cold
starts to their version, from 64 to 256 KiB. They read mostly in order and
start little that is not in the page cache already; a start to readiness,
which runs far more of a program, is not measured here; the gain is in the random reads of
a running machine -- a database's files, a package's data, a search
through `/usr` -- and in the memory the page cache keeps.

**The level** is a size-for-build-time choice only; decompression speed
does not depend on it here. 15 is where the curve bends: 19 saves 1 % for
twice the packing, 12 costs 3 to 5 %.

**The initramfs** holds `atomos-init`, the disk drivers (already xz) and
the rescue shell since the system left it; compressing it buys 3.3 MB of
an ESP of 1 GiB and no boot time, and costs 1.3 to 2.6 s a build.

**FEC** costs 0.8 % of the image in the verity partition, which has room
for it many times over (256 MiB), no build time measurable, and nothing
at run time.

**The hash** is the cheapest gain found: SHA-NI's driver in the initramfs,
loaded before dm-verity, takes 10 to 26 % off a random read at 128 KiB,
and hashes every block the boot reads as well.

## Recommendation

For the owner; no parameter is changed by this record.

1. **Q-024 again: 64 KiB.** A random read in 28 to 36 % less time (1.4 to
   1.6 times as fast), 41 to 46 % fewer bytes read, a third less page cache
   grown, for 1.9 to 3.6 % more image. 128 KiB
   was right for an image in RAM.
2. **dm-verity with SHA-NI**: `sha256-ssse3` in the initramfs's drivers and
   loaded before dm-verity, as every hash driver the processor accelerates
   should be. Not a packing parameter but an omission: a block of its own,
   roadmap M15.87 (verityhash), since done.
3. **Level 15 and the stored initramfs stay**; **FEC stays** (decided; its
   cost is recorded above).

## What is not measured here

- **A program's start to readiness.** Every cold start here is a run to
  the program's version and its end: the program and its libraries
  loaded, little of either run. A start to the first window or to serving
  reads far more of a program, and more of it out of order -- where a
  smaller block would gain more, if the random reads above are a guide;
  not measured.
- **32 KiB and below.** The trend from 256 to 64 KiB suggests smaller still
  reads faster and grows the image faster; not asked, not measured.
- **Real hardware.** The disk is a file on the build VM's NVMe through
  virtio; a laptop's NVMe has its own latency, and its processor its own
  hash speed. The ratios between packings are what carries over.
- **A quiet machine.** Every time here is a shared build VM's, the load
  named with each run; the deterministic quantities -- sizes, bytes read,
  page cache -- are exact, the times are good to their spreads.
- **The same pages on the desktop.** The draw leaves out the files a
  process maps before it draws, so the pages asked shift with the mapped
  set. The gateway mapped the same 149 files in every boot and the server
  119 (one boot 120, outside `/usr`'s files), so each asked the same pages
  every time; the desktop mapped 280 to 290 and drew over 19,111 to 19,118
  files -- the same distribution of pages, not the same pages.
- **The time before the kernel exactly.** The host stamps the report's end
  when it has crossed the serial line, after the guest read its uptime; the
  report's transfer is in "before the kernel", alike for every packing.
- **The bytes per read alone.** The disk's bytes, the page cache's growth
  and the processor time are taken over the 2,048 reads with the opening of
  each file -- its path walked and its inode read after the cache was
  dropped -- among them.
- **EROFS** (measurement 0092, decided).

## Raw numbers

Every round of every variant: the build's packing phase, the host's
one-minute load when the build and the boot began, the boot's times, the
random reads' percentiles and processor time, and the median of each
program's three cold starts. The sizes, the slot's reads and the page cache
are in the tables above; they did not vary between rounds by more than a
tenth of a mebibyte.

### desktop

| variant | round | pack s | load at build | load at boot | before kernel s | init s | multi-user s | desktop s | p50 us | p90 us | p99 us | CPU/read us | atomos-clocks ms | atomos-text-editor ms | journalctl ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| again-b128l15 | 1 | 6.13 | 57.0 | 70.3 | 4.95 | 5.50 | 9.24 | 10.2 | 416 | 655 | 3,230 | 244 | 160 | 165 | 21.1 |
| again-b128l15 | 2 | 8.68 | 95.9 | 123 | 6.46 | 4.80 | 10.4 | 12.0 | 677 | 1,011 | 3,441 | 373 | 262 | 351 | 49.1 |
| again-b128l15 | 3 | 6.23 | 340 | 293 | 7.02 | 4.64 | 10.1 | 11.7 | 661 | 1,055 | 3,698 | 352 | 248 | 330 | 39.4 |
| again-b128l15 | 4 | 6.87 | 135 | 126 | 5.66 | 2.99 | 8.13 | 9.63 | 668 | 1,135 | 5,263 | 370 | 236 | 341 | 35.1 |
| again-b128l15 | 5 | 5.70 | 95.5 | 97.4 | 8.36 | 4.76 | 11.1 | 12.8 | 623 | 1,003 | 3,785 | 494 | 222 | 309 | 39.1 |
| again2-b128l15 | 1 | 6.51 | 92.6 | 101 | 8.35 | 5.27 | 11.6 | 13.5 | 618 | 986 | 3,697 | 488 | 244 | 273 | 44.9 |
| again2-b128l15 | 2 | 6.60 | 132 | 138 | 8.30 | 4.21 | 10.6 | 12.0 | 665 | 1,053 | 4,200 | 467 | 254 | 340 | 44.5 |
| again2-b128l15 | 3 | 7.41 | 115 | 111 | 4.63 | 4.05 | 9.18 | 10.3 | 505 | 763 | 2,558 | 282 | 155 | 245 | 30.4 |
| again2-b128l15 | 4 | 5.74 | 74.1 | 75.1 | 4.76 | 3.72 | 8.58 | 9.98 | 587 | 926 | 2,751 | 332 | 216 | 291 | 31.6 |
| again2-b128l15 | 5 | 5.13 | 62.8 | 66.0 | 4.51 | 2.54 | 6.85 | 7.87 | 516 | 863 | 6,658 | 301 | 148 | 224 | 29.6 |
| b1024l12 | 1 | 3.54 | 59.6 | 66.0 | 6.88 | 5.14 | 10.9 | 12.6 | 2,565 | 4,524 | 7,949 | 1,107 | 301 | 475 | 92.2 |
| b1024l12 | 2 | 2.57 | 33.7 | 36.6 | 4.54 | 2.43 | 7.61 | 9.41 | 2,452 | 4,442 | 12,094 | 1,084 | 471 | 474 | 106 |
| b1024l12 | 3 | 2.46 | 115 | 112 | 8.55 | 4.77 | 11.4 | 13.3 | 2,635 | 4,000 | 6,496 | 1,209 | 350 | 540 | 94.8 |
| b1024l12 | 4 | 2.25 | 83.1 | 80.9 | 5.21 | 2.73 | 7.78 | 9.27 | 3,442 | 5,660 | 8,868 | 1,437 | 296 | 310 | 54.7 |
| b1024l12 | 5 | 3.51 | 189 | 187 | 6.52 | 4.78 | 10.9 | 13.0 | 3,663 | 5,787 | 10,094 | 1,533 | 488 | 563 | 103 |
| b1024l15 | 1 | 2.92 | 57.6 | 53.8 | 7.84 | 3.97 | 10.1 | 11.9 | 2,670 | 4,050 | 7,298 | 1,243 | 427 | 478 | 100 |
| b1024l15 | 2 | 4.56 | 79.8 | 88.8 | 8.92 | 4.51 | 11.1 | 13.2 | 2,618 | 4,093 | 6,375 | 1,187 | 327 | 471 | 134 |
| b1024l15 | 3 | 5.39 | 83.1 | 87.9 | 4.69 | 2.86 | 9.10 | 11.2 | 2,686 | 4,197 | 8,278 | 1,274 | 414 | 523 | 83.7 |
| b1024l15 | 4 | 4.91 | 49.7 | 46.8 | 4.39 | 3.98 | 8.84 | 10.3 | 2,177 | 3,274 | 5,732 | 986 | 332 | 299 | 68.7 |
| b1024l15 | 5 | 3.73 | 84.8 | 73.9 | 3.95 | 2.20 | 6.58 | 7.66 | 1,895 | 2,814 | 4,255 | 854 | 241 | 302 | 56.1 |
| b1024l19 | 1 | 16.8 | 68.8 | 91.9 | 4.80 | 2.91 | 7.47 | 8.93 | 2,198 | 3,151 | 5,256 | 1,038 | 311 | 338 | 61.9 |
| b1024l19 | 2 | 8.60 | 45.9 | 46.4 | 4.54 | 2.24 | 6.66 | 7.87 | 2,211 | 3,471 | 5,625 | 1,108 | 311 | 356 | 66.3 |
| b1024l19 | 3 | 8.01 | 91.7 | 83.0 | 4.10 | 2.56 | 6.86 | 8.34 | 2,265 | 3,122 | 5,221 | 1,084 | 302 | 326 | 88.8 |
| b1024l19 | 4 | 10.3 | 74.8 | 71.3 | 4.25 | 2.30 | 7.04 | 8.36 | 2,614 | 4,907 | 10,050 | 1,269 | 318 | 382 | 80.8 |
| b1024l19 | 5 | 13.4 | 149 | 147 | 6.86 | 3.78 | 9.57 | 11.6 | 3,011 | 5,224 | 9,522 | 1,457 | 487 | 573 | 106 |
| b128l12 | 1 | 3.33 | 84.2 | 86.0 | 7.89 | 4.67 | 10.8 | 12.5 | 597 | 920 | 3,594 | 436 | 331 | 332 | 37.8 |
| b128l12 | 2 | 3.31 | 101 | 103 | 8.66 | 4.67 | 11.8 | 13.3 | 610 | 961 | 3,199 | 455 | 229 | 275 | 52.9 |
| b128l12 | 3 | 3.42 | 87.6 | 95.7 | 8.13 | 4.51 | 11.4 | 13.0 | 589 | 948 | 2,130 | 435 | 218 | 285 | 35.2 |
| b128l12 | 4 | 2.23 | 35.8 | 34.1 | 4.10 | 2.55 | 8.40 | 10.1 | 465 | 719 | 2,290 | 249 | 301 | 370 | 48.2 |
| b128l12 | 5 | 1.90 | 56.7 | 52.8 | 3.85 | 2.17 | 5.88 | 6.81 | 411 | 629 | 1,276 | 225 | 150 | 163 | 21.2 |
| b128l15 | 1 | 6.12 | 63.4 | 65.4 | 5.50 | 3.58 | 8.79 | 10.3 | 719 | 1,124 | 4,210 | 379 | 234 | 313 | 51.8 |
| b128l15 | 2 | 5.56 | 139 | 140 | 8.23 | 4.12 | 10.3 | 12.3 | 618 | 959 | 3,795 | 488 | 240 | 360 | 29.7 |
| b128l15 | 3 | 6.06 | 104 | 103 | 5.19 | 4.23 | 8.83 | 9.88 | 465 | 716 | 1,678 | 263 | 178 | 235 | 30.0 |
| b128l15 | 4 | 4.03 | 40.2 | 39.7 | 3.87 | 2.23 | 6.31 | 7.41 | 505 | 773 | 2,386 | 292 | 224 | 222 | 30.4 |
| b128l15 | 5 | 6.00 | 110 | 118 | 9.11 | 5.39 | 12.3 | 14.0 | 663 | 1,057 | 4,008 | 527 | 233 | 299 | 41.2 |
| b128l19 | 1 | 11.9 | 101 | 105 | 8.62 | 4.76 | 11.0 | 12.7 | 640 | 897 | 3,143 | 485 | 234 | 357 | 39.0 |
| b128l19 | 2 | 14.4 | 112 | 119 | 7.86 | 4.82 | 10.5 | 12.3 | 628 | 898 | 3,155 | 440 | 252 | 375 | 36.7 |
| b128l19 | 3 | 11.5 | 108 | 114 | 8.76 | 4.29 | 10.8 | 12.5 | 630 | 898 | 3,365 | 474 | 235 | 310 | 35.1 |
| b128l19 | 4 | 9.81 | 51.4 | 46.6 | 3.88 | 2.14 | 6.10 | 7.01 | 435 | 616 | 1,521 | 258 | 122 | 190 | 18.6 |
| b128l19 | 5 | 8.91 | 42.2 | 40.6 | 3.53 | 2.12 | 5.96 | 6.82 | 432 | 612 | 1,264 | 246 | 145 | 172 | 26.4 |
| b256l12 | 1 | 1.92 | 57.9 | 53.4 | 3.48 | 2.08 | 5.90 | 6.65 | 641 | 946 | 1,521 | 305 | 127 | 154 | 19.9 |
| b256l12 | 2 | 1.86 | 58.8 | 50.0 | 3.78 | 2.08 | 5.66 | 6.57 | 622 | 923 | 1,545 | 303 | 159 | 179 | 26.1 |
| b256l12 | 3 | 2.98 | 105 | 106 | 9.47 | 4.47 | 11.0 | 12.4 | 919 | 1,335 | 4,573 | 543 | 220 | 263 | 39.5 |
| b256l12 | 4 | 3.18 | 90.8 | 89.7 | 5.21 | 2.57 | 7.13 | 8.07 | 688 | 1,043 | 1,965 | 337 | 175 | 189 | 28.7 |
| b256l12 | 5 | 4.10 | 62.7 | 83.9 | 6.85 | 4.82 | 10.3 | 12.2 | 1,086 | 1,757 | 5,122 | 530 | 294 | 380 | 52.8 |
| b256l15 | 1 | 7.75 | 60.4 | 63.3 | 4.99 | 3.08 | 7.75 | 8.95 | 690 | 983 | 1,956 | 355 | 166 | 247 | 57.8 |
| b256l15 | 2 | 5.84 | 96.9 | 93.1 | 4.47 | 2.58 | 6.90 | 7.98 | 688 | 958 | 3,155 | 352 | 188 | 205 | 24.5 |
| b256l15 | 3 | 5.53 | 85.3 | 76.2 | 5.69 | 2.68 | 7.60 | 9.05 | 856 | 1,229 | 4,065 | 500 | 207 | 263 | 39.2 |
| b256l15 | 4 | 9.23 | 35.9 | 54.1 | 5.82 | 4.12 | 9.23 | 10.4 | 872 | 1,241 | 3,175 | 445 | 243 | 249 | 32.5 |
| b256l15 | 5 | 6.63 | 106 | 98.9 | 4.42 | 3.11 | 7.32 | 8.36 | 719 | 1,025 | 2,123 | 378 | 206 | 202 | 33.3 |
| b256l19 | 1 | 7.66 | 43.4 | 48.3 | 4.11 | 2.36 | 7.84 | 9.64 | 1,221 | 2,190 | 4,989 | 582 | 292 | 369 | 60.3 |
| b256l19 | 2 | 7.29 | 39.6 | 37.8 | 3.66 | 2.05 | 5.93 | 6.77 | 886 | 1,361 | 3,605 | 465 | 186 | 207 | 29.5 |
| b256l19 | 3 | 11.0 | 107 | 118 | 8.55 | 4.23 | 11.0 | 12.5 | 965 | 1,347 | 3,631 | 622 | 228 | 295 | 42.6 |
| b256l19 | 4 | 9.98 | 79.4 | 81.9 | 5.85 | 2.96 | 8.02 | 9.31 | 971 | 1,599 | 4,859 | 509 | 279 | 325 | 50.1 |
| b256l19 | 5 | 19.4 | 148 | 206 | 6.82 | 5.96 | 11.8 | 13.6 | 1,199 | 1,926 | 4,849 | 610 | 326 | 338 | 49.1 |
| b64l12 | 1 | 3.49 | 94.0 | 94.0 | 8.08 | 4.21 | 8.80 | 10.5 | 428 | 634 | 1,844 | 249 | 285 | 304 | 25.8 |
| b64l12 | 2 | 2.59 | 100 | 97.9 | 3.59 | 2.02 | 5.74 | 6.63 | 303 | 423 | 935 | 179 | 148 | 157 | 21.5 |
| b64l12 | 3 | 3.45 | 116 | 128 | 8.54 | 4.73 | 10.6 | 12.1 | 470 | 690 | 2,729 | 395 | 263 | 270 | 35.9 |
| b64l12 | 4 | 1.96 | 40.0 | 41.5 | 3.72 | 2.20 | 6.31 | 7.77 | 363 | 524 | 1,778 | 202 | 215 | 291 | 32.9 |
| b64l12 | 5 | 1.96 | 33.5 | 30.4 | 3.80 | 2.10 | 5.89 | 6.74 | 316 | 445 | 957 | 182 | 130 | 195 | 18.2 |
| b64l15 | 1 | 4.32 | 63.1 | 67.0 | 4.77 | 2.69 | 7.31 | 8.52 | 361 | 524 | 2,955 | 219 | 143 | 271 | 34.5 |
| b64l15 | 2 | 6.50 | 120 | 116 | 4.60 | 3.28 | 8.46 | 9.99 | 397 | 565 | 1,250 | 228 | 233 | 322 | 34.2 |
| b64l15 | 3 | 3.84 | 86.0 | 79.0 | 5.36 | 2.87 | 8.37 | 9.95 | 486 | 723 | 3,373 | 276 | 226 | 338 | 38.7 |
| b64l15 | 4 | 5.00 | 33.5 | 36.9 | 4.58 | 2.89 | 7.49 | 8.62 | 457 | 728 | 3,042 | 261 | 181 | 213 | 29.2 |
| b64l15 | 5 | 6.20 | 122 | 124 | 9.26 | 4.53 | 10.5 | 12.1 | 416 | 616 | 2,277 | 294 | 203 | 283 | 74.4 |
| b64l19 | 1 | 9.27 | 76.4 | 72.4 | 3.79 | 2.05 | 5.90 | 6.76 | 310 | 434 | 913 | 187 | 174 | 192 | 19.4 |
| b64l19 | 2 | 7.88 | 76.8 | 69.2 | 3.66 | 2.13 | 5.70 | 6.66 | 308 | 437 | 1,079 | 186 | 167 | 203 | 25.4 |
| b64l19 | 3 | 14.1 | 117 | 116 | 5.51 | 2.78 | 7.40 | 8.92 | 421 | 593 | 2,228 | 266 | 274 | 258 | 31.9 |
| b64l19 | 4 | 17.9 | 39.1 | 105 | 5.66 | 4.83 | 10.1 | 11.7 | 507 | 785 | 3,257 | 316 | 263 | 298 | 38.0 |
| b64l19 | 5 | 9.48 | 24.9 | 31.3 | 5.41 | 2.91 | 8.65 | 10.5 | 508 | 866 | 3,782 | 300 | 301 | 388 | 38.5 |
| fec-none-b128l15 | 1 | 6.45 | 116 | 126 | 8.97 | 4.29 | 11.0 | 12.6 | 644 | 1,010 | 4,003 | 476 | 170 | 398 | 50.3 |
| fec-none-b128l15 | 2 | 5.93 | 90.2 | 94.8 | 8.27 | 4.44 | 10.9 | 12.1 | 613 | 944 | 3,443 | 467 | 185 | 222 | 44.0 |
| fec-none-b128l15 | 3 | 4.86 | 93.4 | 94.4 | 4.65 | 3.36 | 7.67 | 8.90 | 531 | 864 | 3,158 | 299 | 150 | 295 | 28.7 |
| fec-none-b128l15 | 4 | 6.50 | 62.4 | 71.1 | 4.56 | 3.83 | 9.03 | 10.2 | 539 | 813 | 2,473 | 309 | 214 | 268 | 39.7 |
| fec-none-b128l15 | 5 | 4.42 | 56.6 | 57.9 | 4.20 | 2.45 | 7.05 | 8.33 | 584 | 1,055 | 4,540 | 332 | 212 | 247 | 59.3 |
| initzstd | 1 | 6.08 | 115 | 124 | 7.75 | 4.23 | 10.3 | 11.8 | 635 | 1,032 | 4,269 | 473 | 215 | 287 | 44.5 |
| initzstd | 2 | 7.11 | 37.2 | 74.9 | 6.47 | 5.87 | 11.3 | 13.0 | 691 | 1,148 | 5,062 | 409 | 309 | 384 | 34.5 |
| initzstd | 3 | 3.68 | 63.9 | 59.1 | 3.74 | 2.18 | 6.37 | 7.23 | 460 | 705 | 2,438 | 266 | 127 | 236 | 21.5 |
| initzstd | 4 | 4.59 | 60.3 | 72.3 | 9.25 | 5.44 | 11.7 | 13.8 | 670 | 1,070 | 3,822 | 510 | 290 | 336 | 38.1 |
| initzstd | 5 | 7.89 | 156 | 143 | 6.40 | 3.03 | 8.07 | -- | 689 | 1,041 | 4,051 | 394 | 268 | 313 | 41.2 |
| ni-b128l15 | 1 | 4.11 | 64.4 | 58.8 | 3.72 | 2.02 | 5.72 | 6.64 | 342 | 538 | 2,420 | 239 | 126 | 166 | 17.0 |
| ni-b128l15 | 2 | 17.9 | 186 | 271 | 7.15 | 6.45 | 12.6 | 14.3 | 547 | 969 | 4,155 | 394 | 284 | 319 | 44.7 |
| ni-b128l15 | 3 | 5.07 | 217 | 197 | 6.66 | 3.59 | 9.13 | 10.4 | 446 | 751 | 3,228 | 360 | 253 | 257 | 35.0 |
| ni-b128l15 | 4 | 5.88 | 108 | 101 | 5.43 | 2.96 | 8.34 | 9.67 | 394 | 656 | 3,501 | 350 | 234 | 180 | 34.9 |
| ni-b128l15 | 5 | 6.55 | 109 | 116 | 6.78 | 4.55 | 11.2 | 12.6 | 475 | 843 | 3,708 | 500 | 204 | 315 | 31.9 |
| ni-b256l15 | 1 | 5.65 | 52.0 | 53.2 | 4.76 | 3.07 | 8.46 | -- | 708 | 1,057 | 4,107 | 545 | 226 | 352 | 49.4 |
| ni-b256l15 | 2 | 10.7 | 433 | 438 | 7.01 | 3.72 | 9.21 | 11.0 | 806 | 1,539 | 4,872 | 559 | 260 | 337 | 43.7 |
| ni-b256l15 | 3 | 7.58 | 141 | 141 | 5.41 | 3.97 | 8.99 | 10.4 | 779 | 1,378 | 3,678 | 534 | 310 | 281 | 40.6 |
| ni-b256l15 | 4 | 4.00 | 70.4 | 66.2 | 8.62 | 4.45 | 11.5 | 13.0 | 645 | 973 | 3,171 | 601 | 212 | 270 | 38.4 |
| ni-b256l15 | 5 | 3.86 | 76.8 | 71.3 | 3.64 | 2.02 | 5.65 | 6.57 | 484 | 728 | 1,792 | 341 | 131 | 165 | 27.2 |
| ni-b64l15 | 1 | 4.20 | 50.1 | 50.0 | 5.92 | 3.84 | 9.04 | 10.9 | 392 | 739 | 3,882 | 290 | 320 | 326 | 43.1 |
| ni-b64l15 | 2 | 11.7 | 364 | 406 | 7.32 | 8.46 | 15.0 | 16.8 | 418 | 926 | 6,725 | 327 | 317 | 365 | 36.2 |
| ni-b64l15 | 3 | 6.17 | 171 | 161 | 5.37 | 3.26 | 8.63 | 10.2 | 420 | 969 | 3,464 | 283 | 236 | 341 | 42.9 |
| ni-b64l15 | 4 | 4.55 | 97.8 | 93.6 | 5.43 | 2.17 | 5.73 | 6.81 | 287 | 416 | 886 | 199 | 125 | 196 | 23.5 |
| ni-b64l15 | 5 | 5.96 | 101 | 102 | 5.04 | 2.42 | 5.97 | 6.96 | 268 | 358 | 752 | 181 | 159 | 204 | 19.7 |
| noparity | 1 | 6.13 | 133 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 2 | 4.88 | 105 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 3 | 3.68 | 46.7 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 4 | 6.22 | 98.3 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 5 | 6.50 | 118 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |

### gateway

| variant | round | pack s | load at build | load at boot | before kernel s | init s | multi-user s | p50 us | p90 us | p99 us | CPU/read us | kea-dhcp4 ms | unbound ms | vim.basic ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| again-b128l15 | 1 | 3.30 | 162 | 208 | 8.56 | 5.51 | 42.3 | 576 | 857 | 5,411 | 444 | 70.2 | 29.2 | 44.4 |
| again-b128l15 | 2 | 3.15 | 92.3 | 107 | 8.23 | 3.89 | 38.1 | 380 | 576 | 916 | 242 | 44.5 | 17.6 | 26.2 |
| again-b128l15 | 3 | 3.02 | 98.7 | 103 | 8.59 | 4.87 | 40.1 | 382 | 581 | 874 | 231 | 42.4 | 16.1 | 25.8 |
| again-b128l15 | 4 | 4.58 | 105 | 127 | 9.74 | 4.24 | 41.1 | 425 | 653 | 1,030 | 268 | 51.0 | 20.1 | 33.0 |
| again-b128l15 | 5 | 2.11 | 15.9 | 14.0 | 5.70 | 3.10 | 39.1 | 430 | 659 | 1,119 | 255 | 83.1 | 31.8 | 37.2 |
| b1024l12 | 1 | 2.54 | 29.0 | 73.6 | 7.72 | 5.78 | 43.2 | 2,876 | 4,530 | 5,303 | 1,298 | 155 | 70.2 | 61.6 |
| b1024l12 | 2 | 0.80 | 260 | 174 | 9.26 | 4.69 | 42.3 | 2,731 | 4,368 | 8,420 | 1,276 | 143 | 70.9 | 60.5 |
| b1024l12 | 3 | 1.15 | 91.0 | 84.0 | 6.97 | 4.86 | 41.2 | 3,067 | 4,888 | 7,721 | 1,418 | 123 | 60.9 | 51.7 |
| b1024l12 | 4 | 2.40 | 29.6 | 99.4 | 9.31 | 5.61 | 42.2 | 3,373 | 5,302 | 8,642 | 1,438 | 171 | 86.2 | 85.6 |
| b1024l12 | 5 | 1.40 | 88.4 | 89.4 | 7.15 | 4.14 | 40.2 | 2,540 | 4,176 | 7,327 | 1,230 | 118 | 57.7 | 49.8 |
| b1024l15 | 1 | 3.48 | 103 | 92.0 | 7.82 | 3.71 | 40.1 | 1,957 | 3,030 | 4,722 | 879 | 123 | 50.9 | 43.2 |
| b1024l15 | 2 | 2.42 | 16.2 | 60.2 | 4.37 | 2.37 | 39.1 | 1,836 | 2,853 | 3,484 | 811 | 91.2 | 42.1 | 35.2 |
| b1024l15 | 3 | 3.38 | 145 | 177 | 8.94 | 6.23 | 43.1 | 1,991 | 3,092 | 4,821 | 905 | 204 | 95.1 | 99.1 |
| b1024l15 | 4 | 1.82 | 254 | 179 | 5.36 | 2.25 | 37.1 | 3,019 | 5,086 | 8,034 | 1,263 | 159 | 82.3 | 60.7 |
| b1024l15 | 5 | 2.82 | 187 | 152 | 8.59 | 3.96 | 40.3 | 2,498 | 3,968 | 8,816 | 1,183 | 137 | 60.2 | 53.9 |
| b1024l19 | 1 | 5.49 | 260 | 190 | 4.33 | 2.20 | 36.1 | 1,923 | 2,768 | 3,306 | 883 | 96.8 | 50.6 | 36.6 |
| b1024l19 | 2 | 8.23 | 158 | 188 | 10.0 | 4.72 | 42.1 | 3,371 | 5,525 | 9,166 | 1,515 | 130 | 89.9 | 63.9 |
| b1024l19 | 3 | 6.37 | 90.6 | 116 | 9.62 | 4.79 | 42.2 | 2,722 | 3,998 | 8,108 | 1,355 | 140 | 69.4 | 55.4 |
| b1024l19 | 4 | 8.65 | 217 | 287 | 11.5 | 8.80 | 46.2 | 4,129 | 6,247 | 9,868 | 1,944 | 213 | 100 | 89.9 |
| b1024l19 | 5 | 5.24 | 75.8 | 108 | 10.0 | 3.52 | 41.2 | 2,792 | 4,057 | 7,374 | 1,332 | 140 | 64.8 | 53.1 |
| b128l12 | 1 | 1.08 | 63.6 | 40.5 | 4.09 | 2.16 | 36.1 | 438 | 693 | 1,209 | 264 | 49.4 | 18.4 | 29.8 |
| b128l12 | 2 | 1.56 | 43.4 | 64.4 | 5.04 | 2.43 | 37.1 | 490 | 828 | 1,353 | 290 | 47.4 | 23.7 | 30.2 |
| b128l12 | 3 | 1.78 | 121 | 98.3 | 4.72 | 2.75 | 37.1 | 405 | 636 | 1,087 | 235 | 44.8 | 17.9 | 28.3 |
| b128l12 | 4 | 1.79 | 124 | 146 | 8.92 | 4.74 | 42.2 | 539 | 795 | 2,705 | 437 | 63.9 | 29.0 | 41.6 |
| b128l12 | 5 | 1.72 | 163 | 161 | 8.49 | 3.46 | 40.1 | 646 | 1,023 | 3,349 | 363 | 77.9 | 27.9 | 42.1 |
| b128l15 | 1 | 2.70 | 171 | 137 | 9.43 | 3.48 | 39.2 | 608 | 904 | 1,566 | 356 | 68.3 | 27.6 | 42.6 |
| b128l15 | 2 | 1.92 | 255 | 192 | 4.25 | 2.12 | 36.1 | 377 | 582 | 860 | 231 | 41.9 | 15.7 | 26.1 |
| b128l15 | 3 | 2.13 | 46.9 | 56.2 | 6.75 | 3.16 | 39.1 | 570 | 872 | 1,407 | 349 | 79.1 | 32.1 | 54.9 |
| b128l15 | 4 | 2.10 | 131 | 97.2 | 4.62 | 2.26 | 36.1 | 384 | 580 | 1,043 | 244 | 44.4 | 17.3 | 27.9 |
| b128l15 | 5 | 4.16 | 197 | 168 | 7.06 | 4.75 | 41.2 | 666 | 1,068 | 3,570 | 399 | 85.7 | 30.3 | 47.1 |
| b128l19 | 1 | 5.16 | 59.5 | 54.2 | 4.54 | 2.61 | 37.1 | 407 | 609 | 985 | 253 | 46.7 | 18.0 | 30.1 |
| b128l19 | 2 | 4.67 | 55.0 | 55.9 | 9.27 | 4.95 | 42.2 | 613 | 889 | 2,121 | 464 | 70.7 | 29.4 | 46.8 |
| b128l19 | 3 | 5.79 | 56.7 | 67.3 | 5.69 | 3.17 | 39.1 | 540 | 865 | 1,333 | 331 | 79.6 | 26.0 | 42.6 |
| b128l19 | 4 | 8.50 | 136 | 138 | 7.06 | 4.03 | 40.2 | 641 | 1,137 | 2,512 | 367 | 82.6 | 34.9 | 51.1 |
| b128l19 | 5 | 6.33 | 123 | 103 | 7.13 | 3.65 | 39.1 | 413 | 630 | 1,012 | 254 | 45.5 | 18.2 | 29.1 |
| b256l12 | 1 | 1.31 | 21.9 | 21.2 | 5.79 | 5.68 | 42.2 | 1,112 | 2,056 | 5,253 | 564 | 97.2 | 45.3 | 44.8 |
| b256l12 | 2 | 1.03 | 34.1 | 25.1 | 4.62 | 2.31 | 36.1 | 1,058 | 1,819 | 5,199 | 500 | 95.2 | 41.1 | 42.6 |
| b256l12 | 3 | 2.74 | 79.3 | 120 | 7.73 | 5.36 | 42.1 | 1,055 | 1,937 | 5,306 | 517 | 105 | 33.9 | 55.4 |
| b256l12 | 4 | 1.42 | 114 | 104 | 5.30 | 2.48 | 37.1 | 560 | 912 | 1,295 | 302 | 45.5 | 19.5 | 26.4 |
| b256l12 | 5 | 1.03 | 12.4 | 19.1 | 5.03 | 2.25 | 36.1 | 615 | 988 | 1,340 | 322 | 51.1 | 23.4 | 27.7 |
| b256l15 | 1 | 3.75 | 106 | 119 | 11.4 | 6.26 | 44.3 | 906 | 1,296 | 2,787 | 650 | 75.6 | 33.1 | 45.2 |
| b256l15 | 2 | 1.95 | 31.2 | 25.9 | 4.66 | 2.09 | 36.1 | 670 | 1,021 | 1,409 | 363 | 57.1 | 23.2 | 29.4 |
| b256l15 | 3 | 3.49 | 68.3 | 114 | 9.41 | 3.65 | 40.2 | 927 | 1,394 | 5,622 | 596 | 93.2 | 42.8 | 53.0 |
| b256l15 | 4 | 15.4 | 99.9 | 271 | 8.46 | 5.98 | 42.2 | 1,173 | 2,238 | 5,097 | 575 | 90.5 | 45.3 | 58.5 |
| b256l15 | 5 | 3.03 | 163 | 186 | 9.48 | 4.35 | 40.3 | 898 | 1,296 | 4,408 | 569 | 80.0 | 32.6 | 45.4 |
| b256l19 | 1 | 7.84 | 100 | 108 | 9.07 | 5.80 | 42.1 | 1,034 | 1,703 | 2,985 | 538 | 96.3 | 45.1 | 59.0 |
| b256l19 | 2 | 8.99 | 66.4 | 208 | 7.34 | 6.61 | 43.2 | 949 | 1,401 | 2,009 | 533 | 87.0 | 34.5 | 43.7 |
| b256l19 | 3 | 6.46 | 117 | 108 | 6.81 | 3.12 | 39.2 | 934 | 1,559 | 4,183 | 529 | 101 | 40.0 | 48.8 |
| b256l19 | 4 | 4.62 | 57.7 | 43.3 | 4.40 | 2.24 | 36.1 | 742 | 1,139 | 1,704 | 412 | 67.2 | 33.7 | 40.7 |
| b256l19 | 5 | 7.73 | 20.3 | 69.3 | 5.79 | 3.04 | 39.1 | 1,004 | 1,599 | 3,760 | 537 | 84.2 | 49.4 | 51.7 |
| b64l12 | 1 | 2.69 | 38.7 | 53.4 | 5.95 | 2.50 | 37.2 | 311 | 542 | 4,457 | 219 | 62.3 | 26.3 | 32.0 |
| b64l12 | 2 | 1.76 | 105 | 105 | 10.1 | 4.90 | 42.1 | 268 | 388 | 735 | 183 | 37.5 | 15.0 | 26.8 |
| b64l12 | 3 | 1.22 | 63.9 | 50.1 | 4.99 | 2.33 | 36.1 | 268 | 388 | 656 | 182 | 40.1 | 17.1 | 29.1 |
| b64l12 | 4 | 2.32 | 112 | 117 | 7.80 | 5.39 | 41.2 | 420 | 635 | 3,324 | 282 | 62.9 | 30.9 | 48.7 |
| b64l12 | 5 | 1.08 | 78.3 | 51.1 | 4.58 | 2.17 | 36.1 | 322 | 537 | 1,667 | 209 | 36.9 | 16.1 | 26.2 |
| b64l15 | 1 | 2.13 | 81.5 | 80.6 | 5.72 | 2.74 | 38.1 | 422 | 566 | 1,153 | 441 | 66.0 | 29.6 | 51.0 |
| b64l15 | 2 | 1.63 | 91.3 | 65.5 | 4.48 | 2.12 | 36.1 | 271 | 391 | 756 | 184 | 39.5 | 16.8 | 27.3 |
| b64l15 | 3 | 3.40 | 91.4 | 80.1 | 4.97 | 2.20 | 37.1 | 418 | 564 | 1,269 | 408 | 61.9 | 29.4 | 49.1 |
| b64l15 | 4 | 2.79 | 53.5 | 40.6 | 4.97 | 2.69 | 39.1 | 462 | 676 | 3,423 | 307 | 75.6 | 26.4 | 45.7 |
| b64l15 | 5 | 3.64 | 141 | 145 | 10.3 | 6.84 | 44.3 | 437 | 630 | 1,927 | 431 | 62.7 | 27.7 | 48.9 |
| b64l19 | 1 | 3.75 | 42.0 | 36.8 | 4.47 | 2.29 | 36.2 | 299 | 456 | 988 | 205 | 105 | 48.9 | 70.5 |
| b64l19 | 2 | 3.77 | 68.7 | 53.7 | 4.38 | 2.86 | 37.1 | 276 | 399 | 745 | 194 | 37.7 | 16.6 | 27.6 |
| b64l19 | 3 | 4.29 | 39.4 | 38.0 | 5.47 | 2.47 | 38.2 | 559 | 1,559 | 5,914 | 332 | 89.8 | 31.1 | 71.9 |
| b64l19 | 4 | 6.64 | 146 | 140 | 9.13 | 4.36 | 41.1 | 400 | 542 | 1,084 | 409 | 49.7 | 19.9 | 43.8 |
| b64l19 | 5 | 3.57 | 31.0 | 22.3 | 4.32 | 2.13 | 36.1 | 273 | 403 | 737 | 194 | 39.0 | 15.5 | 28.0 |
| fec-none-b128l15 | 1 | 2.75 | 103 | 79.4 | 5.91 | 2.73 | 38.3 | 566 | 831 | 2,960 | 463 | 61.0 | 26.8 | 42.3 |
| fec-none-b128l15 | 2 | 2.89 | 54.6 | 62.8 | 9.35 | 3.89 | 41.3 | 559 | 790 | 1,674 | 458 | 63.9 | 24.9 | 42.6 |
| fec-none-b128l15 | 3 | 3.21 | 45.1 | 91.2 | 9.12 | 4.80 | 42.2 | 590 | 836 | 1,523 | 492 | 70.7 | 30.9 | 56.2 |
| fec-none-b128l15 | 4 | 1.96 | 20.0 | 20.7 | 4.49 | 2.17 | 36.1 | 410 | 617 | 969 | 256 | 45.3 | 18.0 | 28.1 |
| fec-none-b128l15 | 5 | 2.35 | 65.2 | 40.4 | 4.74 | 2.33 | 36.1 | 426 | 651 | 1,080 | 268 | 48.0 | 19.9 | 30.0 |
| initzstd | 1 | 1.94 | 92.4 | 62.0 | 8.31 | 8.33 | 44.2 | 581 | 860 | 1,506 | 361 | 70.4 | 27.2 | 41.5 |
| initzstd | 2 | 3.00 | 117 | 87.1 | 4.47 | 2.11 | 36.1 | 369 | 563 | 915 | 233 | 39.9 | 16.6 | 24.9 |
| initzstd | 3 | 3.29 | 124 | 147 | 9.24 | 4.03 | 40.3 | 557 | 807 | 2,618 | 496 | 68.9 | 27.9 | 44.1 |
| initzstd | 4 | 4.06 | 252 | 215 | 9.40 | 9.20 | 46.1 | 630 | 948 | 3,928 | 383 | 76.0 | 28.9 | 44.6 |
| initzstd | 5 | 3.45 | 126 | 150 | 9.88 | 4.09 | 41.3 | 561 | 803 | 1,803 | 510 | 69.0 | 25.9 | 43.3 |
| ni-b128l15 | 1 | 2.92 | 245 | 219 | 8.61 | 3.39 | 39.2 | 450 | 701 | 1,382 | 370 | 66.5 | 29.2 | 53.8 |
| ni-b128l15 | 2 | 2.22 | 66.5 | 57.0 | 4.79 | 2.71 | 37.1 | 287 | 436 | 754 | 242 | 38.7 | 15.5 | 22.9 |
| ni-b128l15 | 3 | 1.90 | 58.9 | 39.3 | 4.37 | 2.12 | 36.1 | 283 | 417 | 675 | 246 | 37.3 | 16.1 | 22.9 |
| ni-b128l15 | 4 | 2.01 | 94.1 | 73.0 | 4.60 | 2.24 | 36.1 | 299 | 435 | 705 | 253 | 40.0 | 15.5 | 23.3 |
| ni-b128l15 | 5 | 1.88 | 35.8 | 23.1 | 4.33 | 2.08 | 36.1 | 299 | 447 | 818 | 254 | 41.0 | 16.3 | 23.5 |
| ni-b256l15 | 1 | 3.79 | 50.8 | 62.0 | 6.62 | 3.84 | 40.1 | 690 | 1,239 | 5,856 | 574 | 84.5 | 33.6 | 40.3 |
| ni-b256l15 | 2 | 3.85 | 27.2 | 64.9 | 5.76 | 5.78 | 41.1 | 415 | 632 | 1,039 | 351 | 44.4 | 18.4 | 24.1 |
| ni-b256l15 | 3 | 2.25 | 52.9 | 45.6 | 4.93 | 2.50 | 37.2 | 567 | 807 | 1,576 | 620 | 66.2 | 27.9 | 34.1 |
| ni-b256l15 | 4 | 2.61 | 28.9 | 30.9 | 4.58 | 2.30 | 36.1 | 380 | 577 | 918 | 326 | 40.8 | 17.5 | 21.5 |
| ni-b256l15 | 5 | 2.61 | 58.4 | 73.8 | 5.55 | 2.57 | 38.2 | 566 | 858 | 2,131 | 495 | 87.4 | 27.5 | 41.3 |
| ni-b64l15 | 1 | 1.94 | 128 | 81.0 | 5.09 | 2.34 | 36.1 | 221 | 282 | 514 | 179 | 32.9 | 14.0 | 22.5 |
| ni-b64l15 | 2 | 1.71 | 31.9 | 22.7 | 4.34 | 2.15 | 36.1 | 272 | 352 | 632 | 218 | 41.3 | 16.9 | 28.4 |
| ni-b64l15 | 3 | 1.84 | 21.2 | 21.0 | 4.70 | 2.34 | 37.2 | 311 | 414 | 747 | 288 | 55.5 | 25.6 | 39.7 |
| ni-b64l15 | 4 | 1.80 | 35.2 | 24.4 | 4.55 | 2.28 | 36.1 | 351 | 468 | 893 | 280 | 57.3 | 25.1 | 35.2 |
| ni-b64l15 | 5 | 2.66 | 22.9 | 64.3 | 6.48 | 2.78 | 38.1 | 285 | 371 | 927 | 294 | 55.6 | 27.8 | 42.2 |
| noparity | 1 | 3.87 | 203 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 2 | 2.63 | 44.1 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 3 | 3.09 | 156 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 4 | 4.91 | 196 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 5 | 2.24 | 122 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |

### server

| variant | round | pack s | load at build | load at boot | before kernel s | init s | multi-user s | p50 us | p90 us | p99 us | CPU/read us | journalctl ms | perl ms | zfs ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| again-b128l15 | 1 | 2.00 | 170 | 126 | 4.19 | 3.47 | 7.04 | 591 | 978 | 3,733 | 343 | 32.0 | 26.1 | 34.2 |
| again-b128l15 | 2 | 2.14 | 268 | 194 | 4.97 | 2.20 | 5.40 | 379 | 585 | 861 | 223 | 18.1 | 15.9 | 20.3 |
| again-b128l15 | 3 | 1.58 | 82.6 | 66.6 | 4.03 | 2.12 | 5.09 | 366 | 557 | 790 | 219 | 17.3 | 15.7 | 19.7 |
| again-b128l15 | 4 | 3.25 | 108 | 116 | 7.49 | 4.38 | 8.27 | 438 | 695 | 1,105 | 251 | 21.1 | 18.0 | 24.5 |
| again-b128l15 | 5 | 1.67 | 63.0 | 52.1 | 4.46 | 2.40 | 5.88 | 397 | 614 | 1,105 | 235 | 19.6 | 18.5 | 23.7 |
| again2-b128l15 | 1 | 3.54 | 91.1 | 82.1 | 5.95 | 2.52 | 6.60 | 481 | 800 | 1,131 | 280 | 23.8 | 24.3 | 24.2 |
| again2-b128l15 | 2 | 1.61 | 50.9 | 41.4 | 4.39 | 2.44 | 6.74 | 639 | 1,018 | 3,934 | 351 | 21.7 | 26.3 | 35.0 |
| again2-b128l15 | 3 | 6.16 | 134 | 172 | 9.98 | 11.0 | 17.4 | 777 | 1,717 | 6,037 | 429 | 38.1 | 34.9 | 40.2 |
| again2-b128l15 | 4 | 3.17 | 123 | 126 | 8.98 | 7.26 | 12.1 | 616 | 964 | 4,124 | 347 | 30.3 | 27.5 | 42.0 |
| again2-b128l15 | 5 | 6.82 | 142 | 153 | 7.40 | 5.42 | 10.7 | 680 | 1,179 | 6,008 | 365 | 30.9 | 28.8 | 34.6 |
| b1024l12 | 1 | 1.65 | 108 | 115 | 7.12 | 3.19 | 8.59 | 3,065 | 4,644 | 6,863 | 1,171 | 67.1 | 36.0 | 76.4 |
| b1024l12 | 2 | 2.12 | 62.9 | 63.3 | 8.60 | 7.17 | 12.9 | 3,561 | 5,523 | 8,762 | 1,537 | 62.2 | 29.3 | 72.6 |
| b1024l12 | 3 | 3.37 | 78.8 | 248 | 12.9 | 10.8 | 18.6 | 3,829 | 5,782 | 9,337 | 1,435 | 82.4 | 33.1 | 86.3 |
| b1024l12 | 4 | 0.98 | 52.3 | 44.2 | 5.81 | 9.29 | 13.7 | 3,559 | 5,307 | 9,744 | 1,358 | 64.5 | 28.1 | 73.2 |
| b1024l12 | 5 | 1.95 | 33.9 | 77.3 | 10.8 | 10.7 | 17.6 | 3,780 | 5,715 | 10,044 | 1,481 | 76.7 | 37.0 | 81.9 |
| b1024l15 | 1 | 1.63 | 30.1 | 26.5 | 5.12 | 3.93 | 8.15 | 3,408 | 5,009 | 8,907 | 1,322 | 73.8 | 32.3 | 64.1 |
| b1024l15 | 2 | 1.35 | 40.6 | 33.5 | 5.09 | 3.58 | 7.44 | 2,063 | 2,946 | 4,507 | 836 | 47.1 | 21.4 | 44.1 |
| b1024l15 | 3 | 2.36 | 100 | 98.9 | 8.23 | 5.61 | 9.48 | 2,735 | 4,778 | 7,164 | 1,070 | 41.5 | 16.4 | 56.5 |
| b1024l15 | 4 | 2.13 | 141 | 141 | 9.90 | 12.5 | 19.1 | 3,008 | 4,864 | 9,508 | 1,444 | 61.5 | 30.0 | 71.4 |
| b1024l15 | 5 | 2.18 | 64.9 | 71.3 | 4.60 | 2.56 | 6.63 | 2,606 | 4,182 | 5,353 | 1,008 | 67.2 | 35.0 | 70.9 |
| b1024l19 | 1 | 5.09 | 104 | 96.7 | 6.16 | 2.72 | 6.33 | 2,099 | 2,820 | 3,333 | 871 | 44.6 | 19.2 | 53.7 |
| b1024l19 | 2 | 6.68 | 97.5 | 97.0 | 6.59 | 4.75 | 9.63 | 3,361 | 5,025 | 7,465 | 1,381 | 57.5 | 26.0 | 78.7 |
| b1024l19 | 3 | 5.65 | 266 | 213 | 8.31 | 6.00 | 11.4 | 3,742 | 5,540 | 7,746 | 1,470 | 80.1 | 39.0 | 88.0 |
| b1024l19 | 4 | 6.68 | 70.4 | 70.8 | 9.76 | 8.77 | 15.5 | 3,728 | 5,224 | 9,043 | 1,544 | 81.7 | 40.6 | 96.3 |
| b1024l19 | 5 | 5.70 | 147 | 140 | 8.16 | 6.60 | 11.0 | 2,661 | 4,491 | 9,130 | 1,142 | 54.6 | 21.9 | 64.6 |
| b128l12 | 1 | 1.83 | 40.8 | 62.5 | 7.22 | 3.63 | 8.58 | 680 | 1,078 | 4,266 | 357 | 40.4 | 29.6 | 33.6 |
| b128l12 | 2 | 0.95 | 29.4 | 25.1 | 4.20 | 2.46 | 5.79 | 399 | 617 | 1,141 | 234 | 16.9 | 14.2 | 19.4 |
| b128l12 | 3 | 0.91 | 88.4 | 70.0 | 4.24 | 2.20 | 5.33 | 384 | 606 | 832 | 217 | 17.7 | 14.9 | 19.5 |
| b128l12 | 4 | 1.28 | 124 | 148 | 9.27 | 9.98 | 16.6 | 677 | 1,328 | 4,295 | 571 | 19.1 | 17.3 | 27.9 |
| b128l12 | 5 | 1.14 | 67.3 | 65.0 | 4.76 | 2.55 | 5.99 | 421 | 659 | 971 | 230 | 24.5 | 21.4 | 22.2 |
| b128l15 | 1 | 2.46 | 56.6 | 54.6 | 4.09 | 2.34 | 5.50 | 373 | 581 | 878 | 216 | 17.9 | 16.8 | 20.8 |
| b128l15 | 2 | 1.69 | 54.3 | 51.6 | 4.08 | 2.13 | 5.24 | 399 | 615 | 1,016 | 238 | 20.0 | 19.8 | 25.1 |
| b128l15 | 3 | 1.84 | 57.9 | 50.0 | 5.52 | 4.01 | 7.18 | 560 | 818 | 1,809 | 462 | 17.3 | 16.5 | 20.5 |
| b128l15 | 4 | 4.66 | 122 | 119 | 7.76 | 6.54 | 12.0 | 668 | 1,269 | 3,883 | 355 | 34.0 | 26.7 | 37.7 |
| b128l15 | 5 | 2.55 | 131 | 129 | 7.44 | 8.34 | 13.2 | 557 | 930 | 2,043 | 367 | 24.0 | 21.0 | 31.6 |
| b128l19 | 1 | 7.87 | 79.2 | 118 | 8.77 | 7.74 | 13.1 | 749 | 1,803 | 5,635 | 395 | 38.6 | 28.3 | 46.5 |
| b128l19 | 2 | 3.82 | 24.2 | 21.2 | 4.34 | 2.19 | 5.25 | 385 | 599 | 1,076 | 231 | 17.5 | 16.0 | 19.6 |
| b128l19 | 3 | 4.04 | 57.3 | 50.6 | 4.59 | 3.51 | 6.91 | 387 | 596 | 1,005 | 229 | 18.3 | 15.9 | 20.5 |
| b128l19 | 4 | 5.77 | 154 | 171 | 10.8 | 5.59 | 11.2 | 575 | 989 | 3,774 | 484 | 25.1 | 31.2 | 42.3 |
| b128l19 | 5 | 4.42 | 62.7 | 58.9 | 4.41 | 2.31 | 5.30 | 406 | 648 | 1,098 | 245 | 18.9 | 20.2 | 21.0 |
| b256l12 | 1 | 2.14 | 108 | 98.5 | 6.86 | 6.11 | 10.8 | 956 | 1,526 | 3,719 | 430 | 37.1 | 28.9 | 43.5 |
| b256l12 | 2 | 2.79 | 36.3 | 58.9 | 8.20 | 4.94 | 9.74 | 942 | 1,542 | 4,561 | 453 | 25.2 | 20.7 | 30.3 |
| b256l12 | 3 | 0.82 | 24.2 | 25.4 | 4.44 | 2.45 | 6.47 | 980 | 1,606 | 4,857 | 456 | 40.8 | 36.3 | 36.5 |
| b256l12 | 4 | 1.63 | 104 | 93.8 | 5.25 | 5.30 | 8.53 | 592 | 922 | 1,578 | 287 | 19.5 | 16.8 | 23.0 |
| b256l12 | 5 | 1.32 | 32.6 | 34.2 | 5.37 | 7.52 | 10.9 | 705 | 1,073 | 1,617 | 356 | 21.8 | 16.3 | 28.0 |
| b256l15 | 1 | 1.70 | 39.1 | 33.6 | 4.48 | 2.81 | 7.52 | 756 | 1,200 | 1,817 | 383 | 31.3 | 20.7 | 39.3 |
| b256l15 | 2 | 1.70 | 55.4 | 48.0 | 4.76 | 2.50 | 5.75 | 638 | 939 | 1,265 | 327 | 22.5 | 17.1 | 24.7 |
| b256l15 | 3 | 2.43 | 102 | 109 | 9.37 | 4.60 | 10.8 | 914 | 1,284 | 4,582 | 562 | 35.4 | 26.6 | 43.7 |
| b256l15 | 4 | 2.85 | 132 | 146 | 9.09 | 5.16 | 10.8 | 922 | 1,299 | 4,506 | 565 | 33.0 | 27.1 | 46.3 |
| b256l15 | 5 | 1.69 | 68.4 | 58.7 | 7.18 | 7.60 | 11.9 | 853 | 1,430 | 2,501 | 439 | 35.5 | 28.5 | 39.1 |
| b256l19 | 1 | 6.82 | 94.0 | 111 | 6.81 | 3.92 | 8.70 | 1,066 | 1,650 | 4,177 | 509 | 42.7 | 32.7 | 42.1 |
| b256l19 | 2 | 3.68 | 79.7 | 70.0 | 4.92 | 4.88 | 8.45 | 695 | 1,029 | 1,696 | 361 | 23.1 | 18.2 | 34.0 |
| b256l19 | 3 | 3.42 | 31.6 | 36.1 | 5.92 | 3.16 | 9.47 | 1,100 | 1,744 | 4,942 | 522 | 46.4 | 32.5 | 51.1 |
| b256l19 | 4 | 3.08 | 79.5 | 59.4 | 4.26 | 2.25 | 5.64 | 633 | 924 | 1,185 | 315 | 20.3 | 18.1 | 24.6 |
| b256l19 | 5 | 3.43 | 33.7 | 36.0 | 5.31 | 3.66 | 7.15 | 714 | 1,028 | 1,368 | 356 | 24.4 | 22.1 | 34.4 |
| b64l12 | 1 | 1.32 | 148 | 129 | 5.33 | 4.76 | 9.59 | 451 | 833 | 3,367 | 277 | 33.2 | 30.6 | 32.8 |
| b64l12 | 2 | 1.92 | 20.6 | 29.6 | 5.78 | 3.17 | 7.94 | 313 | 460 | 943 | 195 | 18.8 | 20.3 | 19.9 |
| b64l12 | 3 | 0.83 | 45.7 | 35.4 | 4.08 | 2.19 | 5.46 | 274 | 405 | 746 | 171 | 17.7 | 17.7 | 19.2 |
| b64l12 | 4 | 1.78 | 159 | 148 | 8.74 | 3.91 | 9.72 | 411 | 588 | 1,274 | 301 | 26.1 | 26.8 | 26.1 |
| b64l12 | 5 | 0.88 | 51.4 | 43.8 | 4.78 | 4.15 | 7.63 | 287 | 414 | 714 | 191 | 18.8 | 16.1 | 20.3 |
| b64l15 | 1 | 1.67 | 43.8 | 44.6 | 4.16 | 2.25 | 5.17 | 252 | 371 | 650 | 171 | 15.9 | 15.1 | 16.9 |
| b64l15 | 2 | 1.76 | 45.9 | 39.0 | 8.52 | 11.8 | 15.1 | 377 | 606 | 2,637 | 241 | 20.1 | 18.2 | 19.3 |
| b64l15 | 3 | 3.04 | 57.0 | 94.6 | 8.54 | 5.55 | 11.2 | 410 | 568 | 1,393 | 387 | 36.5 | 31.0 | 35.3 |
| b64l15 | 4 | 2.96 | 127 | 132 | 8.77 | 5.35 | 10.6 | 423 | 636 | 2,055 | 296 | 30.6 | 34.7 | 29.8 |
| b64l15 | 5 | 1.92 | 96.3 | 80.8 | 4.53 | 2.34 | 5.87 | 283 | 420 | 751 | 185 | 20.9 | 18.2 | 19.8 |
| b64l19 | 1 | 6.13 | 122 | 113 | 8.51 | 5.15 | 10.1 | 510 | 987 | 2,430 | 300 | 41.6 | 42.9 | 46.8 |
| b64l19 | 2 | 3.46 | 33.0 | 37.8 | 6.30 | 2.77 | 6.78 | 376 | 577 | 1,021 | 244 | 26.6 | 26.7 | 29.0 |
| b64l19 | 3 | 3.11 | 32.4 | 26.6 | 4.02 | 2.11 | 5.10 | 268 | 391 | 832 | 176 | 17.2 | 17.0 | 24.0 |
| b64l19 | 4 | 4.51 | 138 | 120 | 6.19 | 2.73 | 6.92 | 413 | 663 | 1,909 | 253 | 27.9 | 19.9 | 40.1 |
| b64l19 | 5 | 3.33 | 38.6 | 37.3 | 4.34 | 2.33 | 5.93 | 275 | 408 | 732 | 187 | 17.3 | 17.7 | 17.5 |
| fec-none-b128l15 | 1 | 2.03 | 74.7 | 61.3 | 4.94 | 2.22 | 5.17 | 360 | 546 | 848 | 213 | 17.5 | 15.0 | 24.2 |
| fec-none-b128l15 | 2 | 4.92 | 45.5 | 87.0 | 8.74 | 4.03 | 15.5 | 698 | 1,337 | 3,954 | 381 | 37.1 | 32.8 | 169 |
| fec-none-b128l15 | 3 | 2.30 | 192 | 149 | 5.01 | 2.51 | 6.18 | 432 | 682 | 1,655 | 248 | 20.8 | 18.9 | 33.8 |
| fec-none-b128l15 | 4 | 4.13 | 137 | 134 | 8.30 | 4.80 | 9.59 | 712 | 2,241 | 11,060 | 383 | 38.0 | 32.8 | 34.7 |
| fec-none-b128l15 | 5 | 3.40 | 142 | 132 | 14.6 | 19.3 | 24.6 | 648 | 1,085 | 4,515 | 398 | 39.0 | 34.5 | 54.5 |
| initzstd | 1 | 1.86 | 71.4 | 81.9 | 4.42 | 2.79 | 6.05 | 401 | 611 | 886 | 235 | 18.8 | 16.0 | 21.4 |
| initzstd | 2 | 2.53 | 90.1 | 84.6 | 5.47 | 5.11 | 8.45 | 388 | 601 | 837 | 224 | 23.8 | 17.2 | 21.0 |
| initzstd | 3 | 3.73 | 164 | 135 | 7.27 | 11.8 | 17.4 | 804 | 1,243 | 4,361 | 486 | 33.2 | 25.2 | 35.6 |
| initzstd | 4 | 6.57 | 97.1 | 129 | 7.80 | 3.28 | 11.8 | 724 | 1,372 | 4,137 | 385 | 42.0 | 32.3 | 52.2 |
| initzstd | 5 | 3.11 | 121 | 110 | 7.21 | 6.61 | 11.8 | 608 | 941 | 3,168 | 339 | 26.6 | 23.3 | 38.7 |
| ni-b128l15 | 1 | 2.21 | 107 | 89.2 | 7.29 | 7.84 | 13.0 | 501 | 912 | 3,950 | 420 | 26.7 | 20.0 | 30.6 |
| ni-b128l15 | 2 | 2.38 | 169 | 157 | 9.55 | 3.82 | 9.35 | 401 | 569 | 2,076 | 430 | 26.7 | 21.2 | 29.9 |
| ni-b128l15 | 3 | 1.59 | 53.2 | 45.1 | 4.23 | 2.08 | 5.15 | 281 | 406 | 671 | 227 | 15.2 | 13.1 | 19.2 |
| ni-b128l15 | 4 | 1.97 | 97.6 | 81.7 | 4.10 | 3.43 | 6.41 | 396 | 600 | 1,845 | 333 | 14.8 | 13.1 | 16.3 |
| ni-b128l15 | 5 | 1.91 | 46.9 | 45.9 | 4.62 | 2.69 | 6.74 | 467 | 869 | 4,225 | 367 | 39.4 | 27.1 | 40.5 |
| ni-b256l15 | 1 | 5.30 | 189 | 252 | 7.34 | 5.44 | 10.5 | 567 | 837 | 1,626 | 484 | 31.5 | 25.6 | 37.2 |
| ni-b256l15 | 2 | 2.29 | 126 | 111 | 8.92 | 4.16 | 7.97 | 373 | 582 | 950 | 309 | 26.2 | 20.6 | 28.5 |
| ni-b256l15 | 3 | 3.48 | 39.0 | 53.9 | 6.99 | 3.10 | 8.29 | 645 | 961 | 3,896 | 508 | 36.2 | 26.1 | 40.0 |
| ni-b256l15 | 4 | 3.05 | 81.0 | 68.4 | 5.88 | 2.96 | 7.97 | 609 | 901 | 3,181 | 466 | 46.0 | 21.6 | 42.0 |
| ni-b256l15 | 5 | 3.58 | 210 | 192 | 5.90 | 3.07 | 6.89 | 419 | 662 | 1,275 | 342 | 21.9 | 16.4 | 25.0 |
| ni-b64l15 | 1 | 1.94 | 88.8 | 85.8 | 10.1 | 20.6 | 26.0 | 359 | 483 | 843 | 295 | 25.5 | 26.3 | 31.5 |
| ni-b64l15 | 2 | 2.01 | 148 | 147 | 9.23 | 4.42 | 10.1 | 309 | 431 | 928 | 392 | 31.5 | 28.9 | 38.0 |
| ni-b64l15 | 3 | 1.50 | 36.6 | 36.6 | 5.22 | 2.96 | 6.64 | 236 | 322 | 637 | 174 | 15.5 | 15.4 | 16.3 |
| ni-b64l15 | 4 | 3.14 | 66.4 | 94.1 | 6.76 | 4.03 | 7.94 | 279 | 410 | 1,059 | 216 | 18.5 | 17.1 | 18.5 |
| ni-b64l15 | 5 | 7.80 | 86.5 | 172 | 22.1 | 9.29 | 22.5 | 291 | 406 | 958 | 280 | 22.4 | 21.8 | 196 |
| noparity | 1 | 1.72 | 71.3 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 2 | 1.80 | 70.9 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 3 | 6.09 | 115 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 4 | 2.87 | 137 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |
| noparity | 5 | 3.02 | 111 | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- | -- |

## Appendix: the scratch patches and the driver

The measurement tree was develop `73472ece6` with, as commits of a scratch
repository on each build VM and never anywhere else: benchgate's timeline
(its product files, without its CI, xtask, docs and fuzz parts); the
harness and `read-cost` as staged with this record; `zstd = { workspace =
true }` added to `atomos-engine`'s dependencies; and the patches below,
applied by `python3 patch.py src` (and `patch2.py`, `patch3.py`). The
scratch repository is `/srv/work/slotmeasure/src`, and the files below
were laid beside it in `/srv/work/slotmeasure`, the paths they name, and
run from there: `prep.sh` ran once per VM, then `go.sh`, `go2.sh` and
`go3.sh` in turn, each started as `setsid -f bash -c "echo \$\$ >
go.group; exec timeout 21600 nice -n 19 ./go.sh <machine> '<programs>' >
go.log 2>&1"`. `go3.sh` first undoes an
earlier form of `patch3.py` that left FEC's words off the command line,
which `atomos`'s own reader of the line refuses.

Two faults of the drivers were fixed while the campaigns ran, and their
rounds run again: the compressed initramfs's zstd frame ended off a
four-byte boundary, so the kernel took the test layer after it for a
second compressed archive and refused it (`Initramfs unpacking failed:
invalid magic at start of compressed archive`); and a getty starting on the
serial line hung up the console under one desktop report
(`read-cost` now opens it again).

### `patch.py`

```python
# Scratch patch for measurement 0196: never committed. Makes the packing a
# run's environment: ATOMOS_MEASURED_BLOCK (bytes), ATOMOS_MEASURED_LEVEL,
# ATOMOS_MEASURED_INITRAMFS=zstd (the archive after the microcode compressed
# at level 19), ATOMOS_MEASURED_PARITY=zero (the parity written as zeros,
# its computation left out, for its build time alone).
import re, sys
root = sys.argv[1]
def edit(path, pairs):
    p = f"{root}/{path}"; s = open(p).read()
    for old, new in pairs:
        assert old in s, (path, old)
        s = s.replace(old, new)
    open(p, "w").write(s)

edit("crates/atomos-image/src/squashfs/write.rs", [
    ("pub const BLOCK_SIZE: u32 = 128 * 1024;",
     "pub static BLOCK_SIZE: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| std::env::var(\"ATOMOS_MEASURED_BLOCK\").ok().and_then(|v| v.parse().ok()).unwrap_or(128 * 1024));"),
    ("let tail = placed.size % u64::from(BLOCK_SIZE);", "let tail = placed.size % u64::from(*BLOCK_SIZE);"),
    ("let block = BLOCK_SIZE as usize;\n        let mut units", "let block = *BLOCK_SIZE as usize;\n        let mut units"),
    ("    let block = BLOCK_SIZE as usize;\n    data[..", "    let block = *BLOCK_SIZE as usize;\n    data[.."),
])
edit("crates/atomos-image/src/squashfs/mod.rs", [
    ("        Self { level: 15 }",
     "        Self { level: std::env::var(\"ATOMOS_MEASURED_LEVEL\").ok().and_then(|v| v.parse().ok()).unwrap_or(15) }"),
])
edit("crates/atomos-image/src/verity.rs", [
    ("    let parity = parity(image, &partition[BLOCK..]);",
     "    let parity = if std::env::var(\"ATOMOS_MEASURED_PARITY\").as_deref() == Ok(\"zero\") { vec![0u8; (image.len() / BLOCK + (partition.len() - BLOCK) / BLOCK).div_ceil(DATA_IN_A_CODE) * ROOTS * BLOCK] } else { parity(image, &partition[BLOCK..]) };"),
])
edit("crates/atomos-engine/src/deliver.rs", [
    ("    let mut archive = Initramfs::new();\n    // First, because the early loader reads the start of the initrd.\n    for (name, bytes) in parts.microcode {\n        archive.add(name, 0o644, Content::File(bytes))?;\n    }",
     "    let compressed = std::env::var(\"ATOMOS_MEASURED_INITRAMFS\").as_deref() == Ok(\"zstd\");\n    let mut early = Initramfs::new();\n    let mut archive = Initramfs::new();\n    // First, because the early loader reads the start of the initrd.\n    for (name, bytes) in parts.microcode {\n        if compressed { early.add(name, 0o644, Content::File(bytes))?; } else { archive.add(name, 0o644, Content::File(bytes))?; }\n    }"),
    ("    let mut initrd = Vec::new();\n    archive.write(&mut initrd)?;\n    signed_for(",
     "    let mut initrd = Vec::new();\n    if compressed {\n        early.write(&mut initrd)?;\n        let mut rest = Vec::new();\n        archive.write(&mut rest)?;\n        initrd.extend(zstd::bulk::compress(&rest, 19).expect(\"compressed\"));\n        // The kernel takes an archive after a compressed one only at a\n        // four-byte boundary, and skips the zeros up to it.\n        initrd.resize(initrd.len().next_multiple_of(4), 0);\n    } else {\n        archive.write(&mut initrd)?;\n    }\n    signed_for("),
])
print("patched")
```

### `patch2.py`

```python
# Scratch patch for measurement 0196, the second campaign: never committed.
# ATOMOS_MEASURED_SHA=ni puts the kernel's SHA-NI hash driver (sha256-ssse3)
# in the initramfs; atomos-init loads it before dm-verity where it is there,
# and does nothing where it is not (a module modules.dep does not name).
import sys
root = sys.argv[1]
def edit(path, pairs):
    p = f"{root}/{path}"; s = open(p).read()
    for old, new in pairs:
        assert s.count(old) == 1, (path, old)
        s = s.replace(old, new)
    open(p, "w").write(s)
edit("crates/atomos-engine/src/deliver.rs", [
    ("        if FOR_THE_DISKS.iter().any(|prefix| path.starts_with(prefix)) {",
     "        if FOR_THE_DISKS.iter().any(|prefix| path.starts_with(prefix)) || (std::env::var(\"ATOMOS_MEASURED_SHA\").as_deref() == Ok(\"ni\") && path.starts_with(\"kernel/arch/x86/crypto/sha256-ssse3.\")) {"),
])
edit("crates/atomos-init/src/verity.rs", [
    ('    "reed_solomon",\n    "dm-verity",', '    "reed_solomon",\n    "sha256-ssse3",\n    "dm-verity",'),
])
print("patched")
```

### `patch3.py`

```python
# Scratch patch for measurement 0196, the second campaign: never committed.
# ATOMOS_MEASURED_PARITY=none adds atomos.measured-nofec to the command line,
# and atomos-init then loads dm-verity's table without its parity: the same
# image and partitions, read without FEC, for what FEC costs a running machine.
import sys
root = sys.argv[1]
def edit(path, pairs):
    p = f"{root}/{path}"; s = open(p).read()
    for old, new in pairs:
        assert s.count(old) == 1, (path, old)
        s = s.replace(old, new)
    open(p, "w").write(s)
edit("crates/atomos-init/src/verity.rs", [
    ('    Ok(Some(root))\n',
     '    if cmdline.split_ascii_whitespace().any(|word| word == "atomos.measured-nofec") {\n        root.parity = (0, 0);\n    }\n    Ok(Some(root))\n'),
    ('        let (offset, roots) = self.parity;\n        format!(',
     '        let (offset, roots) = self.parity;\n        if roots == 0 {\n            return line;\n        }\n        format!('),
])
edit("crates/atomos-engine/src/build/mod.rs", [
    ('    let named = system.verity.verity.cmdline();',
     '    let named = system.verity.verity.cmdline();\n    let named = if std::env::var("ATOMOS_MEASURED_PARITY").as_deref() == Ok("none") { format!("{named} atomos.measured-nofec") } else { named };'),
])
print("patched")
```

### `prep.sh`

```sh
#!/bin/bash
# Scratch: builds the stock programs, the manual and the desktop in the measurement tree.
set -uo pipefail
. "$HOME/.cargo/env"
cd /srv/work/slotmeasure/src || exit 2
export ATOMOS_COMMIT=73472ece64fbdd7d5e0b1a0188e965d66f1df921-dirty ATOMOS_COMMIT_DATE=2026-12-22
export CARGO_TARGET_DIR=/srv/work/slotmeasure/src/target CARGO_BUILD_JOBS=32
nice -n 19 timeout 5400 cargo build -q --release --workspace --bins 2>&1 | tail -20 || exit 3
. ci/release-flags.sh && release_manual /srv/work/slotmeasure/src /srv/work/slotmeasure/src/target && release_desktop /srv/work/slotmeasure/src/target || exit 4
ls -la target/release/atomos target/release/manual/index.html target/release/desktop/usr/lib/atomos/atomos-compositor
echo PREP_DONE
```

### `build.sh`

```sh
#!/bin/bash
set -uo pipefail
. "$HOME/.cargo/env"
cd /srv/work/slotmeasure/src || exit 2
export ATOMOS_COMMIT=73472ece64fbdd7d5e0b1a0188e965d66f1df921-dirty ATOMOS_COMMIT_DATE=2026-12-22
export CARGO_TARGET_DIR=/srv/work/slotmeasure/src/target CARGO_BUILD_JOBS=32
nice -n 19 timeout 5400 cargo build -q --release --workspace --bins 2>&1 | tail -30 || exit 3
nice -n 19 timeout 5400 cargo test -q --release -p atomos-cli --features qemu --test qemu --no-run 2>&1 | tail -30 || exit 4
echo BUILD_DONE
```

### `campaign.sh`

```sh
#!/bin/bash
# Scratch driver of measurement 0196 (kept verbatim in the record's appendix).
# campaign.sh <machine> <programs> <rounds> [<variant>...]
# A variant is <name>:<block bytes>:<level>[:initramfs=zstd][:parity=zero][:boots=N]
# Each round runs every variant once, one build and one boot, so that a shared
# machine's load drifts over all variants alike rather than over one.
set -uo pipefail
. "$HOME/.cargo/env"
base=/srv/work/slotmeasure
cd $base/src || exit 2
machine=$1; programs=$2; rounds=$3; shift 3
export ATOMOS_COMMIT=73472ece64fbdd7d5e0b1a0188e965d66f1df921-dirty ATOMOS_COMMIT_DATE=2026-12-22
export CARGO_TARGET_DIR=$base/src/target CARGO_BUILD_JOBS=32
export ATOMOS_SLOT_READS_MACHINE=$machine ATOMOS_SLOT_READS_PROGRAMS="$programs"
export ATOMOS_SLOT_READS_SEED=$base/seed-$machine ATOMOS_TIMINGS=$base/timeline-$machine.json
test=slot_reads::the_system_read_from_its_slot_costs_what_its_packing_makes_it
run() {  # <into> then the environment
    local into=$1; shift
    mkdir -p "$into"
    echo "$(date -u +%FT%TZ) start $into $*" >> $base/campaign-$machine.log
    env "$@" ATOMOS_SLOT_READS_INTO="$into" nice -n 19 timeout 1800 \
        cargo test -q --release -p atomos-cli --features qemu --test qemu -- \
        --ignored --exact "$test" --nocapture > "$into/cargo.log" 2>&1
    local rc=$?
    echo "$(date -u +%FT%TZ) end $into exit $rc" >> $base/campaign-$machine.log
    return $rc
}
if [ ! -e "$ATOMOS_SLOT_READS_SEED" ]; then
    run $base/results/$machine/seed ATOMOS_MEASURED_LEVEL=1 ATOMOS_SLOT_READS_BUILDS=1 ATOMOS_SLOT_READS_BOOTS=0 || exit 3
fi
for round in $(seq 1 "$rounds"); do
    for variant in "$@"; do
        IFS=: read -r name block level rest <<<"$variant"
        extra=(ATOMOS_MEASURED_BLOCK=$block ATOMOS_MEASURED_LEVEL=$level ATOMOS_SLOT_READS_BUILDS=1 ATOMOS_SLOT_READS_BOOTS=1)
        for option in ${rest//:/ }; do
            case $option in
                initramfs=*) extra+=(ATOMOS_MEASURED_INITRAMFS=${option#*=}) ;;
                parity=*) extra+=(ATOMOS_MEASURED_PARITY=${option#*=}) ;;
                boots=*) extra+=(ATOMOS_SLOT_READS_BOOTS=${option#*=}) ;;
                sha=*) extra+=(ATOMOS_MEASURED_SHA=${option#*=}) ;;
            esac
        done
        into=$base/results/$machine/$name/r$round
        [ -e $into/done ] && continue
        run $into "${extra[@]}" && touch $into/done
    done
done
echo "$(date -u +%FT%TZ) campaign done" >> $base/campaign-$machine.log
```

### `go.sh`

```sh
#!/bin/bash
# go.sh <machine> <programs>: rebuild, then the five rounds of every variant.
cd /srv/work/slotmeasure
echo $$ > go.pid
./build.sh > build.log 2>&1 || exit 1
exec ./campaign.sh "$1" "$2" 5 \
  b128l15:131072:15 b64l15:65536:15 b256l15:262144:15 b1024l15:1048576:15 \
  b128l12:131072:12 b128l19:131072:19 b64l12:65536:12 b64l19:65536:19 \
  b256l12:262144:12 b256l19:262144:19 b1024l12:1048576:12 b1024l19:1048576:19 \
  initzstd:131072:15:initramfs=zstd noparity:131072:15:parity=zero:boots=0
```

### `go2.sh`

```sh
#!/bin/bash
# go2.sh <machine> <programs>: the second campaign -- the kernel's SHA-NI
# hash driver loaded before dm-verity (patch2.py), and the same image read
# without FEC (patch3.py), against the stock packing measured again beside them.
cd /srv/work/slotmeasure
echo $$ > go2.pid
grep -q '"sha256-ssse3",' src/crates/atomos-init/src/verity.rs || { python3 patch2.py src && (cd src && git commit -qam "patch2: SHA-NI before dm-verity"); } || exit 1
grep -q 'Ok("none")' src/crates/atomos-engine/src/build/mod.rs || { python3 patch3.py src && (cd src && git commit -qam "patch3: read without FEC"); } || exit 1
./build.sh > build2.log 2>&1 || exit 1
exec ./campaign.sh "$1" "$2" 5 \
  again-b128l15:131072:15 ni-b128l15:131072:15:sha=ni ni-b64l15:65536:15:sha=ni \
  ni-b256l15:262144:15:sha=ni nofec-b128l15:131072:15:parity=none
```

### `go3.sh`

```sh
#!/bin/bash
# go3.sh <machine> <programs>: the image read without FEC (patch3.py, the
# command line's marker), against the stock packing again beside it.
cd /srv/work/slotmeasure
echo $$ > go3.pid
if grep -q 'split(",fec-offset=")' src/crates/atomos-engine/src/build/mod.rs; then
    (cd src && git revert --no-edit HEAD -q 2>/dev/null || git revert --no-edit "$(git log --format=%H --grep='patch3: read without FEC' -1)") || exit 1
fi
grep -q 'atomos.measured-nofec' src/crates/atomos-engine/src/build/mod.rs || { python3 patch3.py src && (cd src && git commit -qam "patch3: read without FEC, by a marker"); } || exit 1
./build.sh > build3.log 2>&1 || exit 1
exec ./campaign.sh "$1" "$2" 5 again2-b128l15:131072:15 fec-none-b128l15:131072:15:parity=none
```

## Related

- [measurement 0005](0005-block-size.md) -- 128 KiB against 256 KiB in RAM
- [measurement 0007](0007-the-initramfs-compressor.md) -- the stored initramfs
- [measurement 0092](0092-erofs-or-squashfs.md) -- EROFS or squashfs, the sizes of a boot disk
- [decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md) -- the system on partitions of its own
- [The test daemon's `read-cost`](../boot/testd.md#what-reading-the-system-costs)
- [Q-024](../QUESTIONS.md)
