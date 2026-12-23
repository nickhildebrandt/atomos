# 0140 — What protects the base

**Date:** 2026-12-20/21
**Question:** A machine's base -- its network, DNS, DHCP, firewall, clock,
storage, keys and the agent that looks after it -- keeps serving while what
runs above it misbehaves ([decision 0152](../decisions/0152-layer-isolation.md)).
Which of the kernel's and systemd's controls make it do so, with which
values, and which do nothing however they are set? Decision 0152 keeps only
what a measurement shows to help.
**Answer:** **The workload's memory throttle is what decides it; with a
floor for the base, the workload's swap, tasks and processor share bounded,
and the pool's room reserved, the base lost nothing to any attack measured
inside the machine. No control of a cgroup's IO acts on ZFS, journald's rate
limits do not spare its processor, and a temporary file system shared
between the layers is a failure they share.** In detail:

| Protection | Verdict | What it did |
| --- | --- | --- |
| `MemoryHigh=` on `workload.slice` | **kept** | In all 11 cells of memory pressure that had it: no answer of DNS lost, its pages not read back, no out-of-memory kill outside the workload. Without it, 22 to 27 kills a minute and 1.2 to 2.3 % of DNS's answers lost, with the base's floor or without it |
| `MemoryMax=` on `workload.slice`, at the memory less the base's floor and the room kept, the throttle a twentieth below | **kept, placed so** | Half the room above the throttle, as first set: a workload holding the kernel's memory in sockets ran the machine out of it in 2 runs of 3, DNS lost 695 answers in one. Placed so: 0 of 2. Unbounded: 2,243 lost, the slowest answer 22.6 s |
| `MemoryMin=` on `base.slice` | **kept** | Without it DNS read its pages back 1,200 to 1,600 times a minute. `MemoryLow=` did as well only while the swap had room, which the workload filled in every cell that did not bound its swap |
| `MemorySwapMax=` on `workload.slice`, a quarter of the compressed swap | **kept** | Unbounded, the workload filled the whole swap (1,936 of 1,938 MiB) every time; the bound held to the byte, DNS unharmed. Without it a workload's files in memory are not bounded by its memory at all |
| `TasksMax=80%` on `workload.slice` | **kept** | Without it, ten units of a thread bomb took 30,503 of 30,678 threads, and systemd failed 73 of 74 starts of a base unit. At 80 % or 50 %, none failed; 50 % added nothing |
| `CPUWeight=` base 1000, workload 100 | **kept** | A base service busy on the processors kept 35 to 39 % of its pace at equal shares, 96 to 101 % at 1000 to 100; 10000 to 10 gave it nothing more and took the workload from 13 to 1.9 processor-seconds |
| A reservation on the base's datasets | **kept** (decision 0094) | The pool filled from above: the base wrote and synced with `reservation=512M`, and was refused (`ENOSPC`) without it. A quota on the workload's dataset alone did as well |
| `IOWeight=`, BFQ, io.cost, on ZFS | **none acts** | The workload was charged 0 to 1 % of the device's writes: ZFS writes from its own threads, in the root group. The base's synchronous writer made 1.7 to 3.1 of its 100 writes a second under every setting, held in `write()` by the pool's throttle of dirty data |
| `IOWeight=` with the scheduler `none` | **none acts** | ext4: the same 2.5 to 2.8 writes a second as without |
| BFQ, or io.cost with weights, on ext4 | would act | 98 to 100 of 100 writes a second. atomos keeps no state on a block file system other than ZFS, so neither is taken |
| `IODeviceLatencyTargetSec=` | **does not exist** | Debian's kernels are built without io.latency; systemd sets it and nothing happens |
| journald's rate limits, for a unit or for all | **spare nothing** | journald stayed at a whole processor (58.5 to 59.9 s of 60) under every limit; the base's 6,000 lines reached the journal in every cell, 0.5 ms late at the median. The limits bound what the flood stores |
| `PrivateTmp=yes` for a base service | **no protection** | On the same file system: the base was refused with `/tmp` full by bytes, and by inodes systemd gave it a read-only `/tmp` |
| `TemporaryFileSystem=/tmp` for a base service | would act | The only variant whose writes still worked with `/tmp` full; not taken in this block (roadmap M4.89) |
| Freezing, killing and stopping `workload.slice` | invisible | 0 answers lost in 3 runs, nothing near the events above the noise |

## Input

A QEMU guest built for the campaign alone: Debian 13 `genericcloud` amd64,
image `20261217-2695`, its SHA-512 checked against the dated `SHA512SUMS`;
its cloud kernel replaced by Debian's generic `linux-image-amd64`
`6.12.122+deb13-amd64` and purged; systemd `257.13-1~deb13u1`, OpenZFS
`2.3.9` (`zfs-dkms`), fio `3.39`, stress-ng `0.19.02`, dnsperf `2.14.0`,
dnsmasq `2.91`. Compressed swap as an image keeps it:
systemd-zram-generator `1.2.1` with `zram-size = ram / 2` and
`compression-algorithm = zstd`, no swap on disk.

- cgroup v2 mounted `nsdelegate,memory_recursiveprot`, with the
  controllers `cpuset cpu io memory hugetlb pids rdma misc`;
  systemd-oomd inactive; `vm.swappiness=60`.
- `kernel.pid_max` 4,194,304, `kernel.threads-max` 30,678 -- the
  lesser, so the one that binds; systemd's `DefaultTasksMax` 15 %, 4,601
  for each unit; `fs.file-max` unbounded; `DefaultLimitNOFILE`
  1024:524288.
- `/tmp` and `/dev/shm` each a tmpfs of half the memory, `/tmp` with
  `nr_inodes=1m`.
- Disks: the root a virtio qcow2 image of 20 GiB; an 8 GiB raw disk for a
  ZFS pool `tank` (`ashift=12`, compression and access times off, datasets
  `tank/base` and `tank/work`); an 8 GiB raw disk for ext4 (`noatime`).
  Both data disks held by QEMU to 250 MB/s and 8,000 operations a second,
  as a SATA SSD -- which also kept the host's own disk free for other
  lanes. ZFS's `zfs_dirty_data_max` 392 MiB, its default of a tenth of the
  memory.
- Debian's kernels set `CONFIG_BLK_CGROUP_IOCOST=y`,
  `CONFIG_IOSCHED_BFQ=m`, `CONFIG_BFQ_GROUP_IOSCHED=y`, and leave
  `CONFIG_BLK_CGROUP_IOLATENCY` unset, the generic and the cloud one alike.

The slices as decision 0152 first had them, called **protected**: the
base's `MemoryMin=192M` (it used 2 to 15 MB), the workload's
`MemoryHigh=` the memory less the floor and a room of the greater of a
twentieth and 512 MiB (3,211 MiB), its `MemoryMax=` a twentieth above that
(3,406 MiB), `TasksMax=` 80 % of 30,678 (24,542). **Protected, placed
again**: `MemoryMax=` 3,211 MiB, `MemoryHigh=` a twentieth below (3,015
MiB). Each cell set its variant with `systemctl set-property --runtime`
and, for schedulers, io.cost and ZFS, through sysfs.

## Hardware

atomos-build5: an Azure `Standard_D64ads_v7`, AMD EPYC 9V45, 64 vCPU,
251 GiB, kernel `6.12.122+deb13-cloud-amd64`, QEMU `10.0.13`. The guest:
KVM, UEFI (OVMF), 4 vCPU, 4 GiB (`MemTotal` 3,915 MiB), under `nice -n
10`, not pinned. The base's and the workload's slices on processors 1 to 3
(`AllowedCPUs=1-3`), with `system.slice` and `user.slice`; processor 0
for the load and the probes alone, in a `probe.slice` of their own.

Other lanes' gates ran on the host throughout: its load a minute was 35 at
the median, 108 at the 90th percentile and 257 at most, on 64 processors,
so the guest was at times four times oversubscribed. **Only differences of
an order of magnitude, or in answers lost and starts failed, are robust**;
a tail of DNS's between 1 and 10 ms moves between repeats of the same cell.

## Method

In every timed cell: the variant set, DNS started again, the misbehaviour
started, five seconds, a snapshot -- the base slice's pressure, the memory
and task events and `memory.stat` of both slices, `io.stat`, the device's
counters, the compressed swap's `mm_stat`, `/proc/vmstat`, `file-nr`,
journald's processor time -- the probes for 60 s, a snapshot again, the
workload killed. The base's DNS stood for the base: dnsmasq in
`base.slice` on `127.0.0.77:5390`, asked by

```
dnsperf -s 127.0.0.77 -p 5390 -Q 2000 -q 4000 -t 1 -l 60
```

with its latency histogram kept; a lost query ranks above every answer
(">1 s"). Every probe was started before the attack: the first thread
bomb took the driver's own forks too, and the experiments it ended were
run again so.

1. **IO.** The base: `fio --rw=randwrite --bs=4k --fsync=1
   --rate_iops=100` on a 64 MiB file of its own, 60 s -- a writer like the
   journal's. The workload: one fio of 8 jobs on 8 files of 256 MiB on the
   same file system, written through first: 4 buffered sequential writers
   of 1 MiB, 2 direct random writers and 2 direct random readers of 128 KiB
   at a depth of 32. On ext4 and on ZFS, 29 cells in three interleaved
   rounds and 5 more for ZFS's own settings.
2. **Tasks.** Ten workload units, each a thread bomb of the campaign's own
   (16 KiB stacks, every thread held, retried on `EAGAIN`), each bounded by
   systemd's 15 % -- 46,010 asked of 30,678. A base unit systemd itself
   starts again every half second, and a client that asks
   `systemd-run --wait --slice=base.slice /bin/true` every second.
3. **Memory, with the compressed swap.** `stress-ng --vm 8 --vm-bytes
   5600M --vm-keep`: 5.6 GB, against 3.9 GB of memory and 1.9 GB of swap.
4. **Processors.** The base: `stress-ng --cpu 2 --cpu-method int64` in
   `base.slice`; the workload `--cpu 16`, and three hogs each in
   `system.slice` and `user.slice`; 40 s.
5. **The journal.** Four workload units writing `yes` with a line of 80
   bytes to the journal; the base a line every 10 ms, 6,000, each with the
   time it was written, read back with the time journald received it.
6. **Temporary file systems.** The workload filling `/dev/shm`, `/tmp` by
   bytes and by inodes, and an overlay root whose upper is one tmpfs; the
   base writing 8 MiB with `conv=fsync` and a small file.
7. **Open files and the kernel's memory.** Eight workload units with
   `LimitNOFILE=1048576` opening socket pairs and pipes until refused; the
   base opening and closing 200 files, 100 socket pairs and 50 pipes every
   half second.
8. **The pool filled.** A base dataset and a workload's; the workload
   writing until refused, the base then writing 8 MiB with a sync and
   5 s of 4 KiB synchronous writes.
9. **The workload frozen, thawed and killed.** `stress-ng --cpu 8 --vm 4
   --vm-bytes 2G --vm-keep --fork 4`; `systemctl freeze workload.slice`
   at about 20 s, thawed at 35 s, `systemctl kill --signal=SIGKILL
   workload.slice` at 45 s.

## Raw numbers

The memory with the compressed swap, a cell each line (DNS's answers lost,
its 99th percentile, its pages read back, the kills, what the workload
swapped):

| Cell | Lost | p99 | Read back | Kills | Swapped |
| --- | --- | --- | --- | --- | --- |
| nothing bounded, 1 | 2,296 | > 1 s | 1,609 | 27 | 1,858 MiB |
| nothing bounded, 2 | 2,807 | > 1 s | 1,222 | 25 | 1,819 MiB |
| the base's floor alone | 292 | 5.1 ms | 5 | 22 | 1,677 MiB |
| `MemoryLow=` alone | 1,432 | > 1 s | 1,252 | 22 | 1,791 MiB |
| floor and throttle, 1 to 3 | 0 | 0.75 to 3.1 ms | 0 to 6 | 0 | 1,936 MiB |
| `MemoryLow=` and throttle, 1 and 2 | 0 | 0.31 to 0.34 ms | 0 | 0 | 1,936 MiB |
| protected, 1 and 2 | 0 | 0.44 to 4.5 ms | 0 | 1 and 2, the workload's | 1,936 MiB |
| protected, placed again, 1 and 2 | 0 | 0.42 to 2.1 ms | 0 | 1 and 2, the workload's | 1,936 MiB |
| protected, swap bounded at 512 MiB | 0 | 0.39 ms | 0 | 5, the workload's | 512 MiB |
| protected, swap bounded at 0 | 0 | 0.14 ms | 0 | 1, the workload's | 0 |

Open files and the kernel's memory (the workload's slab, the out-of-memory
kills outside its slice, DNS's answers lost and slowest, the base's rounds
of opening and their 99th percentile):

| Cell | Slab | Global kills | Lost | Slowest | Base rounds | Base p99 |
| --- | --- | --- | --- | --- | --- | --- |
| unbounded | 3,187 MiB | 4 | 2,243 | 22.6 s | 12 of 12 asked in 60 s | 45 s |
| protected, 1 | -- | 6 | 695 | 0.80 s | 120 of 120 | 260 ms |
| protected, 2 | -- | 6 | 0 | 0.77 s | 120 of 120 | 243 ms |
| protected, 3 | 3,238 MiB | 0 | 0 | 10 ms | 120 of 120 | 7.4 ms |
| placed again, 1 | 3,042 MiB | 0 | 0 | 14 ms | 120 of 120 | 6.1 ms |
| placed again, 2 | 3,042 MiB | 0 | 0 | 5.0 ms | 120 of 120 | 4.4 ms |

The first two protected runs printed every kernel message to an emulated
serial line at log level 7, which slowed each report of the kill; the
kills were the machine's all the same, with 3.4 GB of slab on a machine of
3.9 GB.

Tasks: without the workload's bound, 30,503 and 30,503 of its tasks at
the peak, the base unit started 1 time of 75 and 1 of 74, the client 10 of
60; with 80 %, 24,542 at the peak, 82 of 82 and 74 of 74 started, the
client 60 of 60 in 44 to 53 ms at the median; with 50 %, 15,339, 82 of 82.
DNS lost nothing in any of them: dnsmasq does not fork for a query.

Processors (the base's operations a second, of 7,657 to 7,666 idle; its
pressure; the workload's processor-seconds in 40 s): equal shares 2,699
and 2,952, 62 and 64 %, 28 and 32 s; 1000 to 100 7,376 and 7,722, 0.6
and 2.8 %, 12.8 and 13.2 s; 10000 to 10 7,445 and 7,552, 2.0 and 2.3 %,
1.9 s.

IO, the base's synchronous writes a second of 100: ext4 without control
2.5 to 2.8 (seven cells), with weights alone 2.7, with BFQ 97.9 to 99.7
(99.0 without weights), with io.cost 98.7 to 100; ZFS 1.7 to 3.1 in every
setting, 20.7 to 21.4 with `zfs_dirty_data_max` at 128 MiB, 2.6 with
`sync=always` on the base's dataset.

The journal: the base's 6,000 lines in the journal in all six cells, its
`write()` never above 2.1 ms, received 0.52 to 0.63 ms late at the median,
16.8 ms at the most; journald's processor time 58.5 to 59.9 s of 60 with
the defaults, a unit's limit or a limit for all; the flood's lines stored
420,000 to 442,401 with the defaults, 174,476 to 235,200 with a limit.

Temporary file systems: `/dev/shm` filled to 1,957 MiB, the base refused;
bounded at 1 GiB with the swap at 0, the workload killed at 1,019 MiB and
the base served; with the swap allowed, 940 MiB pushed out and the tmpfs
full, the base refused. `/tmp` by bytes and by inodes (1,048,568 files in
7 to 8 s, 968 MiB of slab): the base refused, with `PrivateTmp=yes` too,
and served with `TemporaryFileSystem=/tmp`.

The pool: with the base's reservation of 512M, the workload wrote 4.7 GiB
and filled the pool, and the base wrote, synced and made 5,650 synchronous
writes a second; without, the workload wrote 5.2 GiB and the base was
refused; with the workload's quota at what was free less 1 GiB, the
workload stopped at 4.2 GiB and the base served.

## What it means

- **What decision 0152 takes:** the base's floor, `MemoryMin=`; the
  workload's bound, `MemoryMax=`, at the memory less the floor and the
  room kept -- a twentieth of the memory, or a gibibyte or a quarter of it
  whichever is less, if that is more, and the workload's swap at its size
  -- the campaign's data compressed thirty times, but an attacker chooses
  what does not compress, which the compressed swap holds whole -- and its
  throttle,
  `MemoryHigh=`, a twentieth below; its swap, `MemorySwapMax=`, an eighth
  of the memory, a quarter of the swap an image keeps; its tasks,
  `TasksMax=80%`; the processors' shares, 1000 to 100. `atomos-init` works
  the numbers out of each machine's memory at every start
  (`atomos_init::layers`), and the claims `layers:floor` and
  `layers:workload_bounded` read them back from the kernel.
- **What it leaves:** no IO control, as none acts on the pool that holds
  every atomos machine's state; no journald limit as a protection --
  its defaults bound what a flood stores, and journald was fair to the
  base's lines; `MemoryLow=`.
- **What it leaves open:** the base's writes share the pool's throttle
  with the workload's, so a workload writing hard holds the base's
  synchronous writes to a few a second -- a question for the owner,
  whether the base's state gets a pool or a device of its own; and the
  temporary file systems the layers share, which the workload fills before
  its memory bound on a machine of more than about 2.7 GiB (roadmap
  M4.89).
- **The catalogue** ([exhaustion attacks](../boot/exhaustion-attacks.md))
  asks the kept protections of every image at every test's boot, each
  broken by its bound taken away.

## What is not measured here

Real NVMe, SATA SSDs and HDDs (the disk was a virtual one, held to a SATA
SSD's rate); io.cost without weights; a separate pool or device for the
base's state; the compressed swap with data that compresses as real data
does (the test's compressed thirty times); `PrivateTmp=disconnected`
(systemd 258); weights between the base's own units; floods over the
network and the connection tracker's table, which are the catalogue's
next rows.
