# 0400 -- The way to sleep and back is held in memory

**Date:** 2026-12-27 · **Status:** proposed (block sleepinmemory, roadmap
M22.625): only the way into sleep is held so far -- the set derived at
build and held by one service, the lane's within the brief of
2026-12-26; the way back to the first picture and the first answered key
is the compositor's, which holds its own pages (rule (b)), carried by the
block 02-wakeheld; a way to sleep with no program started on it, and
holding the names a delay inhibitor looks up, are the owner's questions
below · **Amends:**
[0263](0263-the-hardware-test-harness.md) (the `lid` claim measures the
system disk's reads around every lid) · **Paragraphs:** §3, §5, §12 ·
[measurement 0451](../measurements/0451-what-the-way-to-sleep-reads.md) ·
[the module](../modules/sleep.md)

## Context

A disk may sleep where the kernel cannot see it. The test laptop's system
disk is a USB SSD behind a bridge; after 45 idle minutes it answered its
first direct read in about 880 ms, the next ten in 2 to 4 ms, while runtime
power management said it was active the whole time (QA's round r11,
2026-12-26: eleven `O_DIRECT` reads, `/sys/block/sda/stat`'s read time
+865 ms over them). A lid closed while one page of the way to sleep was
not in memory waited that long: run 1 of the lidphases rounds spent
930.8 ms of 942 ms in its `exec` phase, 862 ms of it in `submit_bio_wait`
under `squashfs_readahead` < `ovl_read_iter` < `__kernel_read` <
`bprm_execve` -- systemd-sleep's own first page read through the overlay
from the squashfs on the slot -- with dm-verity's hash read beside it. With
the way in memory the same closing froze the machine in 73 ms after a fresh
boot and 45 idle minutes, and in 77 ms with the page cache dropped and the
disk awake: reading the way costs nothing on a disk that is awake, and the
disk's own wake on one that is not.

The way is systemd's (0269: "systemd and logind stay"; D-20261223-0720: no
own init, no launcher of our own): logind hears the lid and sends
`PrepareForSleep`, waits for the delay inhibitors (NetworkManager's on the
laptop), and starts `suspend.target`; PID 1 starts `systemd-suspend.service`
through its executor, which executes `systemd-sleep`; it runs the hooks in
`system-sleep`, asks PID 1 to freeze `user.slice` and writes the sleep to
`/sys/power/state`. On the wake the same processes go on, and the
compositor's next frame is the first picture. Nothing of atomos's own is on
the way today (the compositor drops `PrepareForSleep` until M22.109; the
lock is M22.11).

## What others do

Read from their sources this block where it says so; from the lane's
knowledge where it says so, not re-read (the session had no access to the
web).

- **systemd 257** (read: `systemd-suspend.service(8)`, the unit, the
  program's strings and imports on Debian 13): the way executes
  `systemd-executor`, `systemd-sleep` and one program for each hook, reads
  `sleep.conf` and its drop-ins, and freezes `user.slice` through PID 1;
  neither `systemd-sleep` nor `systemd-logind` locks memory. Nothing of
  systemd keeps its way in memory.
- **The kernel** (read: Linux 6.12.122's source): `enter_state()` syncs the
  file systems before it freezes the processes (`ksys_sync_helper`,
  `kernel/power/suspend.c`), unless `/sys/power/sync_on_suspend` is 0;
  `mlock(2)` on a shared mapping of a file marks the page cache's folios
  themselves (`PG_mlocked`, `Documentation/mm/unevictable-lru.rst`), so a
  page one process locks stays for every other reader;
  `MLOCK_ONFAULT` locks only what faults in through the locking mapping
  (`mm/gup.c`), never what another process reads; an open file holds its
  dentry, each dentry its parent (`fs/dcache.c`), so a path walked to it
  reads no directory; squashfs keeps eight metadata blocks and three
  fragments of its own and reads everything else by `submit_bio_wait`.
- **Android** (from knowledge, not re-read: AOSP
  `system/hardware/interfaces/suspend/1.0/default/SystemSuspend.cpp`): the
  suspend is a resident service's thread that opens `/sys/power/state` and
  `wakeup_count` once and writes them when no wake lock is held -- no
  program is started on the way and no path is walked.
- **ChromeOS** (from knowledge, not re-read: `platform2/power_manager`):
  `powerd`'s `Suspender` decides and historically executed a setuid helper
  and a shell script that wrote `/sys/power/state` -- a program started on
  the way, as systemd's is; the hibernation daemon locks its own memory.
- **Locking files in memory** (from knowledge): `vmtouch -l` maps and locks
  files; `earlyoom` and Android's `lmkd` lock their own memory with
  `mlockall`. No system the lane knows holds its way to sleep this way.

## Decision

1. **Every file the way to sleep and back reads is held in memory on every
   machine of hardware that may sleep** (`sleep: allowed`, `target:
   installation`), by one service, `atomos-resident`: it opens each file --
   its name, its directories' names and its inode stay in the kernel's
   caches while it is open -- and maps and locks it whole (`mlock(2)`,
   populated), the page cache's own pages, which every process that reads
   or maps the file finds there. It reads its list at its start and does
   nothing after it; its end is systemd's stop. **Only the way into sleep
   is built**: from the lid to the freeze, and the same processes going on
   at the wake. The way back to the first picture and the first answered
   key runs through the compositor (DRM, Mesa, libinput), whose pages no
   list holds: it holds its own (rule (b), item 9), and the QEMU test then
   holds it to no read of its files up to the first picture and one
   answered key -- the block 02-wakeheld, queued 2026-12-27; until it
   lands, a lid opened after an idle hour may wait on the compositor's
   pages.
2. **The set is derived at build from the finished image, never written by
   hand** (`atomos-engine`'s `resident`, after the image's caches): PID 1,
   its executor and logind by the paths systemd fixes; the system bus's
   daemon, every program the units of `sleep.target`, `suspend.target` and
   `systemd-suspend.service` and the units they want or require start --
   as PID 1 follows them: by the links of a unit's `.wants/` and
   `.requires/` directories and by `Wants=`, `Requires=`, `Requisite=`,
   `BindsTo=` and `Upholds=` in the unit or its drop-ins, in every
   directory the machine's manager reads units from, the units those pull
   in in turn -- by the engine's one reader of what a unit pulls in, the
   one the audit of the boot's waits reads (`units::waited`) --, every program
   of a unit whose program takes logind's `delay` lock -- logind waits for
   it on the way: NetworkManager's (`atomos_resident_interface::list::DELAYING`, each
   unit named once with where its program takes the lock and where its
   build puts its plugins; its files derived, never listed) -- with every
   plugin of its plugin directories, which it loads by `dlopen` and runs
   under its lock (NetworkManager's device plugins, Wi-Fi's among them:
   `<libdir>/NetworkManager/<version>`), and every hook in
   `/usr/lib/systemd/system-sleep` and `/etc/systemd/system-sleep`, by the
   image's own units and files through the one reader of `Exec` lines; a
   script's `#!` interpreter, and where that is `env` the program `env`
   finds, by the one reader of `#!` lines (`edges::Shebang`); each
   program's and plugin's loader and libraries by the one ELF reader's
   search; the units with their drop-ins, `sleep.conf` with its drop-ins,
   and the loader's cache. A library, a unit, a plugin, a hook's file and
   its interpreter a package adds are in the next build's list by
   construction. **What a hook script runs is not**: its commands are no
   file the image says it reads -- a package's `system-sleep/foo` that runs
   `hdparm` has `sh` and its libraries held and `hdparm` read from the
   disk. The desktop image has no hook today (measurement 0451's list names
   none), and the QEMU test's breaker names any file such a hook reads.
   Nor are what a program of systemd's on the way loads by `dlopen` -- the
   optional libraries its dlopen notes name; the QEMU test's breaker names
   any file of them the way reads -- and the names it looks up (10). The
   list is
   `/usr/lib/atomos/resident`.
3. **The bound is 48 MiB, stated once** (`atomos_resident_interface::list::BOUND`;
   the coordinator's rulings of 2026-12-27: 32 MiB at first, 48 MiB at
   14:05 once the list held NetworkManager): the build refuses a larger
   list, a hard error naming its three largest files; the service's
   unit sets the kernel's `RLIMIT_MEMLOCK` to it (`LimitMEMLOCK=`), so the
   kernel refuses a lock past it. The brief aimed at 16 MiB; the way's
   libraries alone are more -- libcrypto, which libsystemd-shared links, is
   6.2 MiB of it, libsystemd-shared 4.2 MiB and libsystemd-core 2.3 MiB.
   The true figure on the desktop image is 90 files, 45,330 KiB (44.3 MiB;
   measurement 0451, run 27), 3.7 MiB under the bound, which is kept (the
   coordinator's ruling of 2026-12-27 evening): NetworkManager's program
   and 37 libraries 20.2 MiB of it, its eight plugins and the four
   libraries they load 2.2 MiB more (ModemManager's `libmm-glib` 1.2 MiB,
   Wi-Fi's plugin 0.3 MiB) -- kept on the list, since without it the way
   into sleep waits on the disk exactly when memory is short, which is
   what this decision is for. The list shrinks by NetworkManager once
   atomos's own network manager has replaced it (roadmap M21.27, block
   12-netswitch); with NetworkManager and before its plugins it was 78
   files, 43,050 KiB (42.0 MiB, run 19); without
   the programs logind waits for it was 34 files, 22,329 KiB (21.8 MiB),
   22,400 kB locked. Most of it is in memory anyway, as PID 1, logind,
   journald and NetworkManager load the same libraries: the page cache grew
   by 4.6 MB when the service started then, and the machine's available
   memory fell by 23 MB.
4. **Least privilege**: a user of the moment with no capability, no
   device (`PrivateDevices=`) and no network, local sockets alone -- it tells systemd it holds over
   `sd_notify` --; the calls of `@system-service`, which hold those that
   lock (`@memlock` is in it in systemd 257: `systemd-analyze
   syscall-filter @system-service`), no filter beside it; its memory its
   bound and 16 MiB beside
   (64 MiB); one task. Its unit scored 0.8 by `systemd-analyze security`
   (systemd 257) and is held running, as every unit of atomos's is. It
   runs under an `AppArmor` profile of its own, compiled from its manifest,
   enforced and loaded by a unit of its own before it starts (decision 0323
   as amended 2026-12-29; the coordinator's rule that a new unit brings its
   own profile): it reads its list and the files it names, under `/usr`
   and `/etc/systemd`, and nothing else. It runs in the agent's layer
   (`base-agent.slice`, decision 0152), since what it holds is the base's
   and no workload's.
5. **PID 1 keeps the way's units loaded**: the service is ordered before
   `sleep.target`, `suspend.target` and `systemd-suspend.service` -- what
   holds the way is up before the way is taken -- and a unit another loaded
   unit names is never unloaded, so PID 1 reads none of their files or
   drop-in directories on the way.
6. **The disk is never kept awake and nothing is written to it**: it is not
   ours to change (the brief, item 3), and waking it costs the battery.
7. **What must be durable waits, and nothing else**: the kernel's sync of
   the file systems before the freeze stays on (0263, amended 2026-12-26:
   data on the disk before sleeping is worth more than a second nobody
   sees); it is measured on every lid (`closing-sync`: 0.05 ms with nothing
   dirty on the test laptop, 868 ms on 2026-12-26 when the harness's own
   writes to a sleeping USB stick were dirty). journald writes the way's
   lines without waiting for the disk, and nothing else on the way writes;
   but where the journal is kept decides what the sync writes. A machine
   without a pool keeps its journal in memory (`Storage=volatile`): the
   way's lines are no file of a disk, and after an idle hour the sync has
   nothing to write. **A machine with a pool keeps it there, and every lid
   writes the way's own lines to the pool**: measured on the QEMU machine
   with a pool (measurement 0451, run 30), every page written and journald
   synced just before the lid as an idle hour leaves them, the way wrote 41
   and 22 lines from logind's `Lid closed.` to systemd-sleep's `Performing
   sleep operation`, and the sync took 15.2 and 41.4 ms -- a transaction
   group of OpenZFS's committed, where one with nothing dirty takes
   0.05 ms. On a disk that slept, that write costs the disk's wake: about
   870 ms on the test laptop's USB SSD (868 ms measured, 2026-12-26), the
   whole of what holding the way gains there. What would avoid it, and
   what each costs in journal lines, is the coordinator's to decide (the
   ruling of 2026-12-27 evening); until then the sync stays on, as 0263
   amended has it.
8. **The `lid` claim says whether the disk was the cause** (amends 0263):
   the system disk -- the parent of the partition
   `/run/systemd/volatile-root` names -- is read from
   `/sys/block/<disk>/stat` just before every lid and once the resume is
   recorded, measured as `system-disk-reads` and `system-disk-read-time`.
9. **atomos's own programs on the way hold their own pages** (rule (b)):
   atomos-hotplug, which takes logind's delay lock where a person sits
   (0310), holds the files it maps -- its program and libraries -- while it
   serves a seat (`atomos_resident_interface::held::Held::of_the_process`) -- once an
   image carries it: none does yet (`atomos_programs::HOTPLUG`, `carried:
   false`). Its program and three libraries are 3,140,672 bytes (3.0 MiB,
   a release build of 2026-12-27), within the 8 MiB of locked memory
   systemd 257 grants every service (`DefaultLimitMEMLOCK=8M`), so its unit
   sets no bound of its own; the compositor holds its own for the way back
   (02-wakeheld); the lock screen inherits the rule (M22.11, amended).
10. **What a lock of files cannot hold is named, not hidden**: a name a
    program looks up that no held file's path walks, and a link's own text,
    are read from the squashfs's directory and inode tables once the kernel
    let go of them -- no file there to lock. Measured (0451): the way's own
    programs read nothing once it is held, and the one read left on the way
    is NetworkManager's `readlink("/etc/resolv.conf")`, 71 ms before the
    sleep's entry, while logind waits for its delay inhibitor -- one
    metadata block, on the test laptop 880 ms if the disk slept and the
    name had been let go of. The QEMU test holds every process that read
    the disk with nothing held -- but the test's own commands and the
    lid's own readers, the harness's switch among them -- to no read of
    the disk with the way held, so that a program the list no longer
    holds is found under its own name -- a page of theirs
    mapped and read again, which is what a lock holds of them; a page
    swapped back in from memory's own swap is no read of the disk and no
    file's -- with memory reclaimed as pressure reclaims it first
    (`memory.reclaim` of the units logind waits for and of the holder's
    slice, which its pages are counted to: dropping the page cache never
    takes the pages a running process maps); it names every other reader
    with its stack, and the `lid` claim counts every read. Holding the names a delay inhibitor
    looks up is not built: it is the owner's second question below.
11. **The test proves one direction, and judges no time**: every file the
    way read with nothing held is one the list names, and with the list
    held none of the way's programs reads the disk -- the list holds at
    least what the way reads. That the way reads every file of the list is
    not shown: of the 34 files the way into sleep was held by before the
    programs logind waits for joined it, 20 were read in the unheld round;
    the others (the bus daemon and `dbus-send` with libdbus
    and libexpat, the units, among them) are read where their programs
    start, which a running machine did long before. A file listed needlessly
    costs its pages and stays green; one the derivation drops that the way
    reads turns the breaker red. The closing's time is said, not judged:
    QEMU's throttle sets what a read costs there, so R22.48's 200 ms is
    judged on the test laptop's own disk by the `lid` claim.
12. **A virtual machine holds nothing** (`target: vm`): it has no lid, and
    its disk is its hypervisor's, which never sleeps inside itself; holding
    the way there would lock about 44 MiB for nothing. The service is laid
    where the target is hardware alone. Whether a member of a k3s cluster
    counts as a machine that provides nothing is not decided here.

## Options weighed

- **(a) One service that holds the derived files** -- chosen (1-5). It
  holds what systemd's programs read without changing systemd, the way's
  shape or any decision; its cost is memory, bounded and measured.
- **(b) The programs that run anyway lock their own part**: systemd's and
  NetworkManager's programs are not ours to change (D-20261223-0720: no
  patches). It is the rule for atomos's own programs on the way (9):
  atomos-hotplug's code now, holding once an image carries it, the
  compositor with 02-wakeheld.
- **(c) Reading the way in anew on a sign that sleep is near**: the read
  itself wakes the sleeping disk and waits the same 880 ms, only earlier --
  logind waits for its delay inhibitors in between -- and a lid closed
  without a sign gets none. Not built and not measured: it can gain nothing
  by its construction.
- **(d) No program started on the way** (archreview-r73's addendum): a
  resident program of atomos's writes `/sys/power/state` itself, as
  Android's does. It would hold less only by systemd-sleep's and the
  executor's own files and `libsystemd-core` (about 2.6 MiB on Debian 13):
  logind, the lid's receiver, and PID 1 load the same libsystemd-shared,
  libcrypto and libc, which stay held. What it gains is time: on the test
  laptop the `exec` phase was 62.3 ms of the 73 ms closing (r11), about
  50 ms of it the RCU grace period of the executor's move into its control
  group (follow-ups 2026-12-26 22:15), and none of it a read once the way is
  held. It cannot be built inside the decisions: logind starts
  `suspend.target`, no unit runs without a program, and a sleep that
  bypassed logind would bypass `PrepareForSleep` and the delay inhibitors
  that NetworkManager, the hotplug service (0310) and the lock (M22.11)
  wait on -- against 0269 and D-20261223-0720. **The owner's question**,
  below.

## What it gains, by the kind of disk

| System disk | A read after it slept | Measured |
| --- | --- | --- |
| USB SSD behind a bridge (the test laptop) | about 880 ms, invisible to the kernel | yes: r11, 2026-12-26 |
| NVMe | at most the exit latency of a state APST enters, which Linux bounds by `default_ps_max_latency_us` = 100,000 µs (`nvme_configure_apst`); atomos sets no other value | not measured |
| SATA SSD | link power: Slumber at most 10 ms, DevSleep at most 20 ms (`SATA_MOBILE_LPM_POLICY` 3, Debian's) | not measured |
| SATA disk that spins down by its own timer | seconds; atomos sets no standby timer | not measured |
| Any disk, the page evicted under memory pressure | a read of the way's page, milliseconds on a disk that is awake | yes: 77 ms closing with the cache dropped, r11 |
| virtio in QEMU, reads throttled | as throttled: the QEMU test's | measurement 0451 |
| Any disk of a virtual machine (`target: vm`) | nothing held: no lid, and the hypervisor's disk does not sleep inside the guest (12) | -- |
| A disk that holds a pool with the journal (any machine with a pool) | the sync before the freeze writes the way's own journal lines (22 to 41 a lid) on every lid: on a disk that slept, its wake -- about 870 ms on the test laptop's USB SSD -- whatever is held (7) | yes: the sync 15.2 and 41.4 ms under QEMU, every page written and journald synced just before the lid (0451, run 30); a sync to a sleeping USB SSD 868 ms (2026-12-26) |

The bytes held are the same on every machine of hardware that may sleep:
measurement 0451.

## The owner's questions

**Q. May the sleep be written by a program of atomos's that is already
running, with no program started on the way?** It gains about 60 ms on
every lid of the test laptop (the `exec` phase, measured), and would hold
about 2.6 MiB less. It means atomos's own sleep step in place of
systemd-sleep, and either logind still deciding -- which it cannot without
starting a unit -- or logind's sleep, its `PrepareForSleep` and its
inhibitors replaced: against "systemd and logind stay" (0269) and "no
launcher of our own" (D-20261223-0720).

- **(A, recommended) No: systemd's way, held in memory** -- built here. The
  closing is within 200 ms with room (73 ms), and nothing waits for a disk.
- **(B) An atomos sleep step**, once systemd offers a way to hand it the
  sleep without a program (none in 257), or by a decision that replaces
  logind's sleep: a block of its own, after the owner's word.

**Q2. Shall the names the delay inhibitors look up on the way be held
too?** NetworkManager's `/etc/resolv.conf` is the one read left (10). A name
is held by an open descriptor of its own (`O_PATH`, no data); a link's text
is held by nothing a program can lock, and stays in memory only while the
kernel keeps it. Which names an inhibitor looks up is no file of the image
to derive from -- only a trace of a lid knows it. The inhibitors'
programs and libraries are held already (item 2 and item 9, the
coordinator's ruling of 2026-12-27); this question is about names alone.

- **(A, recommended) Yes, by measurement**: the QEMU test's trace names
  the lookups of every delay inhibitor of the desktop image; the derivation
  adds the names the image's network service manages (`/etc/resolv.conf`,
  laid by the `networks` module), held by `O_PATH`; a link whose text the
  kernel let go of is still read, and stays named by the trace. A block of
  its own (about a day).
- **(B) No**: the name is looked up on every change of the networks, so it
  is in the kernel's caches on a machine that is used; the read is left
  named and counted, and the test laptop's claim says whether it happens.

## Consequences

- A new program, `atomos-resident`, on every image of hardware that may
  sleep; its unit is the sleep module's for `allowed`, which wrote nothing
  before. A virtual machine that may sleep writes nothing, as before.
- atomos-hotplug links atomos-resident's holder and holds its own pages
  while it serves a seat, on the first image that carries it.
- `atomos-syscall` locks and asks residency (`memory`) over the one
  `mmap(2)` of atomos, atomos-syscall-process's `mapping`, its read-only
  shared kind (SC-19; the coordinator's ruling of 2026-12-27, 12:25:
  screencast2's frame, to which this block adds `lock` and `resident`).
- A program's manifest (decision 0323) has a bound of locked memory
  (`Limits::locked`); its unit says `LimitMEMLOCK=` where it has one, and
  its walls stay `@system-service`'s, which lock.
- The `lid` claim's record has two measures more.
- The test daemon says which files grew in memory (`resident-pages`).
