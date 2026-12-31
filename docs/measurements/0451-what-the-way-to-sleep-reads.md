# 0451 -- What the way to sleep and back reads

**Date:** 2026-12-27
**Question:** Which of the system's files does the way from a closed lid
to the freeze, and from the wake back to the running programs, read; how
many bytes does holding them in memory cost; and does the way read the
disk once they are held (decision 0400)?
**Answer:** on the final shape (runs 24 to 30), **90 files, 45,330 KiB
(44.3 MiB), held whole -- 45,480 kB locked, the machine's available memory
50 MB less -- 3.7 MiB under the bound of 48 MiB**: the way's own files,
the programs logind waits for (NetworkManager) and the eight plugins
NetworkManager loads with the four libraries they need. With memory
reclaimed as pressure reclaims it and the disk's reads throttled, **no
process that read the disk with nothing held read it with the way held**
-- run 29: 0 reads of the system disk from the lid to the resume, the
person's slice frozen 130.2 ms after the lid; with nothing held the same
lid read 30 files, NetworkManager 52 times, none outside the list. Where
the journal is kept on a pool, **every lid writes the way's own journal
lines to it** -- 22 to 41 lines, the sync 15.2 to 41.4 ms under QEMU
(run 30) --, which on a disk that slept costs its wake. The history: the
way's own files were **34 files, 22,329 KiB (21.8 MiB), held whole: 22,400
kB locked, the machine's available memory 23 MB less**; with the programs
logind waits for (NetworkManager, decision 0400 as amended) **78 files,
43,050 KiB (42.0 MiB)**: over the first bound of 32 MiB, which the build
refused (run 18), and under the bound of 48 MiB the coordinator set then
(2026-12-27, 14:05). With the page cache
dropped and nothing held, the way read 20 of them from the disk -- 377
pages, about 1.5 MiB -- and nothing outside the list. With them held and
the disk's reads throttled to 64 KiB a second, none of the way's own
programs read the disk in any of the four traced held rounds (runs 11 to
14); the last froze the person's slice in 88.3 ms and read the disk not
once. Runs 10 to 13 read it once, and where traced that read was a lookup
of the name `/etc/resolv.conf` by NetworkManager while logind waited for
its delay inhibitor, which no held file can serve (below), and which cost
the closing up to 240 ms under the throttle. The
brief's aim of
16 MiB is not met: libcrypto (6.2 MiB), libsystemd-shared (4.2 MiB) and
libsystemd-core (2.3 MiB) alone are 12.8 MiB, and every one of them is
read on the way.

---

## Input

- **Machine:** the QEMU desktop machine of the effect tests
  (`desktop_session`, `alarms::Desktop`): a person logged in, the lid the
  hardware harness's uinput switch, sleep in S3, woken by the real-time
  clock's alarm. Debian 13, Linux 6.12.122, systemd 257. The guest ran on
  `atomos-build2`; the base is 721ebf68db with the block's staged tree.
- **Runs:** the QEMU test
  `desktop_session::the_way_to_sleep_and_back_reads_no_disk` (since in
  `power`), runs 7 to
  29 of 2026-12-27, and `pools::a_lid_closed_where_the_journal_is_on_the_pool_waits_for_the_way_s_own_lines`,
  runs 28 and 30, on the machine with a pool of the effect tests
  (`pooled`, its journal kept on the pool) (captures in the lane's
  `offload-logs/sleepinmemory-captures/`); the figures below are run 11's
  but where a run is named.

## The method

Each round drops the page cache (`echo 3 > /proc/sys/vm/drop_caches`),
takes a snapshot of every system file's resident pages
(`atomos-testd resident-pages`, `mincore(2)` over each file mapped),
reads back the test's own way in (an SSH login and the harness's
`--version`), starts a block trace of its own (`block_bio_queue` with the
kernel stack; run 12 also `power/suspend_resume` and a probe on
`do_readlinkat` naming each path), and runs the harness's `lid` claim;
then it reads which files grew. A control round without a lid names what
the test itself reads; no round counts it.

- **held:** `atomos-resident` running, the disk's reads throttled by
  QEMU (`block_set_io_throttle`, 64 KiB/s) from before the lid until the
  harness recorded the resume.
- **unheld:** the service stopped, the disk as it is: what grew and was
  not the test's or the harness's own (its uinput module and udev's
  database, which grew in the held round too) is what the way reads.

## Results

### The list (`/usr/lib/atomos/resident`, derived at build)

| Bytes | File |
| ---: | --- |
| 42,315 | `/etc/ld.so.cache` |
| 1,102 | `/etc/systemd/sleep.conf` |
| 248,408 | `/usr/bin/dbus-daemon` |
| 30,944 | `/usr/bin/dbus-send` |
| 468 | `/usr/lib/systemd/system/sleep.target` |
| 511 | `/usr/lib/systemd/system/suspend.target` |
| 556 | `/usr/lib/systemd/system/systemd-suspend.service` |
| 133,504 | `/usr/lib/systemd/systemd` |
| 150,000 | `/usr/lib/systemd/systemd-executor` |
| 309,768 | `/usr/lib/systemd/systemd-logind` |
| 47,488 | `/usr/lib/systemd/systemd-sleep` |
| 225,672 | `ld-linux-x86-64.so.2` |
| 38,832 | `libacl.so.1` |
| 84,728 | `libapparmor.so.1` |
| 174,008 | `libaudit.so.1` |
| 396,256 | `libblkid.so.1` |
| 1,995,216 | `libc.so.6` |
| 30,632 | `libcap-ng.so.0` |
| 47,288 | `libcap.so.2` |
| 206,776 | `libcrypt.so.1` |
| 6,529,600 | `libcrypto.so.3` |
| 350,360 | `libdbus-1.so.3` |
| 186,528 | `libexpat.so.1` |
| 977,112 | `libm.so.6` |
| 502,512 | `libmount.so.1` |
| 67,584 | `libpam.so.0` |
| 711,216 | `libpcre2-8.so.0` |
| 182,560 | `libseccomp.so.2` |
| 202,984 | `libselinux.so.1` |
| 1,131,784 | `libsystemd.so.0` |
| 125,376 | `libz.so.1` |
| 825,336 | `libzstd.so.1` |
| 2,455,984 | `libsystemd-core-257.so` |
| 4,451,744 | `libsystemd-shared-257.so` |
| **22,864,832** | **34 files, 22,329 KiB** |

The libraries are under `/usr/lib/x86_64-linux-gnu/` (the two of systemd
in its `systemd/`). `atomos-resident` said `holds 34 of the 34 files the
way to sleep and back reads, 22329 KiB, in memory`; the kernel counted
`Mlocked: 22400 kB` (whole pages).

### What holding costs

The service stopped and the cache dropped, then started:

| | Cached | Mlocked | MemAvailable |
| --- | ---: | ---: | ---: |
| unheld | 243,336 kB | 0 kB | 1,369,528 kB |
| held | 247,964 kB | 22,400 kB | 1,346,460 kB |

The page cache grew by 4.6 MB only: most of the held pages were in it
already, as PID 1, logind and journald map the same libraries. What the
machine loses is their being evictable, 23 MB of available memory.

### What the way read with nothing held (run 11, unheld)

20 files, every one in the list; 377 pages; 22 reads of the disk, 3 ms:

| Pages before | after | File |
| ---: | ---: | --- |
| 0 | 1 | `/etc/systemd/sleep.conf` |
| 27 | 37 | `systemd-executor` |
| 0 | 12 | `systemd-sleep` |
| 9 | 10 | `libacl` |
| 20 | 21 | `libapparmor` |
| 32 | 43 | `libaudit` |
| 42 | 59 | `libblkid` |
| 6 | 8 | `libcap-ng` |
| 10 | 12 | `libcap` |
| 18 | 51 | `libcrypt` |
| 1,348 | 1,362 | `libcrypto` |
| 206 | 214 | `libm` |
| 104 | 123 | `libmount` |
| 16 | 17 | `libpam` |
| 94 | 100 | `libpcre2-8` |
| 44 | 45 | `libseccomp` |
| 48 | 50 | `libselinux` |
| 178 | 199 | `libsystemd` |
| 460 | 580 | `libsystemd-core-257` |
| 941 | 1,036 | `libsystemd-shared-257` |

The block trace names the readers: logind read one file through the
overlay, NetworkManager looked up one name in a directory, systemd-sleep's
`execve` and its first pages faulted in 18 reads within 32 ms, and once
after the wake systemd-sleep faulted one more page.

### With the way held (runs 10 and 11, held)

| | run 10 | run 11 | run 12 | run 13 | run 14 |
| --- | ---: | ---: | ---: | ---: | ---: |
| closed-to-frozen | 255.3 ms | 69.3 ms | 95.0 ms | 348.8 ms | 88.3 ms |
| `exec` phase | 245.8 ms | 63.6 ms | 89.1 ms | 338.7 ms | 78.4 ms |
| resume | 403 ms | 251 ms | 257 ms | 336 ms | 319 ms |
| system disk reads | 1, 133 ms | 1, 0 ms | 1, 0 ms | 1, 240 ms | 0 |

Run 14 dropped the kernel's names and inodes a second time after the
snapshot (which opens every system file), so that a name the way looks up
and no held file holds is read as on a machine that let go of it; its
held round read the disk not once -- NetworkManager did not look the link
up that time -- and its unheld round read 20 files, all listed, by logind
and systemd-sleep.

No file of the list grew in either. Run 11's trace names its one read:
NetworkManager looked up a name in a directory of the squashfs under the
overlay (`squashfs_lookup` < `ovl_lookup` < `do_readlinkat`), 8 ms before
systemd-sleep's start -- the same sector in the unheld round, 24 ms after
logind's first read there. Run 12 named it by a probe on `do_readlinkat`:
`readlink("/etc/resolv.conf")`, 71 ms before the sleep's entry
(`suspend_enter`), while logind waited for NetworkManager's delay
inhibitor -- a name's lookup and a link's text, which no held file holds
(decision 0400, item 10). The other reads of the held round were the
harness's own lid: `modprobe uinput` and udev's `hwdb.bin` for its new
switch, before the lid. Run 10's 133 ms is the throttle's cost of the same
lookup; its `exec` phase carried it, as run 13's carried 240 ms, while
runs 11's and 12's cost nothing, the throttle's burst letting one small
read through. The one read decides the closing's time under the throttle;
the QEMU test therefore says that time and does not judge it -- R22.48's
200 ms is judged by the `lid` claim on the test laptop's own disk -- and
judges by the block trace instead: none of the way's programs (the list's
executables: PID 1, its executor, logind, systemd-sleep, the bus's daemon
and `dbus-send`) read the disk in any held round, while with nothing held
logind and systemd-sleep did (the traces of runs 11, 13 and 14).

The unheld rounds' closings (10.26 s in run 11, 9.22 s in run 12, nearly
all of it `exec`) are no figure of the way's: their lids came about 20 s
after the held rounds' resumes, and logind acts on a lid closed within its
`HoldoffTimeoutSec` (30 s) of a resume only once that has passed -- the
trace shows no read and no waiting task in between. The way's own reads in
them took 3 ms together.

### With the programs logind waits for (run 19)

Decision 0400 as amended lists the programs logind waits for -- on the
desktop image NetworkManager -- with their libraries and units, and holds
the way on hardware alone; run 19 booted the desktop built for hardware
(`target: installation`) and, for this measurement only, with the bound
raised to 64 MiB, since the build refused the list at 32 MiB (run 18:
44,236,800 bytes, its largest libcrypto, libsystemd-shared and
`/usr/sbin/NetworkManager`). `atomos-resident` said `holds 78 of the 78
files the way to sleep and back reads, 43050 KiB, in memory` (42.0 MiB);
the kernel counted `Mlocked: 43200 kB`, and the machine's available
memory fell by 29.3 MB (1,694,212 kB to 1,664,876 kB). NetworkManager
brings 44 files, 21,219,328 bytes (20.2 MiB): the program (3.6 MiB),
`busctl`, which its unit runs, the unit and its four drop-ins, and 37
libraries -- GLib's, GnuTLS's and those of the libcurl it checks
connectivity with (libgnutls 2.1 MiB, libgio 2.0 MiB, libunistring
1.9 MiB, libp11-kit 1.6 MiB, libglib 1.3 MiB, libssl 1.1 MiB,
libcurl-gnutls 0.9 MiB, libkrb5 0.9 MiB and 29 smaller).
The way's lid still closed in 134 ms to the freeze in the unheld round.

### The final shape (runs 24 to 29)

From run 24 each round reclaims the units logind waits for and the
holder's slice, and judges reads by the disk they reach, the swap device
apart (below). Run 24 (green): held, no read of the system disk, the
slice frozen in 128.7 ms; unheld, NetworkManager read the disk 70 times
and the lid 29 files, none outside the list. Run 25 (green, the
mapping in its final form): held, NetworkManager 0 reads, frozen in
93.5 ms, one read of the system disk by none of the way's programs;
unheld, NetworkManager 66, 29 files. Run 26 (green, the desktop built for
hardware from its own fixture, `data/machines/held`): held 78 of 78 files,
no read of the system disk, frozen in 98.0 ms; unheld 30 files,
NetworkManager 66.

Run 27 held the plugins too (decision 0400 as ruled on 2026-12-27
evening): `holds 90 of the 90 files the way to sleep and back reads,
45309 KiB, in memory`, `Mlocked: 45480 kB`, the available memory 50.4 MB
less. NetworkManager's plugin directory
(`/usr/lib/x86_64-linux-gnu/NetworkManager/1.52.1`) brings eight plugins --
Wi-Fi's 318,648 bytes, `libnm-wwan` 141,392, Bluetooth's 100,488, and the
team, settings (ifupdown), ADSL, PPP and WWAN plugins, 34,968 to 51,344
each -- and the four libraries they load besides NetworkManager's:
ModemManager's `libmm-glib` (1,255,336), `libbluetooth` (194,472),
`libjansson` (59,752) and `libteamdctl` (31,080); 12 files, 2,312,832
bytes, 2,280 KiB in whole pages. Run 27 judged the held round by every
process that read the disk with nothing held, but the test's own and the
lid's own (below): it was red, as its control round did not reclaim
memory as a round does, and so did not see SSH's processes read back the
libraries that counted to the holder's slice. From run 29 the control
round reclaims as a round does. Run 29 (green): the held round judged by
NetworkManager, `atomos-system-m`, `dbus-daemon`, `gdbus`,
`systemd-logind` and `systemd-sleep` -- the readers with nothing held,
but the test's and the lid's --, none of which read the disk; 0 reads of
the system disk from the lid to the resume, frozen in 130.2 ms;
unheld, 30 files read on the way, NetworkManager 52 reads, none outside
the list.

### Where the journal is on a pool (runs 28 and 30)

The pooled machine of the effect tests keeps its journal on its pool
(`Storage=persistent`); the harness's `lid` was closed on it twice, each
time right after `sync && journalctl --sync && sync` in the same command
-- what journald's own interval and OpenZFS's transaction groups have
written by an idle hour. Run 30: the sync before the freeze took
15,180 and 41,427 us (`closing-sync`; the kernel's own line `Filesystems
sync: 0.014 seconds`), with 106,496 and 94,208 bytes dirty at the lid
(the harness's own start among them), and the way wrote 41 and 22 lines
to the journal from logind's `Lid closed.` to systemd-sleep's `Performing
sleep operation` -- logind's, NetworkManager's taking its devices down,
PID 1's and the kernel's of the lockdown. A sync with nothing dirty took
0.05 ms on the test laptop; these wrote a transaction group to the pool.
On a disk that slept the write waits for the disk's wake: a sync to the
test laptop's sleeping USB SSD took 868 ms on 2026-12-26. Run 28 asked a
third lid with the disk's writes held back by QEMU's throttle as well: the
sync then waited longer than the network stays up on the way --
NetworkManager had taken it down for the sleep --, SSH's session ended,
and no record came; the method was dropped, as the laptop's measured
868 ms says what such a write costs.

## What the method cannot show

- **Mapped pages stay through `drop_caches`.** Dropping the page cache
  evicts only pages no process maps: the libraries and programs that PID
  1, logind, journald and NetworkManager have mapped stayed resident in
  runs 7 to 16, so a fault of a running program's own pages -- a delay
  inhibitor's `PrepareForSleep` handler reclaimed under memory pressure --
  could not happen in them, and "the way's own programs read nothing once
  held" held there only for files nobody had mapped. Memory is therefore
  reclaimed as pressure reclaims it, `memory.reclaim` of cgroup v2, which
  evicts mapped pages that are not locked. Where it is asked decides what
  is shown:
  - Run 19 reclaimed the whole machine (`4G` into the root cgroup's): the
    held round's lid never closed, as logind did not open the harness's
    new lid device within 30 s -- udev's workers, the compositor and the
    apps read their evicted pages back through the 64 KiB/s throttle --;
    and NetworkManager faulted no page in the unheld round.
  - Run 21 reclaimed NetworkManager's unit alone: its 1.0 MB of file pages
    went (files of its own that are not listed, and not read on the way
    either), but its listed files' pages are counted to the control group
    that read them first, the holder's, so the unheld round took nothing
    of them; and its major faults (128 held, 126 unheld) were its anonymous
    pages swapped to zram and back, which no file list holds and which
    read no disk.
  - From run 22 each round reclaims, just before the lid, the units of
    the programs logind waits for and the slice of the service that holds
    the way (`base-agent.slice`), into whose group the holder's pages fall
    once it stops; and it judges every reader by its reads of the disk in
    the block trace, a read of the swap device (zram) apart: a page
    swapped back in, no read of the disk. Run 22 told them apart by
    `swap_read_folio` in a read's stack, but the trace keeps no stack for
    some reads, and run 23 so counted three swap-ins as NetworkManager's;
    from run 24 the swap's device decides. Run 22: held, NetworkManager
    read the disk not once and the lid closed in the bounds (resume
    284 ms); unheld, NetworkManager read it 67 times -- the breaker shows
    its pages are taken by pressure and needed on the way. Asking `1G`
    of a group answers `EAGAIN` once nothing more can go, which is what
    is asked.
- **Who is judged is who read.** The held round is judged by the
  processes that read the disk with nothing held, by their names, but the
  test's own commands (a control round, traced, its memory reclaimed as a
  round's) and the lid's own readers (`THE_LID_S_OWN`: the harness, udev's
  worker and the module loader that make its switch, the session it keeps
  open, the kernel's workers). A program of the way that reads only with
  the way held, and never without, is not judged by name -- its file is,
  where it is listed, by what grew in memory.
- **One direction only.** The test proves that what the way read is
  inside the list, file by file (nothing read is missing from it). It
  does not prove that every listed file is read: 14 of the first list's
  34 (the bus's daemon and `dbus-send`, libdbus, libexpat and the units
  among them) were never seen read on a lid of the QEMU machine -- either
  they were in memory already or that lid did not read them; the trace
  cannot tell which. A file the derivation lists needlessly costs memory
  and keeps the test green. Only the files that are read
  turn it red when the derivation drops them.
- **No time is judged here.** QEMU's throttle sets what one read costs, so
  the closing's time under it says how many reads there were, not how
  long a laptop's disk takes; the time is printed, and R22.48's 200 ms is
  judged by the `lid` claim on the test laptop's own disk.
- **Only the way into sleep.** The way back -- from the wake to the first
  picture and the first answered key -- is the compositor's, which holds
  its own pages with the block 02-wakeheld; the test stops at the resume
  the harness records and presses no key.

## Reading against the decisions

- Decision 0400's derivation holds: what the way read with nothing held is
  inside the list, file by file.
- The bound (`atomos_resident_interface::list::BOUND`, 48 MiB by the coordinator's
  ruling of 2026-12-27, 14:05, after 32 MiB at first, kept by the ruling
  of that evening) holds the way with the programs logind waits for and
  NetworkManager's plugins, 44.3 MiB, with 3.7 MiB to spare.
  NetworkManager is 22.4 MiB of it and stays on the list: without it the
  way into sleep waits on the disk exactly when memory is short. Its
  pages are file pages of programs that run anyway, so holding them costs
  nothing while memory is plentiful; the list shrinks by them once
  atomos's own network manager has replaced NetworkManager (roadmap
  M21.27, block 12-netswitch). The 16 MiB the brief aimed at is not
  reachable while the way loads systemd's shared library and libcrypto.
- Decision 0400 item 7 holds on a machine without a pool, whose journal is
  in memory; on one with a pool the sync before every freeze writes the
  way's own lines to it (runs 28 and 30), which item 7 now says, and what
  would avoid it is the coordinator's to decide.
- A held file keeps its name and its directories in the kernel's caches,
  but a name the way looks up and the list does not name is read from the
  squashfs's directory table: NetworkManager's lookup is such a read, on
  the test laptop 880 ms if its disk slept and the kernel had let go of the
  name. Decision 0400 names it (item 10) and asks the owner whether such
  names are held too (Q2).

## Reproducing

```text
~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- -p atomos-cli --features qemu \
  --test qemu -- the_way_to_sleep_and_back_reads_no_disk --nocapture
```

```text
~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- -p atomos-cli --features qemu \
  --test qemu -- a_lid_closed_where_the_journal_is_on_the_pool_waits_for_the_way_s_own_lines \
  --nocapture
```

Every line of the measurement starts with `MEASURED 0451`.
