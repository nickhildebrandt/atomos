# Health and long operation

2 November 2026 · decomposition, built a step at a time · V5 · built: steps 1 to 6 and the trim test

The owner's answer (round 15, [decided](decided.md#health-and-long-operation)):
the system looks after itself, with a default that could run forever while
integrity, function, authenticity, security and stability stay assured, and
hardware faults are caught early -- each with claims and tests, everything into
the journal. This page is the cut, and what each step costs where round 15's
3.4 asks that it be said before it is built.

## The steps

### 1. A scrub every month, and the device error counters watched

**Built.**

ZFS keeps a checksum of every block and a scrub reads them all: it finds
what went bad silently on a disk nobody read, and on a pool with a second copy
repairs it from that. OpenZFS's own scrub timers are not enabled; the storage
module writes its own, per pool (decision 0054, M19.4):

- **`atomos-scrub-<pool>.timer`**, monthly, randomised within a day so that a
  fleet does not scrub at once, persistent so that a month missed while off
  is made up once at the next boot -- from systemd's record of the last
  start, which the pool keeps (the state model's place of the timers'
  records, roadmap M24.61; [Q-293](../QUESTIONS.md#settled));
  its service runs `atomos-pools scrub`, which starts the scrub through
  libzfs and waits for it; ZFS runs it in the kernel at the
  pace it gives a scrub, and waits for its end; what it found and repaired
  `zed` says in the journal.
- **`atomos-device-errors-<pool>.timer`**, daily: `atomos-pools health`,
  which reads the pool's state through libzfs and says it healthy or what is
  wrong -- a device's read, write or checksum errors, a device missing, data
  lost, ZFS's status -- and the check fails on anything but healthy, each
  trouble said at the error level.

Each service is atomos's own unit under the baseline, as root
(`Root::PoolUpkeep`, roadmap M19.76: `/dev/zfs` is root's alone) with no
network and `/dev/zfs` alone of the devices: the scrub holds
`CAP_SYS_ADMIN`, which ZFS asks of one, and the check nothing.

Claimed per pool: the scrub's timer is active (`storage:scrubbed_monthly`),
a scrub runs to its end under that confinement (`storage:scrubs`), the
counters' timer is active (`storage:errors_watched`), and their check passes
under its own (`storage:device_errors`). Broken by stopping a timer, and by
a drop-in that makes the scrub fail; the counters are the kernel's, and
nothing short of a failing device raises them -- said so. The long run
(Q-266) shortens the month to an hour and claims the scrub ran.

**Cost (3.4):** a scrub reads every block of the pool once a month: on a pool
of a few terabytes, hours of reading, in the idle I/O class, which yields to
everything else; the counters' check is a few milliseconds a day.

### 2. SMART, on real disks

**Built** ([`health`](../modules/health.md)). `smartd` (smartmontools,
Debian's) over every disk that answers SMART, reading alone, its findings in
the journal; not on a virtual machine, whose disks are the host's to watch,
as Debian's unit already has it. Confined to reading the disks, with the two
capabilities asking one takes. Claimed everywhere: on a virtual machine
skipped, anywhere else running and watching every disk `smartctl` finds; its
line the one of what reads; and no disk failing. The regular short and
extended self-tests go to the disks atomos holds whole alone -- the one it
started from and its pools' members', found by their partitions' GUIDs where
every partition is one the installer recorded laying out -- started by
`atomos-disk-self-test` from two timers (roadmap M7.92): a disk of another
system is only read. Tested on a bench --
a QEMU machine systemd takes for hardware -- with an emulated SATA and NVMe
disk, and a mirror of a SATA and an NVMe disk beside another system's SATA
and NVMe disks.
**Cost:** a short self-test a week, an extended one a month on the
fifteenth, away from the scrub, both run by the disk itself.

### 3. Hardware errors: rasdaemon

**Built as [Q-294](../QUESTIONS.md#settled)
recommends** ([`health`](../modules/health.md)): memory and processor errors
(EDAC, MCE) are in the journal as the kernel reports them, decoded, and a page
that keeps failing is taken out by the kernel; atomos's health watch,
`atomos-node-health`, reads every memory controller's error counters each
minute, says each rise once, and claims them nought (roadmap M7.16).
rasdaemon itself, which round 15 decided on, would add some 56 MB of
Perl and SQLite to every image for a database that does not outlive a boot:
asked. **Cost:** a few files read on the minute the sensors are read on.

### 4. A hardware watchdog

**Built** ([`health`](../modules/health.md)). systemd's own
(`RuntimeWatchdogSec=1min`, in a drop-in of `system.conf`), where the machine
has one: a hung machine reset. Claimed everywhere: a minute asked for, and
where a watchdog device is there, pinged. Tested on the bench, which has
Intel's 6300ESB. **Cost:** nothing a running machine notices.

### 5. Temperatures and fans

**Built** ([`health`](../modules/health.md), roadmap M7.16). The kernel's
sensors (hwmon), watched by `atomos-node-health`, a program of atomos's in
Rust: woken by a driver's notification of an alarm and the kernel's
announcement of a monitor, and read again once a minute for what raises no
event; said in the journal where they pass their limits -- a critical mark
critical, a high one a warning -- once as they get there and once as they
are back, each a message of the catalogue. Claimed: the watch running, and
its verdict no sensor past a critical mark. QEMU has no sensors: the watch is
tested over a tree laid out as the kernel's. **Cost:** a few files read a
minute, by a process that was asleep, and no program started.

### 6. A light balance now and then

**Withdrawn with btrfs** (decision 0054, M19.4): ZFS has no chunks to
rewrite, and a pool of it does not say it is full with space free in
half-empty ones. What took its place is the pool's room watched every day
(Q-296).

### Not built, and the one test instead

No defragmentation (it breaks the sharing between snapshots, and buys an SSD
nothing). **Trim, built** ([`storage`](../modules/storage.md)):
`atomos-trim-<pool>`, `atomos-pools trim` every Sunday, a week from the scrub --
claimed, its timer active (`storage:trimmed_weekly/<pool>`) and a trim run to
its end under its confinement (`storage:trims/<pool>`); a pool no disk of
which takes a discard has nothing to trim, and says so.
Debian's own weekly `fstrim.timer` stays as Debian enables it
([`apt`](../modules/apt.md)), for what is not on a pool.

### What else long unattended operation lacks

Proposed, as the owner asked. **Who hears it**: everything above is in the
journal, a failed unit and a claim, and on a machine nobody sits at nobody
reads the journal -- [Q-295](../QUESTIONS.md#settled)
recommends one machine of the project collecting every machine's. **And
four smaller gaps** ([Q-296](../QUESTIONS.md#settled)):
a pool filling up, warned at 90 % -- **built**, `atomos-pool-room-<pool>`
([`storage`](../modules/storage.md)); a kernel that panics, which hangs for
good where there is no watchdog, rebooted after ten seconds -- **built**,
`kernel.panic=10` ([`hardening`](../modules/hardening.md)); power lost, through a
UPS a configuration names, later; and the journal outliving a full pool,
[Q-287](../QUESTIONS.md#settled) -- **built**, a ZFS reservation of the
journal's dataset ([`storage`](../modules/storage.md)).

**And the evidence of a panic** (roadmap M7.49, after the test laptop's
panic of 2026-12-17 left nothing to read): **built**, [decision
0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md)
-- the kernel writes the end of its log to the firmware's variable store as
it panics (`efi_pstore`, on every machine, named on the kernel command
line), and at the next start `systemd-pstore` writes it into the journal,
kept on the pool, and clears the store; four claims and a panic in QEMU
read back ([`health`](../modules/health.md)).
