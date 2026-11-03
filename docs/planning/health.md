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

btrfs keeps a checksum of every block and a scrub reads them all: it finds
what went bad silently on a disk nobody read, and on a pool with a second copy
repairs it from that. Debian's btrfs-progs ships no unit for it, so the storage
module writes its own, per pool:

- **`atomos-scrub-<pool>.timer`**, monthly, randomised within a day so that a
  fleet does not scrub at once, persistent so that a month missed while off
  is made up at the next boot -- where systemd's record of the last start
  outlives a boot, which is [Q-293](../QUESTIONS.md#q-293--where-a-timers-record-of-its-last-start-outlives-a-boot);
  its service runs `btrfs scrub start -B` on the
  pool's first mount, in the idle I/O class, and fails where the scrub found
  what it could not repair -- which systemd says in the journal, as the
  kernel says every error it found and every one it repaired.
- **`atomos-device-errors-<pool>.timer`**, daily: `btrfs device stats --check`
  on the same mount, which prints every device's counters and fails where any
  is not nought -- a read, write, flush, checksum or generation error the
  kernel counted.

Each service is atomos's own unit under the baseline, as a dynamic user with
no network: both hold `CAP_SYS_ADMIN`, which the kernel asks of a scrub and
of a device's information, and `CAP_DAC_OVERRIDE`, to open a mount point a
service keeps as its own; the scrub may write the pool's mount alone, which a
scrub that repairs needs, and the counters' check writes nothing.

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
Debian's) over every disk that answers SMART, its regular short and long
self-tests, its findings in the journal; not on a virtual machine, whose disks
are the host's to watch, as Debian's unit already has it. Confined to reading
the disks, with the two capabilities asking one takes. Claimed everywhere: on
a virtual machine skipped, anywhere else running and watching every disk
`smartctl` finds; and no disk failing. Tested on a bench -- a QEMU machine
systemd takes for hardware -- with an emulated SATA and NVMe disk. **Cost:** a
short self-test a week, a long one a month on the fifteenth, away from the
scrub, both run by the disk itself.

### 3. Hardware errors: rasdaemon

**Built as [Q-294](../QUESTIONS.md#q-294--rasdaemon-where-the-kernel-reports-and-keeps-what-it-would)
recommends** ([`health`](../modules/health.md)): memory and processor errors
(EDAC, MCE) are in the journal as the kernel reports them, decoded, and a page
that keeps failing is taken out by the kernel; atomos checks every memory
controller's error counters every day, `atomos-memory-errors`, and claims them
nought. rasdaemon itself, which round 15 decided on, would add some 56 MB of
Perl and SQLite to every image for a database that does not outlive a boot:
asked. **Cost:** a read of a few files a day.

### 4. A hardware watchdog

**Built** ([`health`](../modules/health.md)). systemd's own
(`RuntimeWatchdogSec=1min`, in a drop-in of `system.conf`), where the machine
has one: a hung machine reset. Claimed everywhere: a minute asked for, and
where a watchdog device is there, pinged. Tested on the bench, which has
Intel's 6300ESB. **Cost:** nothing a running machine notices.

### 5. Temperatures and fans

**Built** ([`health`](../modules/health.md)). The kernel's sensors (hwmon),
read once a minute by `atomos-sensors` and said in the journal where they pass
their limits -- a critical mark critical, a high one a warning -- once as they
get there and once as they are back. Claimed: the service running, and no
sensor past a critical mark. QEMU has no sensors: the script is tested over a
tree laid out as the kernel's. **Cost:** a few files read and one `sleep`
started a minute.

### 6. A light balance now and then

**Built** ([`storage`](../modules/storage.md)). A balance of chunks barely
used (`-dusage=10 -musage=10`), monthly, so that btrfs does not say a pool is
full with space still free in half-empty chunks: `atomos-balance-<pool>`, on
the eighth -- a week after the scrub, which reads the pool too, and before the
disks' long self-test. Claimed: its timer active, and a balance run to its end
under its confinement. **Cost:** only chunks a tenth used or less are
rewritten, which on a pool in use is a few, minutes of writing.

### Not built, and the one test instead

No defragmentation (it breaks the sharing between snapshots, and buys an SSD
nothing). No fstrim timer of atomos's: **built**, the fixed test
`storage:trimmed/<pool>` -- every device of a pool that takes a discard has
the pool mounted with `discard`, which btrfs sets itself.
Debian's own weekly `fstrim.timer` stays as Debian enables it
([`apt`](../modules/apt.md)).

### What else long unattended operation lacks

Proposed, as the owner asked. **Who hears it**: everything above is in the
journal, a failed unit and a claim, and on a machine nobody sits at nobody
reads the journal -- [Q-295](../QUESTIONS.md#q-295--who-hears-what-a-machine-says-about-itself)
recommends one machine of the project collecting every machine's. **And
four smaller gaps** ([Q-296](../QUESTIONS.md#q-296--what-else-long-unattended-operation-lacks)):
a pool filling up, warned at 90 % -- **built**, `atomos-pool-room-<pool>`
([`storage`](../modules/storage.md)); a kernel that panics, which hangs for
good where there is no watchdog, rebooted after ten seconds -- **built**,
`kernel.panic=10` ([`hardening`](../modules/hardening.md)); power lost, through a
UPS a configuration names, later; and the journal outliving a full pool,
[Q-287](../QUESTIONS.md#q-287--how-the-journal-outlives-a-full-pool).
