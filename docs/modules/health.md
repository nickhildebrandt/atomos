# health

## Summary

The machine watches its own hardware ([health and long operation](../planning/health.md),
V5). A disk says long before it fails that it is failing — the sectors it
moved aside, the reads it retried, the self-test it did not pass — and nobody
reads those counts by hand. So on every image **`smartd` watches
every disk that answers SMART**: SATA, SAS and NVMe -- it reads them, and
changes none. What it finds is in the journal, and a disk whose health fails
is said at the journal's critical level.

**A disk is only read, and none is given a self-test.** A disk `smartd` finds
may be another system's: on the test laptop, the one disk `smartd` found was
another system's NVMe disk, and the line every image had then scheduled a
self-test for it every Sunday; smartmontools 7.4 runs none on an NVMe disk,
so it went untested -- 7.5 would have run it. The self-tests of the disks
atomos holds whole alone, by a program of atomos's own, are roadmap M7.92's
open part; until they come, no disk is given a self-test.

**On real hardware alone**, as the owner decided (round 15): Debian's unit
skips a virtual machine, whose disks are the host's to watch, and that
stays. The image is the same either way; where it runs decides.

**And the temperatures, the fans and the memory's errors are watched**:
`atomos-node-health`, the health part of the agent every machine runs, a
program of atomos's in Rust (roadmap M7.16), says in the journal every alarm
a hardware monitor's driver (`hwmon`) raises and every temperature at a
critical mark its driver gives it, each named by its chip and the label its
driver gives the sensor (`k10temp, Tctl`), else by its chip, its type and its
channel (`k10temp, temperature 1`), its temperatures in degrees Celsius -- a critical, a lower
critical or an emergency mark, a fan's
alarm or a temperature's own at the journal's critical level; a high or a
low mark, a voltage's alarm or a chassis opened at its warning level --
once as it gets there, once at its notice level as it is back, and once as
every sensor is. And every rise of a memory controller's count of errors:
corrected ones at the warning level, uncorrected ones at the critical level,
with the modules that hold them. Each entry is a message of the catalogue
(`journalctl -x` explains it), with its fields (`ATOMOS_DEVICE`,
`ATOMOS_CHIP`, `ATOMOS_ATTRIBUTE`, `ATOMOS_LABEL`, `ATOMOS_READING`,
`ATOMOS_LIMIT`;
`ATOMOS_CONTROLLER`, `ATOMOS_CORRECTED`, `ATOMOS_UNCORRECTED`,
`ATOMOS_ADDED`, `ATOMOS_MODULE`). Quiet otherwise. The limits are the
drivers' own; atomos adds none. Each is judged by the runtime catalogue's
check of it (roadmap M7.16, amended 2026-12-27 and 2026-12-29): a
temperature at its critical or emergency mark by
[`temperature-high`](../warnings/runtime/temperature-high.md), so that a
mark below 1 degree Celsius, which a chip states as nought, is none, at its
lower critical mark by
[`temperature-low`](../warnings/runtime/temperature-low.md); an alarm by
[`fan-alarm`](../warnings/runtime/fan-alarm.md),
[`voltage-alarm`](../warnings/runtime/voltage-alarm.md),
[`current-alarm`](../warnings/runtime/current-alarm.md),
[`intrusion-detected`](../warnings/runtime/intrusion-detected.md) or
[`sensor-alarm`](../warnings/runtime/sensor-alarm.md); the memory's counts
by [`memory-errors-corrected`](../warnings/runtime/memory-errors-corrected.md)
and
[`memory-errors-uncorrected`](../warnings/runtime/memory-errors-uncorrected.md),
which are the entries said of a rise. Its verdict is what `systemctl status
atomos-node-health` shows, and what the claims read, in the catalogue's
words.

What it cannot read it never calls well: a memory controller whose counts
cannot be read is said once, at the warning level, and its verdict names
it unread, so that `health:memory_errors` fails until its counts can be
read again, which is said too; a controller that goes takes its counts
with it. And what it said it does not say again after a restart of its
unit -- the watchdog's, or one after a failure: it keeps its last moment in
its runtime directory, which systemd keeps over a restart and removes when
the unit stops (`RuntimeDirectory=atomos-node-health`,
`RuntimeDirectoryPreserve=restart`). A boot starts clean and says what
stands once; a kept moment that cannot be read is said, and counts as
none.

It is woken by the kernel: a driver that notifies its alarm wakes it at
once (`sysfs_notify`, seen as `POLLPRI` on the file it holds open), and the
kernel's announcement of a monitor or a memory controller that comes, goes
or changes (`NETLINK_KOBJECT_UEVENT`), heard by atomos's one listener of
the kernel's announcements (`atomos_syscall::net::netlink::uevent`): the
kernel keeps on the watch's socket only a monitor's and a controller's, by
the socket's filter the listener makes of what the watch matches, so that
another device's announcement -- a battery's charge, a USB device plugged
-- never wakes it. One that was lost, or cannot be read, may have been a
monitor's and wakes it; once announcements made a round, the socket is
left unread for a second, so that however many come they make at most one
round a second. What raises no event -- a temperature against its mark, the alarm of a driver that never notifies, a
memory controller's counts -- it reads again once a minute, on a timer of
the boot clock; a driver that latches an alarm until it is read -- a DDR5
module's `spd5118` does -- is read then and says it once. A machine with no
sensor and no memory controller -- a virtual one -- runs no timer at all.
Measured ([measurement
0373](../measurements/0373-what-wakes-the-health-watch.md)): on the idle
router on QEMU, which has neither, the watch woke 40 times an hour -- the
watchdog told every 90 seconds -- and took 7 ms of the processor; it now
rests there (REQ-OBSERVE-392, block watchdogatrest): once half the
watchdog's time after its last work it tells systemd so, and wakes again
only as the kernel announces a device; with
memory controllers, sensors or both it wakes 60 times an hour, the
watchdog told on the minute's round, and the memory's counters cost no
wake of their own where there are sensors; a round that read two
controllers of four modules took 0.37 ms of the processor. The shell loop
it replaces woke some 240 times an hour and started 60 programs, on every
machine.

**And a hung machine is reset**: systemd keeps the hardware watchdog, where
the machine has one -- Intel's chipsets and AMD's have it -- asking it for a
minute (`RuntimeWatchdogSec=1min`, in
`/etc/systemd/system.conf.d/90-atomos-watchdog.conf`) and pinging it while
systemd itself runs. A kernel that locks up, or a systemd that stops, lets it
run out, and the hardware resets the machine. A machine with none -- most
virtual ones -- goes on as it would.

**The memory's errors** are the counts of corrected and uncorrected errors
the kernel's EDAC keeps for every memory controller under
`/sys/devices/system/edac/mc/`, which the watch above reads. The kernel reports every such error itself, and
every machine check, in its log -- the journal -- at error level, decodes
them, and takes a page out of use that keeps failing (`CONFIG_RAS_CEC`):
what is left is that somebody hears of it. Not rasdaemon, which round 15
decided on: on atomos it adds little to what the kernel does, for some 56 MB
of Perl and SQLite on every image ([Q-294](../QUESTIONS.md#settled)).

**And a kernel that panics leaves its record** ([decision
0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md),
roadmap M7.49). As it panics, the kernel writes the end of its log -- the
panic's line, its call trace, and what it said before -- into the firmware's
UEFI variable store, through Debian's `efi_pstore`: on every machine the one
store `pstore` takes, named on the kernel command line
(`pstore.backend=efi_pstore`), so that no other store a platform offers --
ACPI's ERST, where the platform has one -- registers first, and every machine keeps its
records the way its virtual machines are tested. A hardware profile may name
`erst` instead, for a platform that has it (Q-340, roadmap M7.52); the room
claim then follows the store chosen. At the next start,
`systemd-pstore`, systemd's own, writes each record into the journal
(`Storage=journal`, in `/etc/systemd/pstore.conf.d/atomos.conf`) and takes it
out of the store (`Unlink=yes`), which keeps room for the next. The journal
is where the record is kept: on the pool every installed machine has
(decision 0054), and shipped where the journal is shipped, beside the boot
before's own journal, which holds there what journald had synced -- not
every critical line at once: the next line may cancel the sync journald
starts at one ([measurement
0460](../measurements/0460-what-keeps-a-critical-line-through-a-panic.md)).
Nothing is kept beside it: what `systemd-pstore` would archive under
`/var/lib/systemd/pstore` is in memory on atomos and lost at the start
after -- the gap decision 0094 named, closed.

Read a record back with

```text
journalctl -b --identifier=systemd-pstore _UID=0 -o verbose --all
```

Each part of the record is one entry, `MESSAGE=PStore dmesg-efi_pstore-…`,
its text in the field `FILE`; the part numbered 1 holds the panic itself.
The entries are looked for by the program's name and root's account, both
of which journald writes into every entry, from the line and from its
socket. Its unit is not: journald learns a line's unit from its sender's
`/proc`, and `systemd-pstore` runs once early in the start and may have
ended by the time journald reads its lines (decision 0256 §1).

## Parameters

None — not a field, and not conditional (§11b): a machine that does not say
its disk is failing is one nobody hears from until it has.

| Target | What it writes |
| --- | --- |
| any | `smartmontools`, `/etc/smartd.conf`, `/etc/default/smartmontools`, a hardening drop-in for `smartmontools.service`, and the unit enabled for `multi-user.target`; `/etc/systemd/system.conf.d/90-atomos-watchdog.conf`; `atomos-node-health.service`, enabled for `multi-user.target`, and its program, `/usr/lib/atomos/atomos-node-health`; `/etc/systemd/pstore.conf.d/atomos.conf` |

## Prerequisites

[`apt`](apt.md) installs `smartmontools`; [`systemd-unit`](systemd-unit.md)
writes the drop-in (`systemd::harden`) and the link (`systemd::presets::enable`);
[`system-file`](system-file.md) writes the two files.

## What it decides

**What `smartd` watches**, the whole of `/etc/smartd.conf`:

```text
DEVICESCAN -a -n standby,q
```

Every disk it finds, all of SMART asked (`-a`); a sleeping disk not woken,
and that not said (`-n standby,q`). Nothing that changes a disk: the module
writes the line from a closed list of what reads, so no configuration can
give `smartd` a self-test (`-s`), the disk's off-line collection (`-o`), the
keeping of its attributes (`-S`) or a setting (`-e`). `-o on` is gone: SMART's
automatic off-line data collection is no command of any ATA standard --
SFF-8035i alone describes it, and a disk is free to ignore it -- and it does
nothing for a disk that self-tests do not. `-S on` goes on the same ground:
it too is a setting written into the disk, and `smartd` reads a disk without
it. No `-m`: there is no mail on the machine, and the journal is where
everything goes.

**A machine with no disk to watch keeps `smartd` waiting** (`-q never`, in
`/etc/default/smartmontools`), rather than failing its unit: a machine of
network-attached storage alone is not broken.

**The watch runs under the baseline, granted nothing**: a user of the
moment, no capability, `/sys` read-only, nothing writable; a network
namespace of its own, with local sockets, over which it tells the journal
and systemd, and netlink, over which the kernel announces its devices to
every network namespace of the first user namespace (`lib/kobject_uevent.c`).
systemd waits for it to say it is ready -- once it has read the machine --
and starts it again where it says for three minutes that it is alive no more
(`WatchdogSec=3min`); it says so each round and each half of that while it
works -- a machine with sensors, whose round comes each minute, never rests
--, and where nothing of its own comes, once that it rests, watched again
as the next announcement wakes it (REQ-OBSERVE-392). A machine with no memory controller EDAC knows -- a virtual one -- has
nothing to count, and its verdict says no error counted.

**Cost (3.4).** `smartd` asks each disk every half hour, and starts nothing
on it.

## Declared ports

None.

## Hardening

`smartd` is Debian's unit, run as root as its package has it, under a drop-in
of atomos's (Q-091): the baseline every unit of atomos's carries, and of
root's power **`CAP_SYS_RAWIO`**, which an ATA or SCSI command passed through
takes, and **`CAP_SYS_ADMIN`**, which NVMe's administrative commands take. It
**reaches the disks alone, to read** — `block-sd r` and `char-nvme r` under the
closed device policy — writes nothing, and opens only the local sockets the
journal and systemd are told over. `systemd-analyze security` scores Debian's
unit 9.4 and the confined one 2.2; the running machine holds it at the
ceiling the drop-in says (`X-AtomosExposure=`,
`hardening:confined/smartmontools.service`). The same drop-in bounds it
([decision 0411](../decisions/0411-rights-and-separation-of-every-program-as-one.md)
item 8), each bound with why: `TasksMax=4` -- `smartd`, one thread that
starts nothing (no `-m`, so no script on a warning), the `kill` Debian's
unit runs beside it for a reload, and room -- and `MemoryHigh=16M`, a
throttle and never an end: its program and each disk's last answers, a few
kilobytes a disk. Sized from what it does: [measurement
0079](../measurements/0079-smartd-confined.md) left its memory unread, and
no virtual machine starts it, so the claim `memory:within-bounds` reads its
peak on real hardware alone.

## Cut to atomos

**Checked:** 2026-11-02

What was read:

- [`smartd(8)`](https://manpages.debian.org/trixie/smartmontools/smartd.8.en.html)
  and [`smartd.conf(5)`](https://manpages.debian.org/trixie/smartmontools/smartd.conf.5.en.html)
  as Debian 13 ships them (smartmontools 7.4), and Debian's own unit and
  `smartd.conf`;
- the kernel's rules for what asking a disk takes: SCSI and ATA commands
  passed through `SG_IO` beyond the few it lets anybody send take
  `CAP_SYS_RAWIO`, and NVMe's administrative commands `CAP_SYS_ADMIN`
  ([`capabilities(7)`](https://manpages.debian.org/trixie/manpages/capabilities.7.en.html));
- the owner's decision in round 15: SMART on real disks, not in virtual
  machines;
- the kernel's [EDAC documentation](https://docs.kernel.org/admin-guide/ras.html),
  for what each memory controller counts and where, and Debian's kernel
  configuration, for `CONFIG_RAS_CEC`.

What was decided:

| For | Decision | Why |
| --- | --- | --- |
| Security | Debian's unit under the baseline, `CAP_SYS_RAWIO` and `CAP_SYS_ADMIN` alone, the disks to read alone, nothing writable, `AF_UNIX` alone | Root with everything root has scores 9.4; what asking a disk takes scores 2.2 ([measurement 0079](../measurements/0079-smartd-confined.md)) |
| Security | `smartd` reads every disk and changes none, and no disk is given a self-test until the disks atomos holds whole are given theirs by a program of atomos's | A disk `smartd` finds may be another system's: a self-test or a setting is that system's to give (roadmap M7.92, found on the test laptop) |
| Stability | `-o on -S on` gone | Each a setting written into the disk, which `smartd` reads without; SMART's automatic off-line collection is in no ATA standard besides (SFF-8035i alone describes it), and adds nothing to the self-tests |
| Security | No `-m`, nothing mailed | No mail on the machine; a program that mails is one more thing a finding could be turned into |
| Stability | `-n standby,q` | A disk spun down is not woken every half hour, which would wear it more than the check helps |
| Stability | `-q never` | A machine with no disk that answers SMART keeps its unit running, not failed |
| Stability | `ConditionVirtualization=no` kept | The owner's decision: a virtual machine's disks are the host's to watch |
| Speed | Debian's half hour between checks | A check is a few commands to each disk |
| Stability | The sensors and the memory's counters watched by one process of atomos's in Rust, said when what is past changes | One process with state says a change once; a oneshot said the same counts every day. The kernel's notifications first, a minute's timer for what raises none: no program started, no shell (roadmap M7.16; the owner, 2026-12-23) |
| Speed | The memory controllers' counts read on the sensors' minute | Their counts raise no event; read on the wake the sensors need anyway they cost no wake of their own, and a rise is heard within a minute instead of a day |
| Stability | A high mark passed is a warning, a critical one critical, and the claim the critical alone | A memory module that was warm under load, its alarm latched, does not fail the machine |
| Stability | The hardware watchdog, a minute | A machine busy for a moment is not reset; a hung one is back within two. Within what every chipset's watchdog counts to |
| Stability | A panic's record in the firmware's variable store, `efi_pstore`, on every machine; not ramoops | The store keeps a record through a power cut; memory does not survive a reset on hardware -- the firmware clears it where the TPM's Memory Overwrite Request is set, which Debian's kernel sets at every start (`CONFIG_RESET_ATTACK_MITIGATION`) -- and a virtual machine's firmware, OVMF, has room ([decision 0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md)) |
| Stability | `pstore.backend=efi_pstore` | One store on every machine, the one QEMU tests: a server's ERST would otherwise register first |
| Stability | `systemd-pstore` writes into the journal, and takes the record out of the store | The journal is kept on the pool and shipped; a copy under `/var/lib/systemd/pstore` would be in memory, and a store left full takes no next record |
| Stability | The memory's errors from the kernel's own counters, no rasdaemon | The kernel reports, decodes and offlines already ([Q-294](../QUESTIONS.md#settled)); a failed unit and its claim are how somebody hears |

## Tests

**Mechanism (L1).** The golden case `tests/golden/health/office-gateway.txt`
holds every file and link the module writes, and `tests/health.rs` the
watch's unit and `smartd`'s line, the one of what reads, on every example
machine. The watch itself is `atomos-node-health`'s: its tests run it
over trees laid out as `hwmon` and EDAC -- every change said once at its
level, over any sequence of readings (a property), nothing within every
limit or with no sensors, the verdict it tells systemd -- and the readers
are `atomos-hardware`'s `hwmon` and `edac`, fuzzed by
`read_hwmon_attributes` and `check_edac_labels`, and atomos-syscall's one
reader of the kernel's announcements, `uevent`, fuzzed by
`read_kernel_uevent`; that a battery's announcements never wake the watch
is counted by its wakes over a socket given the watch's filter, and a
flood's rounds by their times, a second apart; the moment it keeps over a restart is fuzzed by `read_kept_observation`.
The unit name is reserved:
an app called `smartmontools` is refused, since its unit would take the
packaged one's place.

**Oracle.** `systemd_analyze_scores_every_hardened_daemon_at_the_ceiling_its_walls_derive`
scores Debian's unit, from `tests/fixtures/units/smartmontools.service`, alone
and under the drop-in: over the ceiling the drop-in's walls derive bare, at
it confined.

**Derived claims**, on every image:

| Claim | What it asks | Breaker |
| --- | --- | --- |
| `health:disks_watched` | On a virtual machine, `smartd` skipped by its unit's condition and not running; anywhere else running, and every disk `smartctl --scan` finds said by its current run as taken into its list | a drop-in that clears the condition and makes the start fail, taken away and `smartd` started again |
| `health:disks_only_read` | `/etc/smartd.conf` is the line of what reads alone | the line before roadmap M7.92 put back -- with `-o on -S on` and `-s` -- and the kept line written again |
| `health:disks_healthy` | No disk `smartctl` finds says it is failing, or a figure of it past its maker's threshold | none: each disk's own verdict on itself |
| `hardening:confined/smartmontools.service` | `systemd-analyze security` under 2.5 | the drop-in lifted |
| `health:memory_errors_watched` | `atomos-node-health.service` active: ready, once it read the machine | stopping it |
| `health:memory_errors` | The watch's verdict (`StatusText`) says no memory error counted | none: the controllers' own count |
| `health:sensors_watched` | `atomos-node-health.service` active: ready, once it read the machine | stopping it |
| `health:sensors_within_limits` | The watch's verdict (`StatusText`) says no sensor past a critical limit; a high mark passed is the journal's warning, not this | none: the machine's own sensors |
| `health:crash_store` | pstore writes to `efi_pstore` (`/sys/module/pstore/parameters/backend`), the module loaded and not told to write nothing, and pstore's file system at `/sys/fs/pstore` | `rmmod efi_pstore`, and `modprobe efi_pstore` |
| `health:crash_room` | The firmware's store has at least 16 KiB free for a record, as efivarfs' `statfs` says it: the firmware's `QueryVariableInfo` less the 5 KiB the kernel keeps free whatever it writes. A record is the kernel's log up to 10 KiB, compressed into 1 KiB variables: some 12 KB of the store, measured under OVMF | none: the firmware's own store, which only writing it full would break |
| `health:crash_records_read` | No record left in `/sys/fs/pstore`, and no part of one (`dump-type0-*`) in the firmware's store that reads whole -- its four bytes of attributes and data: every record read at this start, and nothing crashed since. efivarfs keeps listing the names of parts erased since it was mounted; they read as empty | a part of a record written into the store as `efi_pstore` names one, and removed |
| `health:crash_records_journalled` | `systemd-pstore`'s configuration in effect: `Storage=journal`, `Unlink=yes` | a drop-in in `/run` that says `Storage=external`, removed |
| `health:watchdog` | systemd asks for a minute (`RuntimeWatchdogUSec`), and where `/dev/watchdog0` is there it has pinged it (`WatchdogLastPingTimestamp`) | the watchdog let go over the bus, `RuntimeWatchdogUSec` 0, and a minute again |

**Scenario (L3–L4).** The virtual machine's acceptance test
(`a_virtual_machine_boots_from_the_disk_the_installer_wrote`) boots **on a bench**:
a machine systemd takes for hardware — the processor's hypervisor flag off,
the firmware's tables naming a bench of atomos's, its BIOS table without the
bit that says "virtual machine" — with an empty SATA disk on an AHCI
controller and an empty NVMe one beside its own, each answering SMART as
QEMU emulates it, and Intel's 6300ESB watchdog, which systemd keeps. `smartd` takes both into its list under its confinement,
which the test reads off the console, and every claim holds; the breaking run
breaks `health:disks_watched` and mends it. Every other acceptance test is a
virtual machine, where the claim holds as `smartd` skipped.

**Scenario (L4), a kernel that panics**
(`crashed::a_kernel_that_panics_is_read_back_after_it_starts_again_and_not_once_pstore_is_off`,
in `crates/atomos-cli/tests/qemu/crashed.rs`): the machine on its pool, under
Secure Boot on OVMF with its TPM, writes a mark into the kernel's log and a
critical and an informational line into the journal, syncs it
(`journalctl --sync`), and panics by the keyboard's SysRq and `c`, asked
from outside once root's session has answered;
it starts again by itself ten seconds after (`kernel.panic`), and at that
start the journal holds the record `systemd-pstore` read -- the mark and
`Kernel panic - not syncing: sysrq triggered crash` -- and, in the boot
before's journal on the pool, both lines; every claim holds again,
nothing is left in the store. Broken: `efi_pstore` taken out
(`rmmod efi_pstore`, pstore then names no backend), a second panic leaves
no record, and the read-back fails.

## Pitfalls

**A panic before `efi_pstore` loads** -- in the initramfs, or before
`modprobe@efi_pstore.service`, which `systemd-pstore.service` pulls in on the
way to `sysinit.target` -- is recorded nowhere: the console is its only
witness.

**A machine without a pool** keeps the record in its journal in memory, for
the start that read it: it is gone at the next, unless the journal was
shipped. No installed machine is one -- each has a pool -- but a VM-set
instance keeps a volatile journal by design and keeps its record only by
shipping it (roadmap M7.48), and a test arrangement without a pool, such as
the release lane's laptop, keeps it for that start alone.

**efivarfs lists records already taken.** It lists what the firmware's
store held as it was mounted, early at every start, and does not see a
variable the kernel erased since: after `systemd-pstore` took a panic's
record, `ls /sys/firmware/efi/efivars` still shows its `dump-type0-*` names
until the next start, and each reads as empty. The record is in the journal;
`/sys/fs/pstore`, empty, is the store's own view.

**A firmware whose variable store is full** takes no record: the kernel keeps
5 KiB free in it whatever it is asked to write. `health:crash_room` fails
there, naming the bytes free -- and on a firmware that answers no
`QueryVariableInfo` at runtime, which efivarfs then shows as none free. EDK II
gives an erased record's room back only when it next collects its store's
garbage, not at the start that erased it.

**The breaker of `health:crash_records_read`** writes a part of a record into
the firmware's store, `"atomos breaker, no crash"`, and erases it again: a
machine reset between the two reads it as a crash's record at its next
start, which says so.

**A disk behind a RAID controller** answers SMART only through the
controller's own pass-through, which `DEVICESCAN` does not find; it is not
watched.

**A virtual machine handed a real disk** — passed through — is not watched
either: the decision is the host's.

**`smartd` still enables SMART on every ATA disk it takes into its list**: at
its start it sends SMART ENABLE OPERATIONS to each, which no directive turns
off (smartmontools 7.4, `smartd.cpp`), a setting on another system's disk
too. Open, carried by roadmap M7.92 to the brief 41-smartdout, which takes
`smartd` out.

**A disk behind a USB bridge `smartd` does not know is not watched.**
`DEVICESCAN` asks smartmontools' drive database for the bridge's USB
identifiers and skips a disk whose bridge it does not know, saying nothing
(`os_linux.cpp`, `get_usb_dev_type_by_id`); the external disk on the test
laptop was such a one. Not its confinement: the disk's node opens to read.
Its watching is open, carried by roadmap M7.92 to the brief 41-smartdout.

**smartmontools 7.4 runs no self-test on an NVMe disk** -- `-s` is ATA's and
SCSI's alone there (`smartd.cpp`: `DoATASelfTest`, `DoSCSISelfTest`, no
NVMe path); 7.5 added it ("smartd: NVMe self-test support", its NEWS).
Every image carries Debian's 7.4 -- its `smartd` says `smartd 7.4
2023-08-01 r5530` as it starts -- though atomos's recipes build 7.5. The line
before scheduled a self-test for every NVMe disk, and 7.4 left each
untested: the test laptop's other system's NVMe disk held in its self-test
log its maker's test alone, at hour 0. With 7.5 the line would have run it.

## Example

Nothing to write: every image has it.

## See also

- [`storage`](storage.md) — the pools' scrub and their devices' error counters
- [health and long operation](../planning/health.md) — the plan, step by step
- [`systemd-unit`](systemd-unit.md) — the drop-in writer
