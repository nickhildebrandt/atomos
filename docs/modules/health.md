# health

## Summary

The machine watches its own hardware ([health and long operation](../planning/health.md),
V5). A disk says long before it fails that it is failing — the sectors it
moved aside, the reads it retried, the self-test it did not pass — and nobody
asks it on a machine nobody sits at. So on every image **`smartd` watches
every disk that answers SMART**: SATA, SAS and NVMe. Each disk runs a short
self-test every week and a long one every month. What it finds is in the
journal, and a disk whose health fails is said at the journal's critical
level.

**On real hardware alone**, as the owner decided (round 15): Debian's unit
skips a virtual machine, whose disks are the host's to watch, and that
stays. The image is the same either way; where it runs decides.

**And the temperatures and fans are watched against their limits**:
`atomos-sensors`, a service of atomos's, reads the kernel's sensors (`hwmon`)
once a minute and says in the journal what is past a limit, each named by its
device -- a critical mark, a fan's alarm or a temperature's own at the
journal's critical level; a high or a low mark, or a voltage's alarm, at its
warning level -- once as it gets there, and once, at its notice level, as
every sensor is back. Quiet otherwise: a timer every few minutes would say
twice each time that it ran. A driver that latches an alarm until it is read
-- a DDR5 module's `spd5118` does -- is read once a minute, and says it once.

**And a hung machine is reset**: systemd keeps the hardware watchdog, where
the machine has one -- Intel's chipsets and AMD's have it -- asking it for a
minute (`RuntimeWatchdogSec=1min`, in
`/etc/systemd/system.conf.d/90-atomos-watchdog.conf`) and pinging it while
systemd itself runs. A kernel that locks up, or a systemd that stops, lets it
run out, and the hardware resets the machine. A machine with none -- most
virtual ones -- goes on as it would.

**And the memory's errors are counted every day**: `atomos-memory-errors`, a
oneshot of atomos's started by a daily timer, reads every memory
controller's count of corrected and uncorrected errors, which the kernel's
EDAC keeps under `/sys/devices/system/edac/mc/`, and fails, naming each
count that is not nought. The kernel reports every such error itself, and
every machine check, in its log -- the journal -- at error level, decodes
them, and takes a page out of use that keeps failing (`CONFIG_RAS_CEC`):
what is left is that somebody hears of it. Not rasdaemon, which round 15
decided on: on atomos it adds little to what the kernel does, for some 56 MB
of Perl and SQLite on every image ([Q-294](../QUESTIONS.md#q-294--rasdaemon-where-the-kernel-reports-and-keeps-what-it-would)).

## Parameters

None — not a field, and not conditional (§11b): a machine that does not say
its disk is failing is one nobody hears from until it has.

| Target | What it writes |
| --- | --- |
| any | `smartmontools`, `/etc/smartd.conf`, `/etc/default/smartmontools`, a hardening drop-in for `smartmontools.service`, and the unit enabled for `multi-user.target`; `atomos-memory-errors.service` and its timer, enabled for `timers.target`; `/etc/systemd/system.conf.d/90-atomos-watchdog.conf`; `atomos-sensors.service`, enabled for `multi-user.target` |

## Prerequisites

[`apt`](apt.md) installs `smartmontools`; [`systemd-unit`](systemd-unit.md)
writes the drop-in (`systemd::harden`) and the link (`systemd::enable`);
[`system-file`](system-file.md) writes the two files.

## What it decides

**What `smartd` watches**, the whole of `/etc/smartd.conf`:

```text
DEVICESCAN -a -o on -S on -n standby,q -s (S/../../7/03|L/../15/./04)
```

Every disk it finds, all of SMART asked (`-a`); the disk's own collection of
its figures, and their keeping, on (`-o on -S on`); a sleeping disk not woken,
and that not said (`-n standby,q`); a short self-test every Sunday at three, a
long one on the fifteenth at four (`-s`) — **away from the pools' scrub** at
the month's turn ([`storage`](storage.md)): each reads a whole disk, and two at
once would each take twice as long. No `-m`: there is no mail on the machine,
and the journal is where everything goes.

**A machine with no disk to watch keeps `smartd` waiting** (`-q never`, in
`/etc/default/smartmontools`), rather than failing its unit: a machine of
network-attached storage alone is not broken.

**The memory's check runs under the baseline, granted nothing**: a user of
the moment, no network, nothing writable; the counts are anybody's to read.
Its timer is `daily` with an hour's spread, `Persistent=yes` as the scrub's
is ([Q-293](../QUESTIONS.md#q-293--where-a-timers-record-of-its-last-start-outlives-a-boot)).
A machine with no memory controller EDAC knows -- a virtual one -- has
nothing to count, and passes.

**Cost (3.4).** The self-tests are run by the disks themselves: a short one,
a minute or two, every week; a long one, which reads the whole disk at the
disk's own pace and yields to every request, every month. `smartd` itself
asks each disk every half hour.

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
unit 9.4 and the confined one 2.2, held under 2.5 on the running machine
(`hardening:confined/smartmontools.service`).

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
| Security | No `-m`, nothing mailed | No mail on the machine; a program that mails is one more thing a finding could be turned into |
| Stability | `-n standby,q` | A disk spun down is not woken every half hour, which would wear it more than the check helps |
| Stability | `-q never` | A machine with no disk that answers SMART keeps its unit running, not failed |
| Stability | `ConditionVirtualization=no` kept | The owner's decision: a virtual machine's disks are the host's to watch |
| Speed | The long self-test on the fifteenth, not at the month's turn | The pools' scrub reads every disk then; two whole reads at once would each take twice as long |
| Speed | Debian's half hour between checks | A check is a few commands to each disk |
| Stability | The sensors read once a minute by a service, said when what is past changes | A timer would write two lines each time it ran; the shell's own `read` starts one program a minute, the `sleep` |
| Stability | A high mark passed is a warning, a critical one critical, and the claim the critical alone | A memory module that was warm under load, its alarm latched, does not fail the machine |
| Stability | The hardware watchdog, a minute | A machine busy for a moment is not reset; a hung one is back within two. Within what every chipset's watchdog counts to |
| Stability | The memory's errors from the kernel's own counters, no rasdaemon | The kernel reports, decodes and offlines already ([Q-294](../QUESTIONS.md#q-294--rasdaemon-where-the-kernel-reports-and-keeps-what-it-would)); a failed unit and its claim are how somebody hears |

## Tests

**Mechanism (L1).** The golden case `tests/golden/health/office-gateway.txt`
holds every file and link the module writes. `tests/health.rs` runs the
sensors' script over a tree laid out as `hwmon`: a processor past its critical
mark and a fan's alarm said critical, each by its device; a memory module's
latched high-mark alarm said as a warning; nothing at all said within every
limit or with no sensors. The claim's own script is held the same way in the
configuration's tests. The unit name is reserved:
an app called `smartmontools` is refused, since its unit would take the
packaged one's place.

**Oracle.** `systemd_analyze_scores_every_hardened_daemon_under_its_ceiling`
scores Debian's unit, from `tests/fixtures/smartmontools.service`, alone and
under the drop-in: over the ceiling bare, under it confined.

**Derived claims**, on every image:

| Claim | What it asks | Breaker |
| --- | --- | --- |
| `health:disks_watched` | On a virtual machine, `smartd` skipped by its unit's condition and not running; anywhere else running, and every disk `smartctl --scan` finds said by its current run as taken into its list | a drop-in that clears the condition and makes the start fail, taken away and `smartd` started again |
| `health:disks_healthy` | No disk `smartctl` finds says it is failing, or a figure of it past its maker's threshold | none: each disk's own verdict on itself |
| `hardening:confined/smartmontools.service` | `systemd-analyze security` under 2.5 | the drop-in lifted |
| `health:memory_errors_watched` | `atomos-memory-errors.timer` active | stopping it |
| `health:memory_errors` | The check started, run under its confinement to its end: every count nought | none: the controllers' own count |
| `health:sensors_watched` | `atomos-sensors.service` running | stopping it |
| `health:sensors_within_limits` | No critical alarm a sensor's driver raised, and no temperature at its critical mark; a high mark passed is the journal's warning, not this | none: the machine's own sensors |
| `health:watchdog` | systemd asks for a minute (`RuntimeWatchdogUSec`), and where `/dev/watchdog0` is there it has pinged it (`WatchdogLastPingTimestamp`) | the watchdog let go over the bus, `RuntimeWatchdogUSec` 0, and a minute again |

**Scenario (L3–L4).** The virtual machine's acceptance test
(`a_virtual_machine_boots_from_the_disk_it_was_built_as`) boots **on a bench**:
a machine systemd takes for hardware — the processor's hypervisor flag off,
the firmware's tables naming a bench of atomos's, its BIOS table without the
bit that says "virtual machine" — with an empty SATA disk on an AHCI
controller and an empty NVMe one beside its own, each answering SMART as
QEMU emulates it, and Intel's 6300ESB watchdog, which systemd keeps. `smartd` takes both into its list under its confinement,
which the test reads off the console, and every claim holds; the breaking run
breaks `health:disks_watched` and mends it. Every other acceptance test is a
virtual machine, where the claim holds as `smartd` skipped.

## Pitfalls

**A disk behind a RAID controller** answers SMART only through the
controller's own pass-through, which `DEVICESCAN` does not find; it is not
watched.

**A virtual machine handed a real disk** — passed through — is not watched
either: the decision is the host's.

## Example

Nothing to write: every image has it.

## See also

- [`storage`](storage.md) — the pools' scrub and their devices' error counters
- [health and long operation](../planning/health.md) — the plan, step by step
- [`systemd-unit`](systemd-unit.md) — the drop-in writer
