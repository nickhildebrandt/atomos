# 0079 — smartd, confined

**Date:** 2026-11-02
**Question:** `smartd` runs as root, as Debian's unit has it, on every
machine that is not virtual (V5). Under atomos's drop-in, which keeps of
root's power only what asking a disk takes, how exposed is it -- and does it
still open the disks it is to watch?
**Answer:** **systemd scores Debian's unit 9.4 and the confined one 2.2.**
Under the drop-in, on a QEMU machine, `smartd` opened an NVMe disk, read
what it is and took it into its list 45 milliseconds after it started, four
seconds into the boot. A SATA disk on the machine's legacy IDE bus was not
seen at all: the kernel finds none there, and the disk went onto an AHCI
controller of its own, where the acceptance test finds it watched.

---

## Input

Debian 13's `smartmontools` 7.4-3: its `smartmontools.service` as the
package ships it (`crates/atomos-modules/tests/fixtures/units/`), and the drop-in
the `health` module lays over it -- the baseline, `CAP_SYS_RAWIO` and
`CAP_SYS_ADMIN`, `DeviceAllow=block-sd r` and `char-nvme r` under the closed
policy, `AF_UNIX` alone, nothing writable.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; QEMU 10.0 on KVM, the
virtual machine example's image with 2 GiB.

## Method

The score: `systemd-analyze security --offline=true` over a tree holding
Debian's unit, alone and with the drop-in -- what the oracle
`systemd_analyze_scores_every_hardened_daemon_under_its_ceiling` runs.

The disks: the virtual machine's acceptance test, built while `smartd` was
still started on a virtual machine too, with an empty NVMe disk and an empty
SATA disk beside the machine's own, each 64 MiB; `smartd`'s lines read off
the console, with their kernel times.

## Raw numbers

| | Score |
| --- | ---: |
| Debian's unit | 9.4 UNSAFE |
| Under the drop-in | 2.2 OK |

| Kernel time | What `smartd` said |
| ---: | --- |
| 4.049 s | `smartd 7.4 2023-08-01 r5530` |
| 4.061 s | `Opened configuration file /etc/smartd.conf` |
| 4.068 s | `... parsed, found DEVICESCAN, scanning devices` |
| 4.074 s | `Device: /dev/nvme0, opened` |
| 4.082 s | `Device: /dev/nvme0, QEMU NVMe Ctrl, S/N:ATOMOS-NVME-3, FW:10.0.13` |
| 4.094 s | `Device: /dev/nvme0, is SMART capable. Adding to "monitor" list.` |
| 4.101 s | `Monitoring 0 ATA/SATA, 0 SCSI/SAS and 1 NVMe devices` |

The SATA disk was on `ide.0`, the legacy bus of the machine QEMU makes by
default: the kernel said `ata1: PATA max MWDMA2` and found no disk on it.

## What it means

- **Confined, `smartd` keeps what asking a disk takes and loses the rest**:
  2.2, under the 2.5 its claim holds it to
  (`hardening:confined/smartmontools.service`), against Debian's 9.4.
- **The confinement does not stop it watching**: an NVMe disk is opened,
  read and taken in under it, which is what `health:disks_watched` asks of
  every disk `smartctl` finds.
- **A SATA disk is tested on AHCI**, as a machine's disks are: the harness
  gives it a controller of its own.

## What is not measured here

The memory `smartd` holds and what each half-hour's check costs; how long a
long self-test takes on a real disk, and what it costs the reads beside it;
a disk behind a RAID controller, which `DEVICESCAN` does not find.
