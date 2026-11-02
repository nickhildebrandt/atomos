# 0080 — The first backup

**Date:** 2026-11-02
**Question:** A machine backs its pool up with restic, from read-only
snapshots of its subvolumes, over SFTP, its keys given by the keyring (V6).
How long does the first run take, from the unit's start to the snapshots gone,
and what does it hold of the machine while it runs?
**Answer:** **4.7 seconds, 4.0 seconds of processor and 94.5 MiB at most** for
a virtual machine's fresh pool: the keyring gave both keys 18 milliseconds
after the unit started, restic made the repository on the target three
seconds later, and backed the snapshots up and said what the repository holds
in a second and a half.

---

## Input

The acceptance test's machine (`crates/atomos-cli/tests/fixtures/backup`): a
virtual machine with a pool of 1 GiB, its subvolume `srv` and atomos's
journal's on it, its vault opened at boot by its hypervisor, backing up to an
SFTP server the test runs on the host as its own account, reached through
QEMU's network.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GiB; QEMU 10.0 on KVM, the machine
with 2 GiB.

## Method

The run as `atomos test`'s claim `backup:ran/data` starts it, read off the
console with the kernel's times: systemd's start, the keyring's two lines,
restic's, the script's last, and systemd's account of the unit as it ended.

## Raw numbers

| Kernel time | What was said |
| ---: | --- |
| 6.088 s | `Starting atomos-backup-data.service` |
| 6.106 s | the keyring: given its credential `repository` |
| 6.111 s | the keyring: given its credential `key` |
| 9.291 s | restic: `created restic repository ... at sftp:...` |
| 10.815 s | the script: the repository holds 1 snapshot of keeper |
| 10.828 s | systemd: `Consumed 4.020s CPU time, 94.5M memory peak` |

## What it means

- **A backup's keys come as it starts**: the keyring answers in milliseconds,
  and nothing of them is on the machine before or after.
- **Most of a first run is the repository's making**: three of its 4.7
  seconds, which every later run skips.
- **It holds under 100 MiB**: restic's, as it chunks and encrypts.

## What is not measured here

A pool of real size, the first run's and a later one's; what a run costs the
services beside it; a target over a real network.
