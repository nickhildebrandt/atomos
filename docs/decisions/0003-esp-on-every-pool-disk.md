# 0003 — An EFI System Partition on every disk in the pool

**Date:** 2026-09-20 ·
**Status:** amended; accepted ·
**Paragraphs:** §12; master prompt sections 9, 18, 19 ·
**Amended by:** Q-585 (2026-12-20: an ESP on every disk of the boot set,
and only there)

> **Amended 2026-12-20** (reconciliation R-38, R-39; Q-585, Q-508): **an
> ESP on every disk of the boot set, and only there**, not on every disk
> in the pool. The owner, voice, the night of 2026-12-18: the reserved
> boot region on every pool disk is rejected -- "it wastes space, and a
> disk's layout must show plainly whether it is a boot disk"; only boot
> disks carry the boot region, pure data disks are pool members without
> it. The boot set is one to three disks (boot levels 1 to 3, default 2,
> below 2 acknowledged; research `storage-design.md` §3, presented the
> same night without objection). The rule below holds within the boot
> set: an update counts once every present boot disk carries it; a
> missing boot disk is an alarm, not a block. atomos Setup, the installer
> in every image, lays the disks out ([decision
> 0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md), roadmap
> M8.24, M19.31).
>
> Built 2026-12-28 (block bootset, roadmap M19.30, M19.31): the language's
> `boot.disks`, the settings' `boot`, and the installer's layout by role --
> an ESP on each disk of the boot set and on no other; [decision
> 0061](0061-the-system-on-partitions-of-its-own.md)'s *What is built*
> says what it lays.

## Context

The storage model describes pools rather than disks, and `enforce_integrity`
requires at least a mirror across two disks so that btrfs can heal a checksum
error instead of merely detecting one. The point of that arrangement is that
losing one disk does not lose the machine.

An ESP on only the first disk defeats it. The data survives the failure and the
machine still will not boot, which is the same outage with extra steps.

## Decision

**The installer creates an ESP on every disk in the pool**, not only the first.

### Updates write every ESP

Applying an update writes all of them. The update counts as applied **only once
every ESP in the pool carries the new version**. A partial write is a failure
and is reported as one, naming the disks that succeeded and those that did not —
a machine that is half-updated must not look like a machine that is updated.

Deleting a version deletes it from every ESP, with the same all-or-nothing
reporting.

### Individual versions can be deleted

The user picks which version goes, not only the oldest. The barriers from D-04
stand unchanged:

- a warning before the second-to-last version disappears,
- the last remaining version cannot be deleted.

### The layout check fails on disagreement

The check fails when a disk in the pool has no ESP, and equally when the ESPs in
a pool **disagree** — a different set of versions present, or a different default
version selected. The error names the disk and the discrepancy.

Without that check the machine boots something different depending on which disk
the firmware happened to pick, which is the hardest class of fault to diagnose:
it is not reproducible, it looks like corruption, and the evidence is on a disk
nobody thought to look at.

### Rollback behaves identically everywhere

The `systemd-boot` fallback counter behaves the same regardless of which disk
the firmware booted from. A rollback that only works from one disk is not a
rollback.

## Alternatives

| Alternative | Why not |
| --- | --- |
| ESP on the first disk only | The pool survives a disk failure; the machine does not boot. The redundancy is then decorative |
| ESP mirrored by btrfs | An ESP cannot live on btrfs — firmware reads FAT32 before any filesystem driver of ours exists |
| Software RAID1 across the ESPs | Firmware does not understand the metadata; each ESP must be independently valid FAT32 |
| Write the second ESP lazily, after boot | Leaves a window in which the machine is not redundant, and the window is exactly when an update has just made things fragile |

## Consequences

- An update is slower in proportion to the number of disks, and it can fail
  halfway. That failure is reported per disk rather than aggregated, because
  "update failed" does not tell an operator which disk to look at.
- The size limit from [decision 0002](0002-efi-size-limit.md) applies per ESP,
  unchanged: each one is FAT32. And every ESP has room for a UKI at that
  limit, and for three versions of the one it holds (Q-138, CONTRIBUTING
  §14a).
- Disk replacement has to create and populate an ESP on the new disk before the
  pool is considered whole again.
