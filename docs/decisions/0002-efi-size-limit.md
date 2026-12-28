# 0002 — The `.efi` size limit is 4 GiB minus one byte

**Date:** 2026-09-20 · **Status:** superseded; accepted — supersedes
measurement task 4.2, which is cancelled · **superseded by
[0061](0061-the-system-on-partitions-of-its-own.md)** (Q-403, 2026-12-13):
the system left the UKI for partitions of its own, so the UKI no longer
grows with it and FAT32's largest file bounds nothing a build makes. A UKI
is a kernel, a small initramfs and a command line, about forty megabytes.
The same number stands in `atomos_boot_disk::uki` for another reason, the PE
format's own -- its file offsets are 32-bit -- and the FAT32 check this
decision made is gone · **Paragraphs:** §6; master prompt sections 4.2 and 17
· **Superseded by:** [0061](0061-the-system-on-partitions-of-its-own.md)

## Context

atomos puts the entire root filesystem inside the UKI, so the `.efi` grows with
the system it describes. The original plan was a measurement campaign: find the
size at which real UEFI firmware gives up, on at least two physical machines,
and build that number in as a threshold.

That plan treats the question as empirical. It is not.

## Decision

**The limit is 4 GiB − 1 byte, and it comes from FAT32.**

- The UKI is placed on the EFI System Partition. An ESP is FAT32 — the installer
  creates it as FAT32.
- FAT32 cannot hold a single file larger than 4 GiB − 1 byte. No firmware can
  therefore ever be asked to load a larger UKI, whatever its own internal limits
  might be. The file cannot exist in the place it would have to exist.

A build-time check is hard: if the produced `.efi` reaches 4 GiB − 1 byte, the
build **fails** in the §6 error format, naming the actual size, the limit, and
FAT32 as the reason.

**There is no other size constant anywhere.** No warning threshold, no
provisional guard, no vendor table. A second number would be a second truth
about the same thing, and the first one to be believed would be the wrong one.

## Why no measurement campaign

Vendor-specific thresholds below the FAT32 ceiling are conceivable, but they are
not a real-world concern here: this project has been run for about five years
without a firmware-side problem with large `.efi` files. A campaign would have
produced a number that is both lower than the real constraint and unverifiable
on hardware nobody owns — the worst kind of constant, because it looks measured.

Task 4.2 is therefore **decided, not deferred**. It is removed from the phase
plan.

## Consequences

- The ceiling is generous in practice, because the root filesystem inside the
  UKI is zstd-compressed at a high level (section 17). Reaching it means
  something has gone wrong in the image, not that the limit is tight.
- If an ESP is ever created with a different filesystem, this decision is void
  and must be reopened — the limit is a property of FAT32, not of UEFI.
- The failure is at build time, on the machine doing the building, rather than
  at install time on a machine in the field.
