# raw-image-is-only-the-esp

**The raw image is a boot stick, not an installed system.** · Category:
configuration sense · Acknowledgeable: Yes, with a reason — [acknowledging a
warning](README.md#acknowledging-a-warning).

## What it says

The configuration asks for a raw image of a machine that is not virtual.

## Why it warns

That raw image holds only the EFI system partition with the machine's UKI on
it and the system's slots ([decision
0061](../decisions/0061-the-system-on-partitions-of-its-own.md)): a boot
stick. The installer, which lays the pools out on the machine's own
disks, is not on it ([the disks](../output/disks.md)).

## What to do

Use it as a boot stick, which is what it is, and acknowledge the warning with
that reason; for an installed system, the installer.
