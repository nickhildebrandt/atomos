# 0027 — Every disk format from one layout, written at once

**Date:** 2026-10-07 · **Status:** amended; accepted (Q-085, Q-110); the disks
a build wrote are the installer's since
[0141](0141-a-virtual-machine-s-disk-is-the-installer-s.md), the one layout
kept; of the formats' writers only `raw` since 0141's amendment of
2026-12-22 (Q-427, roadmap M11.12), qcow2 the test harness's ·
**Paragraphs:** §4, §7, §13, §14 · **Amended by:**
[0063](0063-one-machine-type.md);
[0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md);
[0141](0141-a-virtual-machine-s-disk-is-the-installer-s.md); Q-427 (vmdk and
vhd taken away, one raw image for every hypervisor) and Q-324 (its
`live_installer` dropped)

> **Superseded in part** (marked 2026-12-20, reconciliation R-53): **one
> image for every hypervisor** -- the owner, voice 2026-12-13 (Q-427):
> always the one sparse raw image of 2026-12-06, no output format per
> hypervisor; VMware reads the same raw file through a flat-VMDK
> descriptor beside it (roadmap M11.7, M11.12). The stream-optimised
> `vmdk` and the fixed `vhd` writers below are output formats Q-427 takes
> away. The ESP-only `raw` of a machine that is not virtual and `atomos
> write-image` went by [decision
> 0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md), as the
> Consequences say.

## Context

A build wrote one file: the UKI, or for `target: vm` a qcow2 disk. The owner
asked for six formats — `uki`, `qcow2`, `vmdk`, `vhd`, `live_installer`, `raw` —
several from one build, the formats written in parallel once the system is
built (Q-085, Q-110).

## Decision

**One layout, four disk writers.** The disk is laid out once — the GUID
partition table, the ESP as a FAT32 volume with the UKI on it, a partition per
pool for a virtual machine — and described as the pieces of it that hold
anything ([`atomos_image::sparse`](../../crates/atomos-image/src/sparse.rs)).
`qcow2`, `vmdk`, `vhd` and `raw` are each a writer of that description, so they
cannot describe different disks, and none holds the zeroes. A machine that is
not virtual gets the ESP alone on its `raw` disk, and the build says so beside
the file and as a warning: a boot stick, not an installed system.

**Our own writers, as for qcow2.** Fixed VHD is the raw disk and a 512-byte
footer; stream-optimised VMDK a header, a description, deflated grains behind
markers, and the tables at the end. A few hundred lines together, against
`qemu-img`, which is how every hypervisor reads them, as the oracle (§7). The
VHD's creator is `atom` and its time the format's epoch: `qemu-img` takes the
size from the footer for any creator but Virtual PC's and its own old one, as
Hyper-V and Azure do.

**`flate2`, on its pure-Rust backend, deflates the grains.** It is already in
the build: the base image's layers are unpacked with it. Grains are compressed
at the fastest level on every core, a batch at a time: most of a disk is the UKI,
compressed already.

**Every format on a thread of its own** once the UKI exists, the UKI itself among
them. Measured on the `runner` example, warm: qcow2 0.14 s, vmdk 0.28 s, vhd and
raw 2.7 s each alone; all four at once 2.7 s instead of 5.8 s. What is left is a
`raw` or `vhd` file's hash, which is `sha256sum`'s — the holes included, 6.5 GB of
which nearly all is the ESP's empty space.

**Files named after one stem.** `--output gw` — or `gw.efi`, whose ending is a
format's and is taken off — gives `gw.efi`, `gw.qcow2`, `gw.img`, the record
`gw.manifest.json` and `gw.cdx.json`. All are written as `.partial` files and
put in place together once the build is whole. The record's shape is `2`:
`image` is the UKI whatever the target, and every file is under `outputs`.

## Alternatives

**`qemu-img convert` from the qcow2** — a program on the build path (§15).
**VMDK as `monolithicSparse`** — simpler, uncompressed, and not what the clouds
that import a VMware disk take. **Formats one after another** — 5.8 s for the
four.

## Consequences

`live_installer` is in the list and not built: it is said, as everything not yet
built is. *(Since dropped as a format by Q-324; the installer medium is an
atomos system of its own, slots, verity, TPM and Secure Boot --
[decision 0063](0063-one-machine-type.md).)* `atomos write-image` puts a `raw` disk onto a device (Q-085).

*(2026-12-20: `atomos write-image` and the ESP-only `raw` of a machine that
is not virtual are removed, and `live_installer` is refused: every delivery
goes through the installer, which lays a disk out in its own logical sectors,
and `atomos installer write` writes the medium --
[decision 0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md).)*
