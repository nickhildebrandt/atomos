# 0061 -- The system on partitions of its own, held by dm-verity

**Date:** 2026-12-13 · **Status:** accepted 2026-12-13, by voice (Q-403);
the sizes, the parity and the shared disk the builder's, from the numbers
below; built in part (see *What is built*) · **Supersedes:** in substance
[0002](0002-efi-size-limit.md) -- the UKI no longer carries the system, so
FAT32's largest file no longer bounds it -- and Q-138's ESP of five gibibytes
and more · **Paragraphs:** §6, §13, §14a, §15.12

## Context

Until now the system was inside the UKI: a squashfs in the initramfs,
unpacked by `atomos-init` behind a loop device. That made one file the whole
machine, signed whole by Secure Boot -- and it made the UKI as large as the
system. A desktop's UKI is 834 MB: below 4 GiB the firmware keeps a copy of
it and systemd's stub one of its initrd, and a machine with 3 GiB below 4
GiB fails one boot in five ([measurement 0089](../measurements/0089-the-memory-a-large-uki-boots-in.md));
from 1 GiB on, OVMF does not load it at all. The ESP had to be sized for
three UKIs half again as large (Q-138), five gibibytes and more. An update
replaced one large file on a FAT32 volume that a power cut can leave half
written, and there was no second version to fall back to that the firmware
would choose by itself.

## Decision

**The system image lies on a raw partition of its own, read-only and
compressed, read through dm-verity. Its root hash is on the signed UKI's
command line, so Secure Boot covers the whole chain: firmware, UKI, root
hash, every block of the system.** The UKI keeps the kernel, a small
initramfs and the command line.

### The layout of every boot disk

| Partition | Type (Discoverable Partitions Specification) | Size | Name |
| --- | --- | --- | --- |
| ESP | EFI System, FAT32 | 1 GiB | `EFI System` |
| System A | Root (x86-64), `4f68bce3-…` | 8 GiB | `atomos` |
| Verity A | Root verity (x86-64), `2c7357ed-…` | 256 MiB | `atomos_verity` |
| System B | Root (x86-64) | 8 GiB | `_empty` |
| Verity B | Root verity (x86-64) | 256 MiB | `_empty` |
| Each pool's member | atomos's pool member type (M19.5, Q-370) | the rest | `<pool>:<n>`, empty until the machine creates the pool |

Every boot disk carries identical copies, written by atomos -- copies, not a
RAID. A slot that holds a system carries the UUIDs the specification derives
from its root hash: the image's partition the hash's first sixteen bytes,
the verity partition's its last sixteen, as a UUID is written. So the root
hash on the command line names the two partitions it starts from, on
whichever disk they are, and `systemd-dissect` and
`systemd-veritysetup-generator` find them the same way. An empty slot is
named `_empty`, which is what `systemd-sysupdate` writes the next version
into.

`atomos_image::disk` holds the constants -- `ESP`, `SYSTEM`, `VERITY` and
`BOOT_DISK`, the least a boot disk is without a pool: **17.5 GiB**
(17,922 MiB: 1 GiB of ESP, two slots of 8,448 MiB, a mebibyte of table at
either end). A disk of a pool needs that and the pool's 128 MiB floor.

### The sizes are fixed, and why these

A requirement of the system, never a parameter: every disk of every machine
has room for the largest system atomos builds, and an update never meets a
slot too small. The numbers ([measurement 0092](../measurements/0092-erofs-or-squashfs.md)):

- **The largest plausible system**: a full GNOME desktop (`gnome`, `gdm3`),
  LibreOffice with its German parts and Thunderbird, every firmware package
  of trixie, NVIDIA's driver with the CUDA toolkit, and developer tools
  (GCC, Clang and LLVM, Rust, Go, Python, Node.js, OpenJDK 21, CMake, Meson,
  Git, Valgrind, Docker and Podman) -- 1,810 packages without recommends, as
  atomos installs them: **11.2 GiB installed, 3.5 GiB of `.deb` files**.
  NVIDIA and CUDA are half of it.
- **What that packs to**: the laptop's image packs to 1.40 times its
  packages' `.deb` files with atomos's squashfs writer (757 MiB for 540 MiB
  of packages; 0.345 of their installed size); the largest system so comes to
  **5.0 GiB**. With every recommended package it would be 4,993 MiB of
  `.deb` files and 6.8 GiB; at the most pessimistic ratio of installed size
  to image of the five measured images, the runner's 0.58, 6.5 GiB.
- **The slot: 8 GiB.** 62 % of it for the largest system atomos installs,
  and the pessimistic and the recommended estimates fit too: the margin is
  what Debian's next releases add, or EROFS's cost over squashfs if it is
  ever chosen (5 to 8 % with zstd, 32 % with lz4hc at 64 KiB clusters).
- **The verity partition: 256 MiB.** For a full slot, 2,097,152 blocks of
  4 KiB: the tree is 16,513 blocks (64.5 MiB) and the superblock one; the
  parity at two roots covers image and tree, 8,355 rounds of 253 blocks,
  16,710 blocks (65.3 MiB). 129.8 MiB in all, twice over -- room for more
  roots without a new layout.
- **The ESP: 1 GiB.** A UKI of a kernel, a small initramfs and a command
  line is 40 MB measured (12 MB of kernel, 22.5 MB of Intel's microcode),
  about 150 MB at the plausible worst (a larger kernel, a GPU's firmware in
  the initramfs); an update holds three for a moment, 450 MB, and the ESP's
  atomos files -- machine ID, settings, the db certificate (M8.10) -- are
  under a megabyte. FAT32 itself needs 256 MiB at 4 KiB clusters. 1 GiB
  holds the worst case twice.

A system image larger than its slot, or its verity partition larger than
its own, is refused when it is made, before the UKI is, naming both sizes
(`atomos_image::disk::holds`).

### dm-verity, and its parity

The verity partition is what `veritysetup format` writes, byte for byte --
the reference is the oracle (`atomos-image`'s `verity` tests): the
superblock, the tree (format 1, SHA-256 through OpenSSL, 4 KiB blocks, a
32-byte salt derived from the configuration's name, so that a build is
reproducible), and then the **forward error correction**: Reed-Solomon
codes of 255 bytes, 253 of data and **two roots**, interleaved as
cryptsetup and the kernel interleave them, so that one damaged block of
every 253 is repaired rather than refused. `veritytab(5)` documents
`fec-device=`, `fec-offset=` and `fec-roots=`, and
systemd-veritysetup-generator(8) reads `veritytab(5)`'s options from
`systemd.verity_root_options=` -- so FEC is used, through documented
options and no workaround. It costs 0.8 % of the image.

The command line names everything, in systemd's words, so that the signed
command line is the whole truth and the superblock on the disk is believed
for nothing:

```
roothash=<64 hex> systemd.verity_root_data=PARTUUID=<first half>
systemd.verity_root_hash=PARTUUID=<second half>
systemd.verity_root_options=superblock=false,format=1,hash=sha256,
  data-block-size=4096,hash-block-size=4096,data-blocks=<n>,hash-offset=4096,
  salt=<64 hex>,fec-device=PARTUUID=<second half>,fec-offset=<bytes>,fec-roots=2
```

(one line, the options without spaces). `atomos-init` is PID 1 in the
initramfs, not systemd: it reads these words and sets the device up itself
through the kernel's documented dm-verity table, `use_fec_from_device`,
`fec_roots`, `fec_blocks` and `fec_start` among them -- the same parameters,
so a later switch to systemd in the initramfs keeps the command line.

### A/B, updates and rollback

`systemd-sysupdate` writes a new version into the `_empty` slot -- or the
older one -- and names its partitions with the version, `atomos_<version>`
and `atomos_<version>_verity`, from transfer definitions the build writes;
the new UKI, carrying the new root hash, goes onto the ESP under
systemd-boot's boot counting (`+3-0` in its name). A new version that does
not reach `boot-complete.target` three times is counted down and the boot
loader starts the other; `systemd-bless-boot` marks it good (Q-383,
roadmap M9.19). This merges M9.1 with this decision.

### A disk that already holds other systems

Never laid out whole (`atomos_image::disk::beside`):

- **The ESP is shared**: one of 1 GiB or more is taken as it is, and atomos
  writes only its own files on it, under `EFI/atomos/`, and the fallback path
  `EFI/BOOT/BOOTX64.EFI` only where atomos already owns it. A disk whose ESP
  is smaller is refused: making one would mean moving another system's
  partitions.
- **The slots go into free space** -- the first stretch that holds all four
  -- **or into room taken from the end of a partition of atomos's own**, an
  installer step that shrinks its filesystem online first and only where
  what it holds and a margin stay: a tenth of what it holds, never less than
  4 GiB (`disk::margin`).
- **A foreign partition is never moved, shrunk, resized, deleted or
  written**, and a disk with no room is refused, naming what the slots need.
  The boot order may change; another system's entries stay.

On a disk wholly given to atomos, the plain layout applies.

## What is built

Part 1, 2026-12-13: the hash tree and the parity (`atomos_image::verity`,
byte for byte as `veritysetup`), the layout with its constants and types,
the shared-disk placement, the build packing the system on its own, holding
it to its verity partition and refusing one too large, the UKI's command
line with the root hash, slot A on every disk a build writes (B empty), and
`<name>.root.raw` and `<name>.root-verity.raw` beside the image, in the
record.

Not yet -- until then **the UKI still carries the same image in its
initramfs, and `atomos-init` mounts that one**: `atomos-init` setting up
dm-verity on slot A and mounting the root from it, with the disk drivers in
the initramfs; the initramfs without the image, and with it decision 0002's
limit, the `large-boot-image` warning and measurement 0089's memory rule
gone; `atomos test` and the harness booting a disk with the system in its
slot; sysupdate's transfer definitions and the boot-counted UKIs under
systemd-boot; the installer writing the slots, on a disk of its own or
beside other systems; the claims and their breakers. Roadmap M9.1, M8.15,
M8.16.

## Alternatives

- **The system in the UKI, as before.** One file, but as large as the
  system, with the memory and firmware limits above and no fallback the
  firmware finds by itself.
- **`/usr` alone on the partition** (`usr`, `usr-verity`): the root a
  tmpfs. atomos's image is the whole root, `/etc` included, overlaid by a
  tmpfs; the specification's root types say what the partition is.
- **No parity.** Saves 0.8 %, and a single bad block -- the case a laptop's
  flash or an old disk produces -- stops a machine that could have read on.
- **Sizes from the image.** Smaller disks for small machines, but every
  update could then meet a slot its predecessor fitted and it does not.

## Consequences

- A boot disk is 17.5 GiB at least; a 16 GB stick cannot be one.
- A virtual machine's disk grows by 16.5 GiB of address space and not a byte
  more on the host: qcow2, VMDK and the raw disk store only what is written.
- The UKI shrinks to about a hundred megabytes once the initramfs no longer
  carries the image; until then both carry it.
