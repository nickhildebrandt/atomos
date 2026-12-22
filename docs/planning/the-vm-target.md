# The VM target

27 September 2026 · decomposition, and the three questions it needs

> **Changed 2026-12-13** (Q-404, Q-405, [decision 0063](../decisions/0063-one-machine-type.md)): `network_boot`
> and PXE are gone, and a virtual machine is the same PC as every other: a
> vTPM, firmware enrolling the project's keys, slots and verity, the vault
> opened by its TPM.
>
> **Changed 2026-12-20** ([decision 0141](../decisions/0141-a-virtual-machine-s-disk-is-the-installer-s.md)):
> a virtual machine is built as every machine is, its UKI and its system for
> a slot, and its disk is the installer's, as every delivery is:
> `atomos installer write <file> <machine>` writes it in the format the
> file's ending names -- qcow2, VMDK, VHD or raw -- and in the logical
> sectors its hypervisor presents, 512 bytes or 4096.
>
> **Changed 2026-12-22** (roadmap M11.12, Q-427, Q-425; decision 0141 as
> amended): no format per hypervisor -- the disk is one sparse raw image,
> `.img` or `.raw`, that QEMU, libvirt and Proxmox import as it is, with a
> flat VMDK descriptor beside it that VMware is to read it through (not yet
> run on VMware: roadmap M11.7); qcow2 is the test harness's own disk, never
> a delivery.

A third way an image reaches its machine, beside `installation` and
`network_boot`: **`vm`**, for a machine whose hardware is known before the build
starts. Its first purpose is a runner for a pipeline — something a CI job boots,
uses and throws away — and like PXE it needs no installer and no configuration
from anybody.

Its delivery is **a disk image a hypervisor imports**, which the installer
writes from the build as one raw image for every hypervisor, bootable by a standard
`qemu-system-x86_64` call that belongs in the documentation rather than in a
wrapper script we ship.

## What "optimised for where it runs" means here

§14a says every target gets the optimisations that make it run as well as
possible where it runs, and for a hypervisor that is three things:

| | |
| --- | --- |
| **`virtio` rather than emulated hardware** | The disk, the network and the console are paravirtualised. The initramfs carries `virtio_blk`, `virtio_scsi`, `virtio_net` and `virtio_pci` rather than the IDE and SCSI drivers a physical machine needs |
| **The console where a pipeline reads it** | `console=ttyS0`, so the boot log comes out of the serial port QEMU already captures. The test fitting does this today; for this target it is what ships |
| **None of the ballast** | A physical machine keeps every kernel module, because its hardware can change and its disk can move (Q-041). A virtual machine's cannot: the hardware is what the build chose |

One thing the hypervisor has to give it: **a processor with AVX2.** Everything
atomos compiles assumes x86-64-v3, and QEMU's default processor, `qemu64`, has
none of it — the image stops at its init with a kernel panic. The standard call
therefore carries `-cpu host` with KVM, or names a model from the last decade
([atomos-init](../boot/atomos-init.md#the-processor-it-needs)).

## The output, and the three encoders it needs

A bootable disk image is a GPT with one EFI System Partition on it, and the UKI
in that partition as `/EFI/BOOT/BOOTX64.EFI`. Nothing else — the same one file
every other target produces, on a disk instead of beside one.

So three writers, none of which exist yet, and each with an oracle §7 already
asks for:

| Writer | What it produces | Its oracle |
| --- | --- | --- |
| `gpt` | A protective MBR, a GPT header and one partition entry, with the two CRCs that make it valid | `sfdisk -l`, and the firmware in the acceptance test actually finding it |
| `fat` | A FAT32 filesystem with one directory path and one file in it | `mdir -i`, from `mtools`, which reads a filesystem this project wrote |
| `qcow2` | Version 3, one L1 table, the clusters the filesystem needs | `qemu-img check` and `qemu-img info`, which is the tool that will read it for real |

Two things make this smaller than it sounds. A qcow2 whose **all-zero clusters
are simply not mapped** is sparse for free — an unmapped cluster reads as zeros,
which is exactly what the unused half of a FAT32 partition is — and writing the
clusters in order needs no allocator at all. And the ESP writer is not only this
target's: [decision 0003](../decisions/0003-esp-on-every-pool-disk.md) already
says the installer writes an ESP on every disk in a pool, so it is shared work
rather than a detour.

`mtools` and `qemu-img` are both on the machine this pipeline runs on today,
which is what makes the oracles real rather than aspirational.

## The steps

### 1. The target itself · **done**

`target: vm` in the schema, `/etc/atomos/target` saying `vm`, and the rules that
follow: a VM is built as every machine is, and its disk is written by the
installer, as the one sparse raw image every hypervisor imports; no build
writes a disk. Each pool says its partition's `capacity`, which a VM requires
and every other target refuses (Q-070); each is one partition, so `disks: 1`. First-boot work is remembered
when there is a pool and repeats when there is none (Q-071) — derived, printed,
and claimed on the running machine.

### 2. The three encoders, in `atomos-image` · **done**

Each one on its own, each with its oracle test, in the order a disk is built:
[`fat`](../output/fat.md) (it is the only one with real structure), then
[`gpt`](../output/gpt.md) around it, then [`qcow2`](../output/qcow2.md) around
that. Every one of them is a pure function from bytes to bytes, which is what
makes them testable without a machine — and each is read back by somebody else's
implementation: `mtools`, `partx`, and `qemu-img` for the last one, which also
converts the file back to raw and finds the bytes that were written.

Above them, [`disk`](../../crates/atomos-image/src/disk.rs) lays the disk out,
called by the installer (`atomos_engine::disks::around_the_uki`) in the logical
sectors the hypervisor presents: the ESP of a gibibyte at one mebibyte, the
system's two slots, then one partition per pool in declaration order, every one
aligned to a mebibyte, the disk at least 20 GB
([decision 0099](../decisions/0099-hardware-requirements-per-image.md)) and
larger where its pools need it. Each pool's partition is empty and marked as the pool's member
-- atomos's own GPT type, named `<pool>:1`, by a GUID the installer draws as
it writes and lists on the ESP (Q-543) -- and the machine creates the pool
on it at its first start (Q-370, [decision 0054](../decisions/0054-zfs-the-one-filesystem.md);
until then the build wrote an empty btrfs there, [decision 0029](../decisions/0029-a-btrfs-writer-of-our-own.md)). Acceptance tests boot the disk the installer wrote, in each
format and in 512- and 4096-byte sectors, through OVMF on a `virtio` disk, and
the machine creates its pool on the partition the installer marked.

### 3. What optimises it for a hypervisor · **done**

The console on the serial line (`console=tty0 console=ttyS0`, the second being
`/dev/console`), no firmware blobs — virtual hardware needs none — and the
target's own claims: the kernel was started with that console, and each pool's
partition is on `vda` at the size the image gave it.

**No `virtio` drivers in the initramfs**, which the first version of this plan
asked for and turned out not to need: the root filesystem is inside the UKI on
every target, so the kernel never reads its own disk to start, and the `virtio`
disk's driver loads after boot like any hardware's (module loading is open,
§12).

### 4. Leaving the ballast out · **answered: it stays in**

A Debian kernel's modules are about eighty megabytes of a hundred-and-eighty
megabyte root filesystem, and a virtual machine needs a handful of them. This
step was the largest single saving available to this target, and it is
**cancelled**.

The owner settled it with the hardware philosophy (§12c): the standard Debian
kernel and its standard modules, untouched, on every target. Compressed, the
modules are thirty or forty megabytes rather than eighty; squashfs decompresses a
block when something reads it, so the ones nothing loads cost image size and
nothing else; module loading is locked on a running machine anyway; and an
allowlist buys that much space in exchange for `depmod` work and a new class of
boot failure — an image that does not boot, on somebody's pipeline, at three in
the morning.

## The three questions · answered

- **Does a VM image have a data partition?** **Both.** The target is buildable
  with one and without. Without, it is stateless and as small as it can be, which
  is what a pipeline runner wants. With, it follows the partition sizes it was
  given — and **several** data partitions have to be expressible, which the
  configuration can already say.
- **How large is the disk?** It **follows from the partitions**, rather than
  being a fixed ceiling in the tool, and is never smaller than a boot disk of
  atomos's, 20 GB. A qcow2 grows as it is written, so the
  declared size is a ceiling and not an allocation; what it must not be is a
  number that contradicts what the configuration asked for.
- **Which modules may go?** **None.** See step 4.

Recorded in [Q-063](../QUESTIONS.md), settled.
