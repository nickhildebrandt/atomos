# The VM target

27 September 2026 · decomposition, and the three questions it needs

A third way an image reaches its machine, beside `installation` and
`network_boot`: **`vm`**, for a machine whose hardware is known before the build
starts. Its first purpose is a runner for a pipeline — something a CI job boots,
uses and throws away — and like PXE it needs no installer and no configuration
from anybody.

It is also the first target with an output that is not a `.efi`: **a qcow2 disk
image, and nothing else**, bootable by a standard `qemu-system-x86_64` call that
belongs in the documentation rather than in a wrapper script we ship.

## What "optimised for where it runs" means here

§14a says every target gets the optimisations that make it run as well as
possible where it runs, and for a hypervisor that is three things:

| | |
| --- | --- |
| **`virtio` rather than emulated hardware** | The disk, the network and the console are paravirtualised. The initramfs carries `virtio_blk`, `virtio_scsi`, `virtio_net` and `virtio_pci` rather than the IDE and SCSI drivers a physical machine needs |
| **The console where a pipeline reads it** | `console=ttyS0`, so the boot log comes out of the serial port QEMU already captures. The test fitting does this today; for this target it is what ships |
| **None of the ballast** | A physical machine keeps every kernel module, because its hardware can change and its disk can move (Q-041). A virtual machine's cannot: the hardware is what the build chose |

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

### 1. The target itself

`target: vm` in the schema, `/etc/atomos/target` saying `vm`, and the coherence
rules that follow: no installer artefact (the same rule `network_boot` has), and
the first-boot claim shaped like the network-booted one rather than the installed
one.

Deliberately **not** shipped on its own: a target that is declarable and produces
a `.efi` like the others would be a half-feature somebody uses by accident.
It lands with step 3.

### 2. The three encoders, in `atomos-image`

Each one on its own, each with its oracle test, in the order a disk is built:
`fat` (it is the only one with real structure), then `gpt` around it, then `qcow2`
around that. Every one of them is a pure function from bytes to bytes, which is
what makes them testable without a machine.

### 3. The module that optimises for a hypervisor

`virtio` drivers into the initramfs, `console=ttyS0` on the command line, and the
target's own claims — a machine that boots as a VM and says so.

**Needs first:** step 2, and the answer to question 1 below.

### 4. Leaving the ballast out · **measured, not guessed**

A Debian kernel's modules are about eighty megabytes of a hundred-and-eighty
megabyte root filesystem, and a virtual machine needs a handful of them. Dropping
the rest is the largest single saving available to this target — and the way to
get it wrong is to drop the module that turns out to be needed, which is an image
that does not boot.

So: an allowlist of module directories, a measurement of what it saves, and the
acceptance test booting the result. Not before step 3 works.

## The three questions

- **Does a VM image have a data partition?** A CI runner gets its workspace from
  the pipeline and throws the machine away, which argues for one ESP and nothing
  else — stateless, like a network-booted machine, with first-boot work happening
  every time. But a qcow2 *has* a disk, and a machine with a disk and nowhere to
  keep anything is a surprise. **Recommendation: stateless in the first version**,
  and storage for a VM as its own decision later.
- **How large is the disk?** A qcow2 grows as it is written, so the declared size
  is a ceiling rather than an allocation. The UKI is about two hundred megabytes;
  a ceiling of one gigabyte costs nothing and leaves room for a kernel that grows.
  **Recommendation: a fixed ceiling, not a field** (§11b) until somebody has a
  reason.
- **Which modules may go?** Question 4's allowlist is the risky part of this whole
  target: everything else either works or fails loudly at build time, and a
  missing module fails on somebody's pipeline at three in the morning.
  **Recommendation: build steps 1–3 with every module kept**, measure, and then
  take the ballast out as its own change with the boot test as the gate.

All three are in [Q-063](../QUESTIONS.md).
