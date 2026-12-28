---
type: explanation
---

# How a PC starts

When a computer is switched on, its memory is empty and its processor knows
nothing of disks, file systems or operating systems. Something has to bring
it from that state to a running kernel, step by step, each step loading the
next. This page explains those steps on a PC of today: the firmware, the
partition it reads, the boot loader it starts, and the hand-over to the
kernel and its first program. The pages after it explain how each step can
be checked.

This page builds on [The kernel, processes and files](../linux/kernel-processes-and-files.md)
and [Disks, partitions and filesystems](../storage/disks-and-filesystems.md).

## From power to firmware

{{#diagram how-a-pc-starts}}

The processor begins by running code from the one address it is built to
start at, which the mainboard maps to a flash chip, the *firmware*. The firmware sets up what
the processor needs before anything else can run: it trains the memory,
finds the buses, PCI Express and USB among them, starts the devices on them
and runs the small programs, *option ROMs*, that a graphics card or a
network card brings for itself.

Until about 2010 that firmware was the BIOS of the original IBM PC, which
read the first sector of a disk, 512 bytes, and jumped into it. Everything
else -- partitions, file systems, where the system lay -- was the business
of those 446 bytes of code and whatever they loaded in turn. The Unified
Extensible Firmware Interface, UEFI, replaced it. UEFI firmware understands
partitions and the FAT file system itself, starts programs in a defined
file format, and offers them services: to read a disk, to draw on the
screen, to keep settings across a power cut. Intel stopped shipping the
BIOS compatibility layer, the *CSM*, with its platforms in 2020, so a PC
bought today starts in UEFI only.

## The EFI System Partition

UEFI reads the disk's partition table in the GUID Partition Table format,
GPT, which the UEFI Specification itself defines. Every partition has a
type, a 128-bit GUID, and one type marks the partition the firmware starts
programs from: the *EFI System Partition*, ESP, type
`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`. It is formatted FAT32 and holds
files, not raw code: boot loaders as `.efi` files under `\EFI\`.

What to start is kept in the firmware's *variables*, in its flash:

- `Boot0000`, `Boot0001` and so on each name a disk, a partition and a path
  on it, with a title for the firmware's menu.
- `BootOrder` lists those entries in the order the firmware tries them.

An operating system's installer writes an entry for its boot loader and puts
it first. A disk that the firmware has no entry for, such as a new USB
stick, is started by a path every firmware tries on a removable medium: on
a 64-bit PC, `\EFI\BOOT\BOOTX64.EFI`.

## Programs in PE format

A program the firmware starts is a Portable Executable, PE, the format of
Windows programs: a header, sections of code and data, and a table that says
where each goes in memory. The firmware loads it, hands it a table of its
services, and runs it. While the program runs, it may call the *boot
services*: read a file, allocate memory, ask for a key press. When it is
done with the firmware, it calls `ExitBootServices()`, after which only a
few *runtime services* remain, such as reading and writing variables and the
clock. From that call on, the operating system owns the machine.

The same format makes the next page possible. A PE file can carry a
signature in its *certificate table*, and the firmware can be told to start
only files whose signature it trusts, which is
[UEFI Secure Boot](uefi-secure-boot.md).

## The boot loader

The boot loader is the first program of the operating system's own. Its
job is to choose what to start and to start it:

- It reads its entries, each a kernel or a system to start, and shows a menu
  if asked to.
- It loads the kernel and the *initial file system* into memory.
- It passes the kernel its *command line*, the parameters that tell it,
  among other things, where its root file system is.

systemd-boot is a boot loader that does little else. It reads its entries
from the ESP as files, in the format of the UAPI Group's Boot Loader
Specification, so another program can add or remove an entry by writing or
deleting a file rather than by editing a configuration. GRUB, the most
widespread Linux boot loader, also reads file systems, scripts and its own
configuration language, which makes it larger and its attack surface wider.

A kernel can also be started without a boot loader. Linux carries a small
EFI stub of its own and can be named in a `Boot####` variable directly. Most
systems still use a boot loader, for the menu, for several kernels and for
choosing a fallback.

## The kernel and the initial file system

The kernel unpacks itself, sets up memory management and the processor's
protections, and starts its drivers. It cannot yet mount the root file
system, because the driver for the disk, the volume manager or the
decryption may be modules that lie on that very root file system. The
*initial file system* breaks the circle, `initramfs`, a `cpio`
archive that the boot loader loads beside the kernel and that the kernel
unpacks into memory. Its program `/init` runs as the first process,
process 1. It loads the modules needed, finds the real root file system,
checks or unlocks it, mounts it, and hands over: it replaces itself with
the system's own process 1, on Linux usually systemd, which starts the
services.

```text
power on
  firmware: memory, buses, devices, option ROMs
  firmware: BootOrder -> Boot0003 -> ESP \EFI\systemd\systemd-bootx64.efi
  boot loader: chooses an entry, loads kernel + initramfs + command line
  ExitBootServices()
  kernel: drivers, unpacks the initramfs into memory
  /init (process 1): finds, checks and mounts the root file system
  switch to the root: systemd becomes process 1, starts the services
```

## Caveats

- **Firmware is software, and old.** Every vendor builds its firmware from a
  common code base, and its bugs travel with it into many models. LogoFAIL
  (2023), flaws in the image parsers that draw a vendor's logo at start, let
  a picture on the ESP run code before any check, on firmware of most large
  vendors. Firmware updates come from the mainboard's vendor, and often
  stop after a few years.
- **Variables are fragile.** Some firmware loses or rewrites its `Boot####`
  entries, for example after an update or when it finds a disk it did not
  expect, and some ignores them and starts the fallback path only. A system
  that keeps a copy of its boot loader at the fallback path still starts on
  such firmware.
- **The ESP has no protection of its own.** FAT has no owners and no
  permissions, and anyone who can write the disk can write the ESP. That is
  why what the firmware starts from it must be checked, by signature, not
  trusted for where it lies.
- **Before the kernel, nothing is logged.** A machine that stops in the
  firmware or the boot loader leaves no journal behind; only its screen or a
  serial console show why.

## Where atomos uses it

- Every atomos machine starts in UEFI with systemd-boot and one signed file
  per version on the ESP, and keeps its system in two slots of its own, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains.
- The initial file system's process 1 is `atomos-init`, a program of
  atomos's own, which finds the system's slot, checks it through dm-verity
  and hands over to systemd.
- atomos can be installed beside another system on the same disk and shares
  its ESP, writing only files of its own, as
  [Install beside another system](../../guides/installing/install-beside-another-system.md)
  describes.
- A machine that does not start is diagnosed from the firmware's screen and
  the serial console, as [Troubleshoot a boot](../../guides/installing/troubleshoot-a-boot.md)
  describes.

## Specifications

- [UEFI Specification](https://uefi.org/specifications), version 2.11, the
  chapters on the boot manager, GPT and the EFI System Partition
- [Boot Loader Specification](https://uapi-group.org/specifications/specs/boot_loader_specification/),
  the UAPI Group's format of boot entries
- [Discoverable Partitions Specification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/),
  the UAPI Group's partition types
- [Ramfs, rootfs and initramfs](https://docs.kernel.org/filesystems/ramfs-rootfs-initramfs.html),
  the Linux kernel's documentation of the initial file system
- [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format),
  Microsoft's specification of the Portable Executable

## Related

- [UEFI Secure Boot](uefi-secure-boot.md), how the firmware checks what it
  starts
- [Unified kernel images](unified-kernel-images.md), kernel, initial file
  system and command line in one file
- [Disks, partitions and filesystems](../storage/disks-and-filesystems.md),
  GPT and FAT in general
- [Services and systemd](../linux/services-and-systemd.md), what happens
  after the hand-over
