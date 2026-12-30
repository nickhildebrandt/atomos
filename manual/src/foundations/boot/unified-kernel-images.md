---
type: explanation
---

# Unified kernel images

A Linux system starts from three things: the kernel, the initial file system
it unpacks into memory, and the command line that tells it what to do. A
boot loader has traditionally loaded them as three separate files, and Secure
Boot could check only the one that is a program, the kernel. The initial
file system and the command line, which decide what the kernel mounts and
runs, stayed unchecked. A *unified kernel image*, UKI, puts all three into
one program file, signed as a whole. This page explains what such an image
holds, how it starts, how it is measured, and what it leaves open.

This page builds on [How a PC starts](how-a-pc-starts.md) and
[UEFI Secure Boot](uefi-secure-boot.md).

## The gap it closes

With separate files, a signed kernel can be started with any initial file
system and any command line. Whoever can write the EFI System Partition can
then replace the initial file system with one that asks for the disk's
passphrase and sends it elsewhere, or add `init=/bin/sh` to the command
line and get a shell with every right before any check runs. Secure Boot
passes both, because the kernel it checked is unchanged. Distributions that
sign their initial file systems separately, or that ask the boot loader to
lock the command line, close parts of the gap, each in a way of its own.

A UKI closes it once and in the same way for everything: what the kernel
needs to start is inside the signed file, so changing any part of it breaks
the signature, and the firmware refuses it.

## What it holds

{{#diagram unified-kernel-images}}

A UKI is a PE program, the format the firmware starts, made of an *EFI
stub* and data in named sections. The stub is the program's code: a small
loader, on Linux usually `systemd-stub`, that knows the sections and starts
the kernel from them. The UAPI Group's specification of unified kernel images
names the sections:

| Section | Holds |
| --- | --- |
| `.linux` | the kernel |
| `.initrd` | the initial file system |
| `.cmdline` | the kernel's command line |
| `.osrel` | the operating system's identity, the contents of `os-release` |
| `.uname` | the kernel's version |
| `.ucode` | the processor's microcode update |
| `.splash` | a picture to show at start |
| `.sbat` | the Secure Boot Advanced Targeting generations |
| `.pcrsig`, `.pcrpkey` | a signed policy for PCR 11, and the public key it is signed with |
| `.profile` | the start of a profile, and what it calls itself |

The signature is over the whole file, in its certificate table. The firmware
checks it before it runs a single instruction of the stub, so every section
is checked with it.

## How it starts

The firmware starts the UKI as it would start any program, or a boot loader
starts it: systemd-boot finds every UKI in `\EFI\Linux\` on the EFI System
Partition by itself, reads its `.osrel` for a title, and lists it as an
entry, *type 2* in the Boot Loader Specification, without a separate entry
file. The stub then:

1. measures each section it knows into the TPM's PCR 11, in a fixed order,
   so that the PCR's value depends on exactly this image;
2. hands the kernel the command line from `.cmdline`; with Secure Boot on,
   it ignores a command line the boot loader or the firmware passes it,
   because that one is not signed;
3. hands the kernel the initial file system from `.initrd`, and, if
   present, the microcode before it;
4. starts the kernel through its own EFI entry point.

The kernel then runs as described in [How a PC starts](how-a-pc-starts.md):
it unpacks the initial file system, a `cpio` archive, into memory, and runs
its `/init` as process 1.

## Measured, and predictable

Because the stub measures fixed sections of a fixed file, the value PCR 11
holds after an image starts can be computed before the image ever runs,
from the file alone. That is what makes a *signed PCR policy* possible: the
build computes PCR 11 for the image, signs that value with a key, and puts
the signature into `.pcrsig`. A secret sealed in the TPM to that key, by
`PolicyAuthorize`, then opens for this image and every later image signed
the same way, but not for an image someone else built. The page
[TPM 2.0 and measured boot](tpm.md) explains the policy.

The order and the sections measured belong to the stub's version: a later
systemd measures sections an earlier one did not know. A signed policy is
therefore computed for one version of the stub, the one inside the image.

## Several profiles in one image

Since systemd 257 a UKI may carry several *profiles*: ways to start the
same image. The sections before the first `.profile` are the *base*; each
`.profile` section begins a profile, and the sections after it, up to the
next, take the place of the base's of the same name when that profile is
started. Profiles are numbered from nought. systemd-boot lists each as an
entry of its own, the first under the file's name and every other as
`<file>@<ID>`, by the `ID=` its `.profile` says, or by its number where it
says none, and passes the profile's number to the stub.

The stub measures the profile it starts: its `.profile` and its own
sections, with the base's others, into PCR 11. Two profiles that differ in
one byte of their command line therefore leave PCR 11 at two values, and a
policy signed for the one does not open for the other. A profile other
than the first changes PCR 12 as well: systemd-boot measures the load
options it hands the image, `@1`, and the stub the number of the profile it
started, so a seal bound to an empty PCR 12 does not open there either.

## Extending an image without rebuilding it

The specification allows a few things beside the image, each of which the
stub measures into PCR 12 rather than PCR 11, so that a seal can tell
whether anything was added:

- **Add-ons**, small PE files that carry an extra command line and are
  signed separately, under `\loader\addons\` or a directory named after the
  UKI;
- **credentials** and **system extensions** placed on the EFI System
  Partition beside it.

An add-on signed with a key in `db` passes Secure Boot. A system that wants
its command line to be exactly the image's must either refuse add-ons or
seal its secrets to an empty PCR 12.

## Caveats

- **Signed means one version for everything.** A new kernel, a changed
  initial file system or one changed word on the command line is a new UKI,
  built and signed again. That is the point, and it means every change
  passes through whoever holds the signing key.
- **The command line inside the image is fixed.** A person at the machine
  who needs to start with another parameter, to diagnose a fault, cannot
  type it while Secure Boot is on. A system that wants a rescue path has to
  sign one in, such as a second profile that starts a repair system.
- **The root file system is not in it.** A UKI covers what the kernel
  starts with. The system it then mounts is checked only if the command
  line carries something to check it against, such as the root hash of
  [dm-verity](dm-verity.md).
- **Any signed UKI starts.** A UKI with a known flaw, signed a year ago,
  still passes Secure Boot. Refusing older versions needs a minimum kept
  somewhere an attacker cannot reset, such as a TPM counter.
- **Size is bounded by the format and the partition.** The PE format uses
  32-bit file offsets, and the EFI System Partition is FAT, whose largest
  file is 4 GiB minus one byte. A UKI that carries a whole system in its
  initial file system reaches these limits; one that carries only what is
  needed to find the system does not.

## Where atomos uses it

- Every atomos version is one UKI of about 40 MB, holding the kernel, a
  small initial file system with `atomos-init` as its process 1, and a
  command line that carries the root hash of the system's slot, as
  [Image-based and stateless](../../concepts/image-based-and-stateless.md)
  explains.
- atomos signs every UKI itself, with the project's `db` key, and adds a
  PCR 11 policy signed with a key of the machine's own, which the
  [Trust and keys](../../concepts/trust-and-keys.md) page describes.
- The initial file system carries the same command line a second time, and
  `atomos-init` stops the start if the kernel's differs from it, so a
  kernel started without the image's hardening never runs the system.
- An update writes a new UKI onto the EFI System Partition beside the old
  one, as [Updates and boot assessment](../../concepts/updates-and-boot-assessment.md)
  explains.
- Every UKI carries two profiles: the system, which systemd-boot starts by
  default and the only one its PCR 11 policy is signed for, and atomos
  Setup, the installer every image carries, `atomos_<version>.efi@setup`. Setup
  starts the same system with one parameter more, into a target that opens
  no vault and reaches no network; its PCR 11 is its own, so nothing sealed
  to the image opens there, and its PCR 12 is not the empty value every
  seal of the image is bound to.
- The initial file system holds no shell: no program but `atomos-init`
  and the loader and libraries it names. A version on trial that cannot
  start gives way to the version before; when no version starts by itself,
  the screen names the version before or its atomos Setup in the boot menu
  as the next step, and the installation medium last, as
  [Troubleshoot a boot](../../guides/installing/troubleshoot-a-boot.md)
  describes.
- systemd-boot sorts its entries by a *sort key*, the `IMAGE_ID=` (else
  `ID=`) of each entry's `.osrel`, before their versions, and an entry
  without one after every entry with one. The system's `.osrel` says one
  sort key for every machine and version, `ID=atomos`, and no `IMAGE_ID=`
  -- the image's own `os-release` keeps the machine's name there -- so that
  the newest version starts first and the one before it next, however the
  machine was named when each was built. Setup's profile carries its own
  `.osrel`, the image's without those two fields, so the system of every
  version comes first and is the entry started by default. This matters
  most while an update is on trial: systemd-boot 257 takes the boot counts
  out of the counted file's
  entry names, and with them `@setup`, and by name alone would put Setup
  first.

## Specifications

- [Unified kernel image specification](https://uapi-group.org/specifications/specs/unified_kernel_image/),
  the UAPI Group's specification of the format and its sections
- [Boot Loader Specification](https://uapi-group.org/specifications/specs/boot_loader_specification/),
  type 2 entries, the UKIs a boot loader finds by itself
- [systemd-stub](https://www.freedesktop.org/software/systemd/man/latest/systemd-stub.html),
  the stub, what it measures and what it ignores
- [Ramfs, rootfs and initramfs](https://docs.kernel.org/filesystems/ramfs-rootfs-initramfs.html),
  the Linux kernel's documentation of the initial file system

## Related

- [UEFI Secure Boot](uefi-secure-boot.md), the check the UKI's signature
  passes
- [TPM 2.0 and measured boot](tpm.md), PCR 11, PCR 12 and the signed policy
- [dm-verity](dm-verity.md), how the root hash on the command line checks
  the system
- [Digital signatures](../cryptography/signatures.md), what the signature
  proves
