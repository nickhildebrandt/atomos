# Platforms: what atomos runs on

The runbook of the kind *platform* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md),
[the maintainers' part](README.md)): the hardware families atomos
supports -- processors, graphics, Wi-Fi, firmware --, the host
distributions the host `atomos` program is made for, virtual machines,
and the lab's devices. atomos is for normal laptops and PCs, with no
special cases (D-20261227-1240); one machine type, an x86-64 PC with
UEFI, Secure Boot under the project's keys and TPM 2.0 ([what a machine
needs](../requirements.md)). Bluetooth is left out of 1.0 wholly
(D-20261227-1045), NVIDIA graphics are not supported in 1.0
(D-20261227-1051).

## Trigger

- **A new generation**: the kernel, Mesa or linux-firmware supports a
  processor, graphics or Wi-Fi generation for the first time (a version
  item of their sources).
- **New firmware** for a supported family, or an advisory against one.
- **A kernel series**: the kernel's configuration is looked at again with
  each new series, for what can go (D-20261227-1240).
- **A date**: a family's or a host distribution's end.
- **A device of the lab** replaced or added.

## Roles

- **The owner** decides the scope: which families atomos supports and
  which it leaves out.
- **A lane** carries out a family's enabling, a kernel's cut or a
  firmware change as a brief.
- **QA** runs a claim on the test laptop, which carries a person's live
  session; a lane never starts anything there, and names in its report
  the claim to run.
- **The coordinator** turns a version or date item into a brief and keeps
  the order.

## Before

1. Read the scope decisions: D-20261227-1240 (normal laptops and PCs, the
   kernel's categories that leave), D-20261227-1045, D-20261227-1051,
   D-20261227-1338-2 (file systems), [decision
   0301](../decisions/0301-x86-64-v3-the-processor-baseline.md) (the processor level).
2. Read the family's firmware and microcode sources -- the recipes that
   take them ([sources.md](sources.md)) -- and the claims that prove the
   family.
3. For the host program: the distributions it is packaged for and the
   glibc floor among their newest releases (D-20261223-2358, roadmap
   M2.31).

## Steps

### A new generation

1. Take the kernel, Mesa or firmware release that brings it, as
   [sources.md](sources.md) says.
2. Enable it in the family's record (roadmap M24.15's families; the
   record is the block upkeepregister's) and in the kernel's
   configuration, if the cut left it out.
3. Prove it on a device of the lab: QA runs its claims through the
   hardware harness, `cargo xtask machine verify`, which keeps each record
   in the machine's trend file; the one system for testing, measuring and
   debugging on virtual machines and real hardware is the testbench's
   (D-20261227-1526-4).

### Firmware updates on machines

Machines receive no firmware update today. Firmware updates are built as
atomos's own part, with LVFS as their source, wholly automatic, secured
and stable, as a part of the fleet's management (D-20261227-1912-5): the
block firmwarerecord writes its record and its carriers.

### A kernel series

1. The new series' configuration is cut again: what supports no normal
   laptop or PC leaves (D-20261227-1240); the block kernelcut does it for
   the first.
2. A series is taken only within OpenZFS's ceiling (`limited_by` of the
   kernel's recipe; [sources.md](sources.md)).
3. The kernel's claims (the block kernelclaims, roadmap M24.16) prove it.

### A family retired

1. Only by a recorded decision, as [decision 0301](../decisions/0301-x86-64-v3-the-processor-baseline.md)
   set the processor level.
2. The release notes say it a release ahead; the family's record names its
   end.

### A host distribution

1. The host `atomos` is made for the newest release of Debian, Ubuntu LTS,
   Fedora and Arch (D-20261223-2358); a new release of one is a version
   item, the end of one a date item.
2. The glibc floor is raised only to the oldest of the newest releases.

## Checks after

- The family's claims on a device of the lab, run by QA, and the trend
  file's record of each.
- The kernel's claims in QEMU (the block kernelclaims) and on the test
  laptop.
- The host program's start on every promised host (the block hoststart).

## Automatic or a person's

Finding a new release of the kernel, Mesa or firmware is the watch's once
the block watchall reads their recipes; enabling a family, cutting a
kernel and retiring a family are a lane's, the scope the owner's; firmware
updates on machines will be automatic (D-20261227-1912-5).

## Undo

A kernel or a firmware package taken with an image falls back with its
A/B slot (decision 0067). A firmware update written into a device is
one-way: it is taken only with its recovery proven on that model.

## Records written

- the kernel's configuration and the firmware recipes;
- the family's record (the block upkeepregister);
- the claims and the trend files of the hardware harness;
- the release notes' line for a family enabled or retired.

## Signs of failure

- A device not driven after an update: the block updatedrivers will
  refuse an update whose kernel drops a driver a machine needs.
- A claim on the test laptop fails, or the harness's trend for a claim
  worsens.
- A new laptop of a supported family does not boot or lacks a function.

## Deadlines

- a firmware advisory: urgent, its two days, as every advisory;
- a series' end: a year ahead;
- a family retired: announced a release ahead.

## Examples

- **2026-12-27**: Bluetooth left out of 1.0 (D-20261227-1045) and NVIDIA
  graphics not supported in 1.0 (D-20261227-1051), the old graphics and
  framebuffer drivers and the parts for vehicles, industry and maker
  boards leaving the kernel (D-20261227-1240).
