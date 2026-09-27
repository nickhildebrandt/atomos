# 0015 — Five coarse driver categories, and the Debian standard underneath

**Date:** 2026-09-27
**Status:** accepted

## Context

An appliance is built on one machine and runs on another, and the second one has
hardware in it that the first one has never seen. A configuration file cannot
name a chipset — whoever writes it does not have the machine in front of them —
and a build cannot look, because there is nothing to look at.

Two things followed from that in v1 and both were wrong. Asking for a list of
kernel modules made the file a hardware inventory nobody could keep current, and
installing everything made every image carry a Mesa stack and a firmware archive
so that one machine in ten could use them.

The owner settled the philosophy for this rewrite (§12c): **remove nothing from
the Debian standard, take the minimal standard, and only add** — either what the
operator asked for or what is needed anyway. Everything opt-in.

## Decision

A `drivers` block naming **coarse categories**, deliberately five:

| Category | What it means |
| --- | --- |
| `amd_graphics` | There is an AMD or ATI card in this machine |
| `intel_graphics` | Intel integrated graphics |
| `nvidia_graphics` | An NVIDIA card, through **nouveau** |
| `audio` | There is a sound card |
| `wifi` | There is a wireless card |

Three graphics vendors because that is how the free drivers are organised —
three kernel drivers, three firmware packages, three Xorg drivers, and one Mesa
stack above all of them. One category each for audio and wireless because there
the vendor is not the question: it is whether the machine has the device at all,
and the firmware for every chipset Debian can distribute is a handful of
packages.

Each category **installs and configures**: the packages, and the kernel modules
written where the boot will load them.

Three things this decides and does not offer:

- **NVIDIA means nouveau.** The proprietary driver is not installed, and no
  field could ask for it.
- **Everything comes from official Debian**, with all four components active on
  every target — which is what makes `non-free-firmware` available without a
  decision per configuration.
- **The kernel is Debian's**, with every module it ships. No category removes
  one and nothing runs `depmod` (§12c).

## Alternatives

**A list of packages.** The operator can already write one: `packages`. What a
category adds over it is the part somebody asking for "AMD graphics" would not
think of — the Vulkan drivers, the two video-acceleration interfaces, the
firmware without which the card does not initialise, and the two ALSA
configuration packages that are *recommends* and therefore absent.

**A list of kernel modules.** That is the v1 mistake: it is the same inventory
problem one level lower, and it would let a configuration name a module the
kernel does not have.

**Detection on the target.** A first-boot script that looks at the PCI bus and
installs what it finds needs a network, a package index and an unlocked machine,
and produces a system whose contents nobody can predict from its configuration.
The whole model is that the image is finished when the build ends.

## What checks it

Three levels, and the first is the one that would otherwise rot:

- **An oracle** (§7): every package name a category can produce is asked of a
  real package index — `apt-cache show`, on the build machine's own release, so
  a machine on bookworm checks the pre-split firmware names and one on trixie
  the split ones. A typo in a package list is otherwise a build that fails after
  it has downloaded a base image and installed half a system.
- **Tests without a network**, for what each category asks for and what it
  deliberately does not: no `xserver-xorg-video-intel`, no other vendor's
  firmware, and nothing at all when the block is absent.
- **Expectations** the running machine answers: dpkg believes the driver is
  installed, the kernel module is written where `systemd-modules-load.service`
  reads it, the sound server starts for whoever logs in, and no proprietary
  NVIDIA driver is in the image.

What is deliberately *not* claimed is that any of the hardware works: the test
machine is a virtual one with no graphics card, no sound card and no wireless
card in it, and a claim that fails on every run for the right reason is a claim
nobody reads.

## Consequences

A server image is unchanged — it names no category, so it carries no graphics
stack. A workstation image says one word per device class.

Two things become visible that were not:

**The firmware split.** Debian split `firmware-nonfree` into per-device packages
in trixie, so `firmware-intel-graphics`, `firmware-nvidia-graphics` and
`firmware-mediatek` do not exist on bookworm, where the same files are inside
`firmware-misc-nonfree`. The name is chosen from the release **in the image**,
read where the package module reads it, so the two cannot disagree.

**The module lock.** §12 sets `kernel.modules_disabled=1`, and
`systemd-sysctl.service` is ordered `After=systemd-modules-load.service` while
nothing orders udev against either. So a module named in `modules-load.d` is
loaded before the lock by construction, and one udev would have found may lose
the race. That is why the graphics modules are written down — and why what to do
about a sound card, a wireless card or anything hot-plugged is
[Q-064](../QUESTIONS.md) rather than a longer list here.
