# 0015 — Five coarse driver categories, and the Debian standard underneath

**Date:** 2026-09-27 · **Status:** superseded in part; accepted;
revised the same day by the owner's answers to Q-064, Q-065 and Q-066 — see
the end; what reaches an image from `non-free` and `non-free-firmware`
amended by [0118](0118-one-consent-for-everything-proprietary.md); the
sound server moved to the `media` module by
[0220](0220-the-media-stack-is-a-module-of-its-own.md) ·
**Amended by:** [0118](0118-one-consent-for-everything-proprietary.md);
[0406](0406-bluetooth-leaves-atomos-1-0.md) (2026-12-27: the category `bluetooth` gone with Bluetooth);
[0220](0220-the-media-stack-is-a-module-of-its-own.md);
[0300](0300-the-exit-from-debian.md) (2026-12-24, transitionrecords: the
kernel and firmware atomos's from stage B2);
[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (2026-12-27, D-20261227-1051: no NVIDIA category, nouveau
refused) ·
**Superseded in part by:** Q-466 (2026-12-16: drivers and firmware derived
from the configuration)

> **Amended 2026-12-27** by [decision 0406](0406-bluetooth-leaves-atomos-1-0.md)
> (the owner, D-20261227-1045): the sixth category, `bluetooth`, which
> 0226 added, is gone with Bluetooth; a configuration that names it is
> refused at the word.


> **Superseded in part 2026-12-16** (Q-466; marked 2026-12-20,
> reconciliation R-53): **firmware and drivers are derived from what the
> configuration contains, never opted into by category.** The owner,
> voice 2026-12-16: every real machine carries all network and storage
> firmware; a desktop session adds all audio and all open graphics; a
> joined wireless network or a desktop session adds all Wi-Fi firmware and
> drivers; a `vm` target carries none; `drivers:` only narrows a derived
> category to named families, or adds. The five categories below, opt-in,
> are so superseded (the coordinator's reconciliation of 2026-12-16, B4:
> "drivers derived, superseding 0015 and Q-096"); Debian as the source and
> what follows from the hardware being unknown at build stand.
>
> **Amended 2026-12-21 ([decision 0226](0226-bluetooth-pairs-only-at-the-person-s-word.md)):**
> a sixth category, `bluetooth`, named as `audio` is and not derived from
> a desktop session: one rule for every hardware category (the
> coordinator, 2026-12-21; M3.51 as amended).

> **Amended 2026-12-24** (transitionrecords; [decision
> 0300](0300-the-exit-from-debian.md) points 2 and 7, the owner, voice,
> 2026-12-23 02:06 and 04:13). That Debian is the source holds only until
> stage B2 of roadmap M24: the kernel is atomos's own build of kernel.org's
> newest longterm series compatible with ZFS (M24.13), and firmware and
> microcode are atomos's selections from linux-firmware's tags and Intel's
> and AMD's microcode releases, each file under the consent of
> [0118](0118-one-consent-for-everything-proprietary.md) as amended
> (M24.15). Q-466's derivation from the configuration, and what follows
> from the hardware being unknown at build, stand. Until stage B2 the
> images carry Debian's kernel and firmware packages as written below.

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
three kernel drivers and three firmware packages, with one Mesa stack above all
of them. One category each for audio and wireless because there
the vendor is not the question: it is whether the machine has the device at all,
and the firmware for every chipset Debian can distribute is a handful of
packages.

Each category **installs** what the hardware needs, and a graphics category is
**the video path without a display server**: firmware, Mesa, Vulkan, both video
acceleration interfaces, and nothing that pulls in the X server.
**Amended 2026-12-24** (block firmwarefamilies, roadmap M3.255; Q-301,
amended 2026-12-20: Wayland only, no X11 in 1.0): one video acceleration
interface, VA-API -- VDPAU makes its devices from an X display alone -- and
OpenGL through EGL, without GLX: a category names nothing whose only use is
the X protocol.

Three things this decides:

- **NVIDIA means nouveau, and only nouveau** (Q-072). NVIDIA's own driver is
  neither built nor offered: Debian builds it with DKMS on the machine, and the
  signing key and per-machine firmware enrolment it would need are not worth it.
- **Everything central comes from official Debian**, with all four components
  active on every target — which is what makes `non-free-firmware` available
  without a decision per configuration. (Amended by
  [0118](0118-one-consent-for-everything-proprietary.md): all four are still
  read, and whether any of it reaches the images is the project's one consent,
  `proprietary`; without it a category brings its free parts alone.)
- **The kernel is Debian's**, with every module it ships. No category removes
  one and nothing runs `depmod` (§12c). **Amended 2026-12-20** (the owner):
  every module but the ones every image blocks, which are not shipped; the
  kernel's own `depmod` lists what stayed (Q-064 amended, Q-519).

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
  real package index — `apt-cache show` — and Debian's own dependency graph is
  asked whether any of them pulls in the X server. A typo in a package list is
  otherwise a build that fails after it has downloaded a base image and
  installed half a system; a Mesa package that started depending on the X
  server would otherwise be shipped.
- **Tests without a network**, for what each category asks for and what it
  deliberately does not: no Xorg driver, no other vendor's firmware, and nothing
  at all when the block is absent.
- **Expectations** the running machine answers: dpkg believes the driver is
  installed, and the sound server starts for whoever logs in. (Amended by
  [0220](0220-the-media-stack-is-a-module-of-its-own.md): the sound server
  is the `media` module's, which a desktop session brings too, and its
  claim `media:sound/starts_for_a_person`; the `audio` category keeps
  ALSA's routing, its tools and the firmware.)

What is deliberately *not* claimed is that any of the hardware works: the test
machine is a virtual one with no graphics card, no sound card and no wireless
card in it, and a claim that fails on every run for the right reason is a claim
nobody reads.

## Consequences

A server image is unchanged — it names no category, so it carries no graphics
stack. A workstation image says one word per device class.

## Revised by the owner, the same day

Three answers changed what the first version of this decision said, and the text
above is the revised one:

- **The module lock is gone (Q-064).** The first version wrote each graphics
  category's kernel module into `modules-load.d`, because `systemd-sysctl.service`
  applied `kernel.modules_disabled=1` after `systemd-modules-load.service` and
  nothing ordered udev against either — a driver udev had not loaded yet was one
  that never would be. The owner gave the lock up so that hot-plug works (§12),
  and with it the list: an early-load list now would only load `i915` on a
  machine with an AMD card.
- **No binding to the X server (Q-066).** The first version installed the Xorg
  video drivers, which depend on the X server itself. They are gone; the display
  server is the operator's decision (§12c).
- **The proprietary NVIDIA driver is no longer forbidden (Q-065) — and not
  offered either (Q-072).** The claim that failed if `nvidia-driver` was in the
  image is gone; the owner then decided against building it as a choice.

And one change from the stable-only decision (§12c): the first version chose
firmware package names per Debian release, because trixie split
`firmware-nonfree` per device. With Debian stable the only release, that table is
gone too.

## Amended 2026-12-27: no NVIDIA category

[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (the owner, D-20261227-1051): atomos 1.0 supports no NVIDIA
graphics. The category `nvidia_graphics` goes and is refused at its word;
nouveau is no longer the driver of an NVIDIA card but a module the kernel
refuses, with nova's. The graphics categories are `intel_graphics` and
`amd_graphics`.
