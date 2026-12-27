---
type: explanation
area: building
---

# What is not free in an image

Current hardware needs software atomos cannot ship as free software. A
processor runs microcode its vendor updates to fix its own flaws. A
wireless card, a graphics card or an audio processor starts only with
firmware its vendor publishes under terms of its own. And the common video
and audio formats, H.264, HEVC and AAC, are covered by patents that patent
pools license. Every atomos image carries what its hardware needs of these
parts, where its maker keeps it well. Nothing asks for them and nothing
switches them off: whoever builds an atomos image agrees to their terms.
This page names each part, its maker and its terms.

`atomos build` says so once, before it builds:

```text
note: an atomos image carries the proprietary parts its hardware needs -- processor microcode, firmware, codecs under patent pools -- and building one agrees to their terms: manual/src/concepts/what-is-not-free.md
```

`atomos validate` says for each machine what it carries, among the
decisions it prints, under `proprietary`.

## What an image carries

atomos takes what a machine's configuration says it needs, and nothing
else:

| Part | From | Where it goes |
| --- | --- | --- |
| Microcode of both processor vendors | Intel and AMD | Every real machine. atomos loads it early from the unified kernel image, before the kernel uses the processor. The image does not know which processor the machine has, and the other vendor's microcode does nothing. |
| The general firmware | The makers of network and storage cards, through linux-firmware | Every real machine: cards that need a blob to start. |
| A hardware category's firmware | The category's makers -- AMD's and Intel's graphics firmware (an Intel GPU's GuC among it), Intel's audio firmware (Sound Open Firmware), the wireless and Bluetooth firmware of Intel, Realtek, Qualcomm Atheros, MediaTek, Marvell, Broadcom and Texas Instruments | A machine whose `hardware` names the category. |
| Hardware video decoding through VA-API | Mesa's and Intel's VA-API drivers, which decode H.264, HEVC and VC-1 beside AV1 and VP9; Intel's media driver in the build with Intel's closed media kernels, which encode on older cards and process video | A machine with a graphics category; Intel's drivers where it is `intel_graphics`. |
| The desktop session's codecs | GStreamer's bad, ugly and libav sets, with FFmpeg's decoders of H.264, HEVC and AAC | A machine with a desktop session. |
| The browser's codecs | Chromium, built with H.264 and AAC | A machine with a desktop session, and a kiosk that shows a page. |
| Vulkan Video decoding | Mesa's Vulkan drivers, which decode H.264 and HEVC | A machine with a graphics category, while the base is Debian's. |

A virtual machine takes no microcode and no firmware at all, whatever
hardware category it names. The Linux kernel does not load microcode when it
runs under a hypervisor, because the host applies its own processor's
updates, and virtual hardware needs no firmware.

This has a limit: a card passed through to a virtual machine, a graphics
card or a wireless card, gets no firmware from atomos. Bringing such a card
up is yours to do; atomos builds the virtual machine as if all its hardware
were virtual.

## Their terms

- **Microcode.** Intel's and AMD's licences let anybody pass the
  microcode on in binary form, unmodified and with their notice, free of
  charge. Both forbid reverse engineering, decompiling and disassembling
  it.
- **Firmware.** Each file is under its maker's licence, which
  linux-firmware's `WHENCE` file names file by file. Most are licences of
  binary redistribution: the file may be passed on unmodified, with its
  notice, and not taken apart. atomos takes only firmware its maker allows
  to be passed on.
- **Intel's media kernels.** Compiled programs for the card's engines,
  shipped without their source in Intel's media driver and under the
  driver's own MIT licence, which lets anybody pass them on.
- **Codecs under patent pools.** The decoders and encoders are free
  software; the formats are not. Patents on H.264, HEVC, VC-1 and AAC are
  licensed by patent pools and by holders outside them, and whether a use
  of a device needs a patent licence depends on the country and the use.
  That judgement is the project's: atomos ships the codecs and no patent
  licence with them.

The firmware and the microcode come from their makers' official
releases: firmware from linux-firmware's tagged releases and SOF's,
microcode from Intel's release and linux-firmware's `amd-ucode/` (roadmap
M24.15). Until atomos builds its base itself, the video drivers and the
codecs come from Debian's archive, and each package's copyright file names
its licence.

## What is never in

- NVIDIA's own driver, and NVIDIA's graphics altogether: atomos 1.0
  supports no NVIDIA graphics card (D-20261227-1051).
- Anything whose maker does not allow it to be passed on.
- Proprietary code in atomos's own programs: what atomos's own source
  builds on is open source, whatever its image carries for the hardware.

## A licence a program asks to be accepted

atomos has no mechanism for accepting a licence, and never accepts one for
anybody. A program that wants its licence accepted reads the acceptance
from a setting of its own, a file or a variable, and the person writes
that setting like any other configuration. atomos neither checks it nor
writes it.

## Related

- [Debian underneath](debian-underneath.md)
- [Expectations and claims](expectations-and-claims.md)
- [Configuration](../reference/configuration.md)
