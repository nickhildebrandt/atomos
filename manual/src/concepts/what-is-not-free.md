---
type: explanation
area: building
---

# What is not free: one consent

Current hardware needs software atomos cannot ship as free software. A
processor runs microcode its vendor updates to fix its own flaws. A
wireless card, a graphics card or an audio processor starts only with
firmware its vendor publishes under terms of its own. And the common video
and audio formats, H.264, HEVC and AAC, are covered by patents that patent
pools license. Every atomos project says once whether its images take
these. This page explains what the consent covers, what each answer does,
and why it is one consent and not three.

## The consent

The project file says it in one line, `proprietary`, here as `atomos init`
writes it, with the explanation it writes before it:

```yaml
{{#include ../../listings/proprietary/taken/atomos.project.yaml}}
```

A machine of that project names its hardware, and the consent takes each
category's firmware:

```yaml
{{#include ../../listings/proprietary/taken/desk.atomos.yaml}}
```

The line has no default. A project without it does not validate, and the
refusal shows the line to copy. `atomos init` asks the question when it
makes a project, explains both answers and writes the line. Run without a
person at the terminal, `atomos init --yes` needs the answer as
`--proprietary true` or `--proprietary false`, because nobody consents for
somebody else.

`proprietary` is a choice of the project, not of a machine. Whether a
project accepts somebody else's licences and patents is a decision of the
organisation, and atomos writes it in one place. `true` is the recommended
answer, because it fixes the processor's published flaws and lets the
hardware start.

## What `true` takes

atomos takes what a machine's configuration says it needs, and nothing
else:

| Part | Where it goes |
| --- | --- |
| Microcode of both processor vendors | Every real machine. atomos loads it early from the unified kernel image, before the kernel uses the processor. The image does not know which processor the machine has, and the other vendor's microcode does nothing. |
| The general firmware | Every real machine: network and storage cards that need a blob to start. |
| A hardware category's firmware | A machine whose `hardware` names the category: graphics, audio or wireless. |
| Hardware video decoding through VA-API | A machine with a graphics category. Debian builds Mesa's and Intel's drivers for it with H.264, HEVC and VC-1 in them. |

A virtual machine takes no microcode and no firmware at all, whatever
hardware category it names. The Linux kernel does not load microcode when it
runs under a hypervisor, because the host applies its own processor's
updates, and virtual hardware needs no firmware.

This has a limit: a card passed through to a virtual machine, a graphics
card or a wireless card, gets no firmware from atomos. Bringing such a card
up is yours to do; atomos builds the virtual machine as if all its hardware
were virtual.

NVIDIA's own driver is none of this, whatever the answer: atomos drives
NVIDIA cards with the free nouveau driver.

## What `false` costs

With `false`, atomos takes the microcode, the firmware under a vendor's
own terms and the video drivers out, and says what each machine goes
without in the warning `proprietary-left-out`. The firmware files under a
free licence stay: atomos lays them whatever the answer.

- no microcode security fixes, so the processor keeps every flaw its
  vendor fixed since the machine's own firmware was made;
- no firmware whose licence is not free, so most wireless cards, the
  acceleration of current graphics cards and Intel's audio processors do
  not start;
- no video decoded through VA-API. Debian builds these drivers
  with H.264, HEVC and VC-1 in them and cannot split them, so AV1 and VP9
  go with them.

The warning is a build error until the project acknowledges it with a
reason in its own file:

```yaml
{{#include ../../listings/proprietary/left-out/atomos.project.yaml}}
```

atomos then holds every image of the project to the answer, whatever asks
for a package, a module or the machine's own `packages`. The build refuses:

- any package of Debian's `non-free` or `non-free-firmware` components;
- any package of a codec under a patent pool. Debian ships these in `main`,
  so atomos names them in a list of its own, which holds FFmpeg, x264, x265, OpenH264,
  libde265, Kvazaar, FAAD2, VisualOn's AAC encoder, GStreamer's libav and
  "ugly" plugin sets, Intel's two VA-API drivers and its oneVPL runtime,
  Chromium, and Mesa's VA-API and VDPAU drivers;
- any package whose origin it cannot tell.

It refuses before the first step runs, naming each package, why, and what
asks for it, and checks the finished image once more. A kiosk's page is
refused by `atomos validate` already: Debian builds Chromium, which shows
it, with H.264 and AAC. A kiosk that runs a program is not refused, on a
graphical display or on the console: the atomos compositor, which draws the
graphical one, links no codec.

## What `false` cannot take out

A graphics card has one set of free drivers, Mesa's, and Debian builds no
Mesa without codecs under patent pools. Under `false`, a machine with a
graphics category keeps two things, and the warning says both:

- Mesa's Vulkan drivers decode H.264 and H.265 through Vulkan Video;
- Mesa's shared library, which OpenGL needs, carries the same decoders.
  No interface reaches them without the VA-API and VDPAU drivers, which
  `false` leaves out.

Only a build of Mesa of atomos's own would remove them. The free decoders
of royalty-free formats, such as AV1's and VP9's, are nobody's consent.

## Why one consent

Microcode, firmware and codecs have one thing in common: each is somebody
else's licence or patent that the project accepts so that its hardware
works and its processors stay patched. A project that cannot accept one of
them usually cannot accept the others either. One line is easier to read
and to audit than three.

The licences of the patent pools are the project's to hold under `true` as
well: atomos ships Debian's decoders, and whether a commercial use needs a
patent licence depends on the country and the use.

## A licence a program asks to be accepted

`proprietary` is the one consent atomos asks for, and it covers only what
atomos itself takes from Debian. atomos has no mechanism for accepting any
other licence and never accepts one for anybody. A program that wants its
licence accepted reads the acceptance from a setting of its own, a file or
a variable, and the person writes that setting like any other
configuration. atomos neither checks it nor writes it.

## Related

- [Debian underneath](debian-underneath.md)
- [Expectations and claims](expectations-and-claims.md)
- [Warnings](../reference/warnings.md)
- [Configuration](../reference/configuration.md)
