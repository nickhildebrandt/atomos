# proprietary-left-out

**The project takes no microcode, non-free firmware or patent-pool codecs.**
· Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding),
the project's file.

## What it says

Every project states one consent for everything proprietary
([decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md),
Q-521): `proprietary: true` or `proprietary: false`, in its project file.
The project writes `false`, and the warning names what each machine goes
without, as the machine's configuration has it:

- **processor microcode**, on a real machine: Intel's and AMD's updates,
  which atomos would load early from the machine's UKI. Nearly every update
  fixes a published flaw of the processor — Spectre's and Downfall's kin —
  and without it the processor runs whatever revision its own firmware
  brought, however old;
- **the general firmware under a vendor's own terms**, on a real machine:
  a network card or storage controller whose firmware is not free stays
  dark. The files under a free licence are laid whatever the project
  writes ([roadmap M24.15](../planning/roadmap.md)): each file is
  proprietary by its own licence, as linux-firmware's `WHENCE` states it;
- **the firmware of each hardware category** the machine names, under a
  vendor's own terms, on a real machine (a `vm` target carries no firmware,
  Q-466): most wireless cards, the acceleration of current AMD and Intel
  graphics — an Intel GPU without its GuC is declared wedged — and Intel's
  audio processors do not start without it. NVIDIA's firmware is taken
  under neither consent (D-20261227-1051);
- **hardware video decoding through VA-API**, where the machine names a
  graphics category: Debian builds Mesa's and Intel's drivers for it with
  H.264, HEVC and VC-1 in them, so none is installed, and the graphics
  card decodes no video through it, AV1 and VP9 included —
  while Mesa's Vulkan drivers, which the category needs, still decode H.264
  and H.265 through Vulkan Video, which Debian builds into them, and Mesa's
  shared library, which OpenGL needs, carries the same decoders, which no
  interface reaches without the VA-API and VDPAU drivers. That last clause
  is the warning's own, word for word: what `false` cannot take out is
  said where it is acknowledged;
- **the desktop session's codecs under patent pools**, where the machine
  has a desktop session: GStreamer's bad, ugly and libav sets are not
  installed, so its apps play no H.264, HEVC or AAC and decode nothing
  through the graphics card — nor VP8, VP9 or AV1, whose decoders are
  FFmpeg's and the bad set's, libvpx's never played through; Vorbis, Opus,
  FLAC and Theora play
  ([decision 0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md)).
  libvpx's decoders, which Debian's good set carries, are ranked so that no
  player autoplugs them (R22.18); AV1 without the consent, through dav1d's
  GStreamer element and an atomos-built `va` plugin, is roadmap M22.146.

Going without the processor's security fixes and the firmware the hardware
needs is a risk the project accepts: every machine of the project that would
take any of it raises the warning until the project's `acknowledge` names it
with the reason. A machine that would take nothing proprietary anyway — a
virtual machine without a graphics category or a desktop session, whose
processor runs the microcode its host loads — raises nothing.

The build holds every image of the project to it, whatever asks for a
package — a module, or the machine's `packages` — and refuses, naming each
package, why, and what asks for it:

- **no package of Debian's `non-free` or `non-free-firmware`**, by the
  component of the index that named it;
- **no codec under a patent pool**, which Debian ships in `main`: no
  package built from FFmpeg, x264, x265, OpenH264, libde265, Kvazaar,
  FAAD2, VisualOn's AAC encoder, GStreamer's libav and "ugly" plugin sets,
  Intel's two VA-API drivers, Intel's oneVPL runtime or Chromium — which
  Debian builds with `proprietary_codecs`, H.264 and AAC in its own FFmpeg
  — and none of Mesa's VA-API and VDPAU drivers, by their own names
  (`atomos_config::proprietary`, the one list of them);
- **nothing of a provenance it cannot tell**: a package no index the build
  read names, which atomos did not build either.

It refuses before any step runs, of what the steps would install as the
resolver chooses it, and once more of what the finished image holds. A
kiosk's page is refused by `validate` already: it is shown in Chromium,
whose codecs are under patent pools. A kiosk of an application is not, on a
graphical display or on the console: the atomos compositor, which draws the
graphical one, links no codec.

## Why it is held

The microcode is a security fix like any other: a machine without it keeps
every processor flaw its vendor has fixed since its firmware was made.
The firmware is what makes current hardware work at all. Neither costs
anything on a machine that does not need it, which is why atomos takes them
only where the hardware is real and the project consents.

What is left out is somebody else's licence or patent: non-free firmware
under its vendor's terms, codecs under the patent pools' (whose licences for
commercial use are the project's to hold, under `true` as much). A project
may have a reason to accept none of it — a licence policy that admits free
software alone, a patent position — and that is a decision for the project,
said once and acknowledged.

What `false` does not change: NVIDIA cards are driven by nouveau either way
(Q-072); Mesa's Vulkan drivers, which a graphics category installs, are
built by Debian with Vulkan Video's H.264 and H.265 decoding in them, and
Mesa's shared library carries the same decoders — a residue only a build of
Mesa of atomos's own would remove (roadmap M3.77); and the free decoders of
royalty-free formats are nobody's consent, though under `false` none of
VP8, VP9 and AV1 has one that plays yet: libvpx is never played through
(R22.18), and dav1d's GStreamer element is M22.146's. A list of sources
is as complete as its last reading of the archive: a new package that
carries such a codec is refused once the list names it.

## What to do

Where the project can consent, write `proprietary: true`. Where it cannot,
acknowledge the warning in the project's file with the reason, and take the
acknowledgement out if the reason goes:

```yaml
proprietary: false
acknowledge:
  - warning: proprietary-left-out
    digest: <the digest its refusal says>
    because: the foundation's licence policy admits free software alone
```
