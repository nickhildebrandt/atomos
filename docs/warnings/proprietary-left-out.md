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
- **the general firmware**, on a real machine: a network card or storage
  controller that needs a blob to start stays dark;
- **the firmware of each hardware category** the machine names: most
  wireless cards, the acceleration of current AMD, Intel and NVIDIA
  graphics — an Intel GPU without its GuC is declared wedged — and Intel's
  audio processors do not start without it;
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
  through the graphics card — nor VP8 or VP9, whose decoders are FFmpeg's,
  libvpx's never played through; AV1 plays through atomos's own decoder
  over dav1d once the players decode through atomos's own graph, and not
  before; Vorbis, Opus, FLAC and Theora play
  ([decision 0220](../decisions/0220-the-media-stack-is-a-module-of-its-own.md),
  [decision 0272](../decisions/0272-playback-stays-with-gstreamer-in-an-explicit-graph.md)).
  libvpx's decoders, which Debian's good set carries, are ranked so that no
  player autoplugs them (R22.18). The AV1 decoder needs nothing of the bad
  set: it is atomos's own element, linked into the program that decodes
  with dav1d's library (roadmap M22.85), and the graph that makes it is
  roadmap M22.171; until then GTK's media backend, which autoplugs, finds
  no AV1 decoder. Nothing more is built for a project without the consent
  (decision 0272, point 6): the graphics card decodes no AV1 there.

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
Mesa of atomos's own would remove, and none is built for a project without
the consent alone (decision 0272, point 6; roadmap M3.77), so the residue
is kept and said; and the free decoders of royalty-free formats are
nobody's consent, though under `false` neither VP8 nor VP9 has one that
plays: libvpx is never played through (R22.18). AV1 plays there through
atomos's own decoder over dav1d once the players' graph makes it (roadmap
M22.171). A list of sources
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
