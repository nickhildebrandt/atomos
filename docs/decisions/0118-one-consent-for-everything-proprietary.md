# 0118 -- One consent for everything proprietary

**Date:** 2026-12-20 · **Status:** superseded in part 2026-12-29 by
the owner (D-20261229-1147-10): the consent, its field, its warning,
`init`'s question and the guard are gone, every image carries the
proprietary parts its hardware needs; still in force: what each part is
and on which machine it is taken, a virtual machine's microcode, NVIDIA
out (Q-072), and the note on a licence a program asks to be accepted;
accepted before that: the consent, what it covers, `false` as an
acknowledged weakening, `init` asking, by the owner's decision of
2026-12-18 (Q-521) · **Amends:** Q-068 (microcode and firmware on every
image unasked), [0015](0015-coarse-driver-categories.md) ("all four
components active on every target, without a decision per
configuration") · **Paragraphs:** §6a, §11b, §12c · [the
page](../../manual/src/concepts/what-is-not-free.md) · **Amended by:**
[0300](0300-the-exit-from-debian.md) (2026-12-23: the consent guards
firmware, microcode and patent-pool codecs by a licence per recipe and file,
not by Debian's components),
[0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
(2026-12-26: FFmpeg named by its patent-pool codecs, in a build of their
own; GStreamer's sets leave) · **Superseded in part by:** the owner,
2026-12-29 (roadmap M3.356)

> **Superseded in part 2026-12-29** by the owner (D-20261229-1147-10;
> roadmap M3.356, block closedparts): "Closed parts for hardware support --
> Intel, AMD, codecs, microcode -- are always used where well maintained
> and sensible. No switch, no question; building an atomos image agrees to
> them; documented transparently."
> 1. **No consent.** The field `proprietary` is gone from the project file
>    and refused as a removed key, naming the page; the warning
>    `proprietary-left-out` is raised no more, and an acknowledgement of it
>    is refused as one of a warning atomos no longer raises; `atomos init`
>    asks nothing about it and `--proprietary` is gone.
> 2. **Every image carries what its hardware needs**, by the table below,
>    which stands: a real machine the microcode of both vendors and the
>    general firmware, a hardware category its firmware and its VA-API
>    video decoding, a desktop its patent-pool codecs. A virtual machine
>    still takes no microcode and no general firmware: the reason is the
>    kernel's, not the consent's.
> 3. **No guard.** Nothing refuses a package by its component, a named
>    list or its provenance; the paragraphs on `false`, the guard, the
>    graphical kiosk and the residue below are history. The archive index
>    no longer records a package's component.
> 4. **Said once, on every build.** [What is not free in an
>    image](../../manual/src/concepts/what-is-not-free.md) names each
>    proprietary part, its maker and its terms, and that building an image
>    agrees to them; `atomos build` says so in one line naming that page,
>    and `validate`'s decisions say what each machine carries.
> 5. **Bounds the decision does not lift:** only what its maker allows to
>    be passed on is carried (a part whose licence forbids redistribution
>    stays out, and the page names it); NVIDIA's own driver stays out
>    (Q-072); atomos's own code stays under its licence boundary
>    (CONTRIBUTING). What the patent pools ask of a distributor is stated
>    on the page and decided by nobody here.
> 6. **Consequences for 0300 and 0399:** 0300's points 2 and 4 of the
>    2026-12-23 amendment lose their condition -- the patent-pool build
>    options of atomos's recipes are on in every build that carries them --
>    and 0399's `_pool` build of FFmpeg, laid only under the consent, has no
>    reason of its own left (noted there).

> **Amended 2026-12-23** by [decision 0300](0300-the-exit-from-debian.md)
> (the owner, voice, 02:06, 02:29). The consent `proprietary`, its warning
> `proprietary-left-out` and `init`'s question stand. What it guards is
> redefined, since no Debian component remains once the base is built
> (stages B2 to B5 of roadmap M24):
> 1. **Firmware and microcode** are atomos's selections per family from
>    linux-firmware's tagged releases and from Intel's and AMD's microcode
>    releases (M24.15); each file is proprietary by its licence, not by
>    Debian's `non-free-firmware`.
> 2. **Codecs under patent pools** are build options of atomos's own
>    recipes -- FFmpeg, GStreamer's sets, Mesa's video drivers, Chromium --
>    built in only under `proprietary: true` (M24.17, M24.21, M24.23,
>    M24.24). "Debian's drivers cannot be had without them" is withdrawn:
>    `false` no longer costs the hardware decoding of royalty-free formats,
>    and the Mesa residue (M3.77) closes.
> 3. **Provenance:** a component that no recipe of the base line made and
>    that no finished binary named by 0300 (point 2) is, is refused.
> 4. The guard by the archive index's component (Q-521) is replaced by the
>    licence field of each recipe and each firmware file (M24.21);
>    "everything comes from official Debian" reads "everything comes from
>    the official releases atomos builds, or the finished binaries 0300
>    names".

> **Amended 2026-12-29** (chromiumbuild; the owner, typed, 2026-12-24
> 01:47, D-20261224-0147): "There is only one build. Chromium with H.264
> and AAC counts as proprietary, and for that there is only the one switch
> for what is proprietary. Whoever does not agree gets no Chromium, and
> atomos must then report an error." Chromium is built once, by atomos's
> recipe (M24.24), with `proprietary_codecs=true` and FFmpeg's `Chrome`
> branding, no Widevine; no second variant in build, key or test. Its
> source stays on the named list of patent-pool sources as `chromium`
> (`atomos_config::proprietary::PATENT_POOL_SOURCES`), whoever builds it.
> A kiosk's page without `proprietary: true` is refused by `validate`,
> naming the switch (`atomos_config`'s kiosk coherence); the desktop,
> which carries the browser in every image, is refused the same way when
> its image takes the recipe's browser in Debian's place (M24.24's image
> switch), so that nothing is left out silently.

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place; Q-650 answered for FFmpeg by the
> coordinator's derivation, 23:11). The named list says codecs, not
> projects. "FFmpeg" on it, and on the 0300 amendment's point 2, means
> FFmpeg's patent-pool codecs -- H.264, HEVC and AAC, their decoders,
> parsers, VA-API acceleration and encoders -- which only the `_pool`
> build carries (`libav*_pool`, with its worker `atomos-media-host-pool`),
> laid only under `proprietary: true`. The royalty-free build (`libav*`,
> with `atomos-media-host`: VP8, VP9, AV1, Theora, Opus, Vorbis, FLAC, MP3,
> ALAC, PCM) carries none of them, is in every image with atomos Media and
> is not on the list. Without the consent those formats are refused by
> name. GStreamer's libav, "ugly" and "bad" sets leave the image with
> GStreamer (the brief gstreamerexit), and with them the paragraph on the
> "bad" set below.

## Context

Until now an image took what is not free without anybody being asked. The
`kernel` module installed Intel's and AMD's microcode on every image and
Debian's general firmware on every real machine (Q-068); a hardware
category of [decision 0015](0015-coarse-driver-categories.md) installed its
vendor's firmware and the video acceleration Debian builds with H.264,
HEVC and VC-1 in it. None of it was written anywhere a person decided.

Each part is somebody else's licence or patent: microcode and firmware
under their vendors' redistribution terms (Debian's `non-free-firmware`),
codecs under the patent pools' (MPEG LA's and Access Advance's successors;
the free decoders Debian ships in `main` do not license the patents). A
project may have a reason to accept none of it -- a licence policy that
admits free software alone, a patent position -- and a reason that
deserves to be written once. The desktop's research proposed a project
choice for the codecs alone (`codecs: all | royalty_free`, DQ-2).

The owner decided on 2026-12-18 (Q-521): one consent for everything
proprietary, stated by every project, `true` or `false`; `validate`
refuses it missing, `atomos init` asks and explains; `false` is an
acknowledged weakening with a concrete warning. NVIDIA's own driver stays
out either way (Q-072).

## Decision

### The field

```yaml
proprietary: true  # microcode, non-free firmware, patent-pool codecs; false: proprietary-left-out
```

- **`proprietary`, a yes or no of the project file.** The owner's word, and
  the property the project has: whether what it builds takes what is
  proprietary. Not `non_free`: Debian's word for a component, which
  patent-encumbered codecs -- free software in `main` -- are not in. Not
  `codecs` or `firmware`: each names one part of three. Not `third_party`
  (Ubuntu's installer): everything comes from official Debian. Not
  `allow_unfree` (NixOS): the rulebook's yes or no names the property, never
  `allow_`. A yes or no rather than an enumeration: the answers are with
  and without one thing, and the owner ruled out a third (rules.md, "Yes,
  no, or one of several").
- **A choice, of the project** (decision 0100's classes): two competent
  operators knowing the same facts answer it differently by their licence
  policy and patent position, and it is the project's licence decision, not
  a machine's -- one home, the project file, and refused in a machine's
  (P1).
- **Applies always**: every project writes it, whatever its machines are.
- **Recommended: `true`** (D2, rung 2): best everywhere -- the vendors'
  security fixes, hardware that starts -- and inconvenient only for a
  project whose policy forbids it, which writes `false` and acknowledges
  it. A recommended value raises no warning (D6), so `true` raises none.
- **YAML 1.2's yes and no.** The project's reader now reads with
  `strict_booleans`: `yes`, `on` and `y` are refused as the rulebook has
  always said, where YAML 1.1's reading took `proprietary: yes` for a
  consent. Everything read with the configuration's reader reads by the
  same rules: the variables block, a command's structured output a
  template renders -- which would otherwise turn a printed `yes` into
  `true` -- and the editor's check of what a value means. Amended by
  [decision 0126](0126-atomos-yaml.md): atomos's own reader reads every
  file so by itself, `strict_booleans` gone with `serde-saphyr`; and where
  a value of any kind goes -- a variable, a command's structured output --
  a plain `yes` is refused rather than read as text (Q-525).

### What it takes, by what atomos knows of the hardware

What the consent takes follows from the configuration alone (Q-465,
Q-466), in one place, `atomos_config::proprietary`:

| | Real machine | Virtual machine |
| --- | --- | --- |
| Microcode, both vendors, loaded early from the UKI | taken | never |
| The general firmware (`firmware-linux-nonfree`, `firmware-misc-nonfree`) | taken | never |
| A hardware category's firmware | taken | taken where the category is written |
| Hardware video decoding, VA-API (VDPAU until 2026-12-24, below), of a graphics category | taken | taken where the category is written |

- **Both vendors' microcode**, as before: the processor is not known when
  the image is built, and the other vendor's is inert.
- **None on a virtual machine.** The kernel does not load microcode under
  a hypervisor: `check_loader_disabled_bsp()` keeps the early loader off
  where CPUID leaf 1 sets ECX bit 31 (Linux 6.12,
  `arch/x86/kernel/cpu/microcode/core.c`); the host applies its
  processor's. Q-068 put the microcode on every image, a virtual machine's
  included, where it was 22 MB of the UKI nothing read -- and
  [what every image has](../build/what-every-image-has.md) already said
  "not on a virtual machine's image".
- **A category's firmware and video decoding** stay with the category
  (0015), and each category's free parts -- Mesa, PipeWire, the
  supplicant, the regulatory database -- are installed either way.
  **Amended 2026-12-24** (block firmwarefamilies, roadmap M3.255;
  archreview-r20 G-3): a graphics category's video decoding is VA-API's
  alone. VDPAU's one device constructor, `vdp_device_create_x11`, takes an
  X display, and atomos runs Wayland alone (Q-301, amended 2026-12-20), so
  no category takes `mesa-vdpau-drivers` or `vdpauinfo` under either
  answer, and `false` costs VA-API's decoding only; under `false` the guard
  still refuses Mesa's VDPAU drivers by their name, whatever asks for them.
- **The firmware families** are Debian's per-vendor packages chosen by the
  category; the general firmware stays Debian's metapackage until M3.51
  derives the families from the configuration (Q-466).
  **Amended 2026-12-24** (block firmwarefamilies; debianexit item 6, the
  owner 2026-12-23): the families are derived by M24.15, from
  linux-firmware's own records, not by M3.51; M24.15's row lands with the
  debianexit blocks.

### `false`

- **A warning, `proprietary-left-out`**, of the security category, raised
  at the project's line for every machine that would take any of it, each
  part said with what it costs there: no microcode security fixes, a card
  that needs a blob stays dark, most wireless cards and current graphics
  cards' acceleration missing, no video decoded through VA-API (or VDPAU
  until 2026-12-24, above) -- AV1 and VP9 with H.264 and HEVC, since
  Debian's drivers cannot be had
  without them -- and, in the same sentence, what stays: Mesa's Vulkan
  drivers decode H.264 and H.265 through Vulkan Video, and Mesa's shared
  library carries the same decoders, which nothing reaches without the
  VA-API and VDPAU drivers. Required, never weighed away: a build error
  until the project's `acknowledge` names it with a reason, as
  `threat-feed-left-out` is. A machine that would take nothing -- a
  virtual machine without a hardware category -- raises nothing.
- **A guard on everything the consent covers**, whatever asks for a
  package -- a module, or the machine's own `packages` -- with one rule:
  - **Debian's components**, `non-free` and `non-free-firmware`, by the
    component of the index that named the package: what the archive says
    it is in. Not by the directory of its pool, which dak leaves where it
    was when an override moves a package to another component. `contrib`
    is free software that works with what is not; its non-free
    dependencies are refused by their own component.
  - **Codecs under patent pools**, which Debian ships in `main` and no
    component marks: a named list of source packages whose every package
    carries one -- FFmpeg, x264, x265, OpenH264, libde265, Kvazaar, FAAD2,
    VisualOn's AAC encoder, GStreamer's libav and "ugly" sets, Intel's
    two VA-API drivers and its oneVPL runtime, Chromium (built by Debian
    with `proprietary_codecs`) -- and, of Mesa, which builds what is free
    beside them, the VA-API and VDPAU drivers by their own names
    (`atomos_config::proprietary`). GStreamer's "bad" set is not on it:
    its own code parses these formats and decodes through the VA-API
    drivers, which the list refuses, and the decoders it links -- x265,
    OpenH264, FAAD2, libde265, VisualOn's -- are refused by their sources.
  - **Provenance it cannot tell**: a package no index the build read
    names, and which atomos did not build, is refused rather than taken
    for free.

  The rule holds twice: before any step runs, of what each step would
  install as the resolver chooses it -- named with the step and the
  packages that need it, so that a refusal costs no build -- and once more
  of what the finished image holds, which is what ships. The list is as
  complete as its last reading of the archive; an oracle holds every
  package a module takes only with the codecs to it.
- **A graphical kiosk, refused at `validate`**: Weston, which draws every
  graphical kiosk, needs FFmpeg -- Debian links its library with
  `libneatvnc0`, its VNC backend's, which links `libavcodec` -- and a page
  is shown in Chromium; both are on the list, so the build would refuse
  either, and `validate` says so at the kiosk. An application on
  `display: text` is unaffected. An oracle holds both to Debian's records.
  **Amended 2026-12-22** (block desktopkiosk, roadmap M22.15): Weston left
  every image; the atomos compositor draws a graphical kiosk and links no
  codec -- the oracle reads Debian's records of the compositor's runtime and
  finds no package of a patent pool in it -- so only a page is refused under
  `false`; an application, graphical or on the console, is not.
- **A residue, said:** Debian builds Mesa's Vulkan drivers with Vulkan
  Video's H.264 and H.265 decoding in them, and Mesa's shared library,
  which OpenGL needs, carries the gallium decoders that the VA-API and
  VDPAU drivers reach. A graphics category needs both, so only a build of
  Mesa of atomos's own would take them out (roadmap M3.77). The warning,
  the decision `validate` prints and `atomos init`'s explanation all say
  so in so many words.

### One place decides each part

`atomos_config::proprietary::parts` says, for a machine, whether its image
takes the microcode and the general firmware, each category's firmware,
and the codecs; the `kernel` and `drivers` modules install by it and the
claims and decisions are made of it. A part is an input of the step that
installs it, so that one answer is never served the other's result.

### `atomos init`

`init` asks before it writes anything, explaining what each answer takes
and costs, and writes the answer with its comment. `--proprietary true` or
`--proprietary false` answers it in advance; under `--yes` nobody is
there to ask and nobody consents for anybody, so `init --yes` without
`--proprietary` is refused. The other choices `init` writes as atomos
recommends them; this one is the person's alone. An answer that is neither
word is refused, as every question `init` asks refuses one (`confirm`'s):
one behaviour for all of them, and a script that pipes the wrong word
fails rather than waits for a person who is not there.

### What is decided and claimed

`validate` prints what the consent takes on each machine among its
decisions, with the consent's line. The claims of the microcode packages
and the general firmware are made where they are taken, said at the
project's consent; the revision the processor runs is claimed on every
machine, whoever applied it. A graphics category's claim names its
firmware under consent -- an Intel GPU's GuC, without which it is wedged
-- and, without, what it still has: Mesa's drivers.

## Alternatives

- **Codecs left to Debian's sections**: no section, tag or component
  marks a codec under a patent pool -- FFmpeg is `libs`, x264 `video` --
  so only a list names them. A list of binary packages instead of sources
  would miss every soname bump (`libavcodec61`, `libavcodec62`); the
  sources' names are stable, and Mesa's two drivers are named alone
  because Mesa's other packages are the free graphics stack.
- **The component read off the pool path**: shorter, and wrong where dak
  left a moved package's file in its old directory; and a package of no
  index passed unchecked. The index's own component, and a refusal of what
  no index names, fail closed.
- **The guard after the build alone**: correct, and a refusal after
  minutes of installing; the same rule on the resolver's plan says it
  before the first step, and the inventory stays the proof.
- **Three consents, one per part** (DQ-2's `codecs:` beside firmware and
  microcode): the owner decided one. The three are accepted for the same
  reason -- somebody else's terms, for hardware that works and a processor
  whose flaws are fixed -- and a project that splits them is rare enough
  to say so in `packages`.
- **A consent per person on use** (the desktop's first reading): no driver
  licence is accepted anywhere, and a click would be the one choice outside
  the YAML (decision 0100).
- **Microcode as atomos's standard, outside the consent** (Q-068's
  "basic protection, not a choice"): the owner put it under the consent; it
  is the part whose absence weighs most, which the warning says first.
- **Read only Debian's `main` under `false`**: one source list per consent,
  every lock list and cache key twice, and a package of the wrong component
  refused by apt as "not found". The guard reads what was installed and
  names it.
- **`proprietary: false` recommended**: the weaker answer as the
  recommendation contradicts "best by default" and D6.

## Consequences

- Every project file writes the line; every example and fixture does.
  A project without it is refused, naming the line to copy (no translation
  before 1.0, decision 0082).
- A virtual machine's UKI is about 22 MB smaller, and the memory it needs
  to boot with it (decision 0099).
- The test laptop's project writes `true`, and its machine names its
  hardware -- `intel_graphics`, `audio`, `wifi` -- so that its GPU's GuC
  and DMC, its AX211's firmware and its SOF audio are in its image.
- Reversing it: the field gone, the module's lists back on every image;
  nothing outside `atomos-config`, the `kernel` and `drivers` modules and
  the build's guard would change.

## Noted 2026-12-23: a licence a program asks to be accepted

The owner, 2026-12-22 (voice, 22:36): atomos has no mechanism of its own
for accepting a licence. Accepting one is that program's own setting -- a
file or a variable -- which the person writes like any other
configuration; there is no acceptance key and no build check, and atomos
never accepts for anybody, as [the
manual](../../manual/src/concepts/what-is-not-free.md#a-licence-a-program-asks-to-be-accepted)
says. `proprietary` is unchanged ([decision
0326](0326-a-project-s-build-time-commands.md#not-taken)).
