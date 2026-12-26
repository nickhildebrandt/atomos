# 0111 -- The Sound Recorder records, plays and decodes through GStreamer, by `gstreamer-rs`

**Date:** 2026-12-18 · **Status:** superseded in part 2026-12-26 by 0399
(its means: GStreamer by `gstreamer-rs`); amended (2026-12-25, below); accepted (the port agent's,
within the owner's decision that GNOME's apps are ported to Rust with the
same behaviour, and the rulebook's R22.18 and R22.20, both `[pending DQ-2]`,
which this decision does not settle) · **Paragraphs:** §3, §4, §11 · [the
port's specification](../desktop/ports/sound-recorder.md) · **Amended by:**
[decision 0143](0143-the-sound-recorder-s-capture-settings.md): the MP3
profile, the microphone and the capture's settings; §6 amended 2026-12-25
(below): GStreamer started first in `main` · **Superseded in part
by:** [0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
(its means)

> **Superseded in part 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250):
> atomos Media takes GStreamer's place. The Sound Recorder records, plays,
> measures and decodes through the engine `atomos-media`: it captures the
> microphone by `atomos-pipewire`'s stream client in its own process, and
> the confined worker `atomos-media-host` encodes, muxes, decodes for the
> waveform and reads each recording's duration with FFmpeg's libraries of
> atomos's own build; playback is the engine's, the level meter the
> engine's reading of the samples. Points 1 to 6's means -- `gstreamer` and
> `gstreamer-pbutils`, `pulsesrc`, `encodebin`, `playbin3`, the
> `Discoverer`, the plugin registry and its scanner -- go with the app's
> port onto the engine (the briefs uimediahost2 and the Sound Recorder's
> port), which deletes them in the same block. What stays: the model
> knows no media framework; the devices the session chooses; nothing
> waits on the main thread; a format the build lacks is said by its name.
> The consequence on `gst-plugin-scanner` and R22.16 falls with
> GStreamer: the worker starts no helper and reads no registry.

## Context

GNOME Sound Recorder (`main` at 902c7ee) records, plays, measures and
decodes sound through GStreamer: a capture pipeline of `pulsesrc`,
`level`, `encodebin` and `filesink`; `GstPlayer` for playback; a
`Discoverer` for each recording's duration; and a decoding pipeline with
`level` for each waveform. Its four profiles (Ogg Vorbis, Ogg Opus, FLAC,
MP3) are `encodebin` profiles of GStreamer's base plugins' library.

The port needs the same: the same containers and codecs, the same devices
the session chooses, and the same files upstream's recordings are. There
is no Rust library that records from the session's sound server, encodes
all four formats and plays them back; GStreamer is the desktop's media
framework (R22.18), which every other media app of the desktop will use.

## Decision

**`gstreamer` 0.25.4 and `gstreamer-pbutils` 0.25.4, with the `v1_26`
feature, linked against Debian 13's GStreamer 1.26** -- in the program,
`atomos-sound-recorder`, alone; its model knows no GStreamer.

1. **One framework, upstream's.** The capture is upstream's pipeline,
   `pulsesrc ! audioconvert ! level ! encodebin ! filesink`, with
   upstream's profiles; playback is `playbin3`, as R22.18 names it
   (`GstPlayer`, upstream's, is deprecated since 1.20); the durations are
   the `Discoverer`'s and the waveforms a decoding pipeline's `level`, as
   upstream's are.
2. **Linked as §3 allows**: an established C library through its
   maintained `-sys` crates, against Debian's own (decision 0039), at
   Debian 13's feature level, so that nothing newer than the image's
   GStreamer is called.
3. **The session's devices.** The microphone is `pulsesrc`, whose protocol
   PipeWire serves, with the capture's role and icon as its own
   `stream-properties` (upstream set them in its environment, which R22.3
   forbids); the speakers are `autoaudiosink`. Both are made in one module
   (`devices`), which the tests replace with a live test source and a
   silent sink.
4. **Nothing waits on the main thread.** Every bus is watched on GLib's
   main context; a duration is discovered by a synchronous `Discoverer` on
   a worker thread, one file at a time, because an asynchronous one stopped
   while it discovers deadlocks in GStreamer 1.26 (found by a window test
   that hung one run in three; the backtrace showed `gst_discoverer_stop`
   waiting on its own thread).
5. **No plugin is bundled.** The image needs GStreamer's base and good
   plugins and the PulseAudio protocol's source
   (`gstreamer1.0-pulseaudio`); `ci/host-setup.sh` installs the same on a
   development machine. A plugin that is missing is said, by name, in a
   toast, and the recorder returns to idle.
6. **Started after the first frame, off the main thread.** *(Amended
   2026-12-25, below: started first in `main`.)*
   `gstreamer::init` reads the plugin registry, a file; the list starts it
   on a worker thread as it is read, after the window's first frame
   (R12.4). Every use calls it again, which costs nothing once it has
   started, and waits for it in the moment before; a GStreamer that cannot
   start is journaled, and fails each action that needs it, which is
   said.

## Consequences

- GStreamer rebuilds a stale plugin registry by starting its own helper,
  `gst-plugin-scanner`, unless `gst_registry_fork_set_enabled(FALSE)` is
  called first -- which `gstreamer-rs` does not bind, so only `unsafe`
  could, and the environment variable `GST_REGISTRY_FORK` only
  `set_var`; both are forbidden (§3, R22.3). On an image whose registry is
  made at build time the helper never runs; elsewhere it does once per
  stale registry. R22.16's "helpers only through the sandbox helper's
  nested mechanism" is therefore open for this app until either the
  binding or the sandbox exists.
  **Amended 2026-12-25** (block strayprograms, roadmap M22.292,
  [measurement 0398](../measurements/0398-the-session-s-programs-nobody-ordered.md)):
  no build step makes that registry, so every image is the "elsewhere":
  while a person has no registry, the helper runs as a child of the app
  that starts GStreamer, in the app's unit, and her registry is written
  into her home -- at her login, where her apps start GStreamer (on a
  build VM about 305 ms of GStreamer's start, against 6.7 to 24.1 ms with
  a registry). **This departs from the premise above:** the registry is
  not to be made at build time. GStreamer's `va` and `v4l2codecs`
  plugins registered no element on a machine without a device, so a
  registry made in the build sandbox, which has none, would hold no
  VA-API element, and under `GST_REGISTRY_UPDATE=no` the machine would
  never offer one. The registry is to be made on the machine instead, by
  a declared and confined unit, once its render and video nodes exist
  and before any session, made again when such a node arrives, and read
  by every session as it is (`GST_REGISTRY_UPDATE=no`), so that no app
  starts the helper -- one registry for each plugin view M22.84 gives an
  app. Nothing of it is built yet: it is roadmap M22.292's, carried by
  the brief 02-strayprograms2 after 01-sessionunits, which moves the
  session's units and where their environment is said.
- The licence: GStreamer and its Rust bindings are LGPL-2.1-or-later and
  MIT/Apache-2.0; both sit under the GPL-3.0-or-later program alone.
- R22.19's per-app plugin allow-list in the sandbox profile, and R22.20's
  royalty-free default with the refusal of a patent-pool stream, wait for
  DQ-2 and for the sandbox profiles; until then the four upstream
  profiles stay selectable, Opus the default as upstream's.
- Whoever ports the next media app takes the same crates at the same
  version, and the same `devices` pattern for what its tests replace.

## Amendment of 2026-12-25: GStreamer started first in `main`

§6 started GStreamer on a worker thread after the first frame, so that
reading its registry, a file, kept nothing from the window (R12.4). That
start raced GTK. `gst_init` writes GObject's one table of value
transformations, which GLib 2.84.4 writes without a lock (and GLib's
`main` still does), and GDK writes the same table as its paintable is
first used; two writers at once corrupted the heap, `realloc(): invalid
old size` ([measurement 0345](../measurements/0345-the-camera-s-two-memory-faults.md)).
The Camera had the same start. The Clocks started GStreamer late, on the
main thread, as its first bell was made (GTK's media files reach
`GstPlayer`, which calls `gst_init` itself), and the alarm service as its
bell first rang: neither beside a known writer, both with the program's
other threads running.

- **GStreamer is started first in the program's `main`,** before its
  application is made and before it has a second thread, by
  `atomos_gstreamer::start`, the one place `gstreamer::init` may be
  called (`ci/owners.tsv`), and every use reads the start's outcome by
  `atomos_gstreamer::started`. The start registers too the two types of
  GStreamer's base libraries that write the table as they are first used
  (`GstVideoTimeCode`, `GstEncodingProfile`), and the desktop kit
  registers GDK's two (`GdkPaintable`, `GdkRectangle`) as it makes the
  application: once both have run, nothing the program links writes the
  table again ([measurement 0347](../measurements/0347-gstreamer-s-start-first-in-main.md),
  which read the sources of every library the apps link and of the
  modules those load from Debian 13's packages, and counted every call
  under Callgrind).
- **The cost, measured by 0105's method** (0347): the first frame comes 5
  to 6 ms later with the registry cached and 3 to 19 ms later with the
  page cache cold, in the Camera, the Sound Recorder and the Clocks,
  within the 20 and 150 ms the coordinator allowed (2026-12-24); where
  GStreamer rebuilds its registry -- a person's first start of such an
  app, and the first after the plugins changed -- its first commit comes
  0.29 to 0.34 s later, which the worker had moved after the first frame;
  the registry built into the image takes that away (roadmap M22.363).
- **What stays of §6:** a GStreamer that cannot start is journaled, once,
  by the start, and every action that needs it fails and is said. The
  worker that started it, and the wait for it before a first recording,
  are gone.
- R12.4 names the case (the rulebook, amended the same day).

