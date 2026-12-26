# 0111 -- The Sound Recorder records, plays and decodes through GStreamer, by `gstreamer-rs`

**Date:** 2026-12-18 · **Status:** superseded in part 2026-12-26 by 0399
(its means: GStreamer by `gstreamer-rs`); amended; accepted (the port agent's,
within the owner's decision that GNOME's apps are ported to Rust with the
same behaviour, and the rulebook's R22.18 and R22.20, both `[pending DQ-2]`,
which this decision does not settle) · **Paragraphs:** §3, §4, §11 · [the
port's specification](../desktop/ports/sound-recorder.md) · **Amended by:**
[decision 0143](0143-the-sound-recorder-s-capture-settings.md): the MP3
profile, the microphone and the capture's settings · **Superseded in part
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
6. **Started after the first frame, off the main thread.**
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
- The licence: GStreamer and its Rust bindings are LGPL-2.1-or-later and
  MIT/Apache-2.0; both sit under the GPL-3.0-or-later program alone.
- R22.19's per-app plugin allow-list in the sandbox profile, and R22.20's
  royalty-free default with the refusal of a patent-pool stream, wait for
  DQ-2 and for the sandbox profiles; until then the four upstream
  profiles stay selectable, Opus the default as upstream's.
- Whoever ports the next media app takes the same crates at the same
  version, and the same `devices` pattern for what its tests replace.
