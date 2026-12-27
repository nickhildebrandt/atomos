# 0143 -- The Sound Recorder's capture settings: microphone, quality, channels and folder

**Date:** 2026-12-20 · **Status:** amended 2026-12-26 by 0399 (the
microphones' list, the encoders, the MP3 file's header); accepted (the owner's answers Q10 and
Q11, 2026-12-20; the rest decided in the block and reported) · **Amends:**
[decision 0111](0111-the-sound-recorder-records-through-gstreamer.md) ·
[measurement
0132](../measurements/0132-the-sound-recorder-s-quality-steps.md) · roadmap
M12.21 · design: `research/desktop-unification.md` §5.3 · **Amended
by:** [0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (the microphones' list, the encoders, the MP3 file's header)

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place). The owner's answers stand: the
> microphone chosen, the system's default first; the channels; three
> quality steps; the folder. Their means change with the app's port onto
> the engine (the briefs uimediahost2 and the Sound Recorder's port):
> - **Point 1.** The microphones are the sound server's sources as
>   `atomos-pipewire`'s registry lists them (decision 0332), and the
>   capture is that client's stream of the source chosen, so the list
>   and the capture still cannot disagree; `pulsedeviceprovider` and
>   `pulsesrc` go.
> - **Point 3.** The steps are written into libavcodec's encoders in the
>   worker, by libavcodec's settings for each: libopus at a bit rate of
>   32, 96 and 160 kbit/s with its `vbr` option `constrained` (its default
>   is unconstrained); libvorbis at Vorbis's quality 0.2, 0.5 and 0.8
>   (2, 5 and 8 on libavcodec's scale of 0 to 10); LAME at V7, V4 and V0; FLAC at compression level 8. Measurement
>   0132's values are the targets; the port measures them again on the
>   new encoders.
> - **Point 4.** MP3's Xing and LAME header, which a variable bit rate
>   needs for its duration and seeking, is written by libavformat's MP3
>   muxer, with no ID3 tag (its `id3v2_version` 0), as before; no
>   `xingmux`, and no plugin set decides whether MP3 is made.

## Context

Step 4 of the desktop's unification gives the Sound Recorder the
preferences its port lacked. Upstream recorded from the session's default
microphone, in stereo unless the person chose mono, at each encoder's
defaults, into a folder of its own data directory that no file manager
shows, under names without an extension. The owner decided on 2026-12-20:

- the recordings go to `Music/Recordings`, changeable in Preferences (Q10);
- the number of channels is automatic -- mono for a microphone of one
  channel, stereo only for a real two-channel device -- and changeable
  (Q11);
- the microphone is chosen in Preferences, the system's default first,
  overruling the port's D6.

The design (§5.3) adds a quality of three steps per lossy format and a
level meter, and the port record lists the D items step 4 takes up: D1, D3,
D4, D5, D8, D9 and D10. Measurement 0132 measured the quality steps on
GStreamer 1.26 and found that an encoder's settings reach it only from the
audio profile, that the proposed steps are monotone and distinct, and that
the MP3 profile needs GStreamer's "bad" plugins, which decision 0111 does
not name.

## Decision

1. **The microphone** is a source of the sound server, listed by the
   `PulseAudio` protocol's device provider, `pulsedeviceprovider`, which
   PipeWire serves: its names are the ones `pulsesrc` records from
   (decision 0111's one capture path), so the list and the capture cannot
   disagree. `pipewiredeviceprovider` would list other names, for another
   source element. Monitors of outputs are not offered. The setting
   `microphone` is `(ss)`, the source's name and its description; empty
   for the system's default, which the capture then follows wherever the
   session moves it. A chosen microphone that is not connected stays the
   choice, shown "… (not connected)"; a recording then captures from the
   default and says so in a toast. Before the provider has listed the
   sources -- a recording started in the first instant, or no sound
   server answering -- nothing is known to be missing, and the chosen
   source is asked for by its name. A monitor named in the setting by
   hand is never captured for a microphone. The provider starts on a
   worker thread after the first frame (R12.4) and is followed by a
   signal watch on its bus, which counts its users; it stops as the
   window leaves the screen.
2. **The channels** are `automatic` by default: the source's
   `audio.channels` property -- or its caps where they fix one count --
   gives stereo for exactly two channels, a stereo microphone, and mono
   for every other count -- one, or the three and more of a laptop's
   array, whose channels are one voice heard from a few centimetres
   apart, not a left and a right (the owner: "stereo only for real
   two-channel devices"); a count the sound server does not say is taken
   for mono, the common voice microphone's. `mono` and `stereo` choose
   one way for every microphone.
3. **The quality** has three steps, `speech`, `standard` (the default) and
   `high`, written into the encoder by an `element-properties-map` on the
   audio profile, keyed by the encoder's factory: Opus 32, 96 and
   160 kbit/s, constrained-variable as `opusenc`'s default is; Vorbis
   quality 0.2, 0.5 and 0.8; MP3 LAME V7, V4 and V0. FLAC is lossless and
   has one setting, compression level 8, 5 % smaller than the default 5 at
   a millisecond of processor time per second of sound; Preferences does
   not offer the quality for it. A test holds every profile, step and
   channel count to the property the running encoder reports and the
   channels of its caps.
4. **MP3 is the codec's own stream**, its container caps the codec's caps,
   which `encodebin` muxes with `xingmux` of the good plugins: a Xing frame
   ahead of the audio, which a variable bit rate needs for its duration and
   seeking. Upstream's `application/x-id3` needs `id3mux` of the bad
   plugins, and a host without them made no MP3 at all; decision 0111's
   "base and good plugins" now holds for every profile. The file has no
   ID3 tag.

   *Amended 2026-12-25 (roadmap M0.434):* the recording's graph is made
   element by element, without `encodebin`, as decision 0296 point 6
   holds for Files: the quality's settings of point 3 are set on the
   encoder itself, each checked against the type of its property, and
   MP3's stream goes to `xingmux` as the graph's muxer. `encodebin` put
   `flacparse` behind `flacenc`, which dropped the encoder's rewrite of
   its head at the end, so that every FLAC file said no length.
5. **The folder** is `Recordings` in the person's music directory (the XDG
   user directory `MUSIC`, else `~/Music`). The folder's name is not
   translated: it stays the same when the language changes, as Android's
   `DIRECTORY_RECORDINGS` does, so that recordings are never split between
   two folders. Another folder is chosen in GTK's file chooser; only a
   native folder is taken -- a remote one GVfs mounts has a path too,
   under its own mount, and is refused -- and the setting
   `recordings-folder` holds its URI, empty for the default. The
   list follows a change at once; recordings already made stay where they
   are, a deletion pending in the old folder is carried out or undone
   there, and a recording made while the folder changes is kept in its
   own.
6. **A recording's file has its profile's extension** (D3), `.opus` for
   Ogg Opus as RFC 7845 recommends, which the list does not show and a
   rename keeps. A new recording takes the first number no file of any
   format already shows (`Recording 1.opus` is not made beside
   `Recording 1.ogg`), and a rename to a name another file shows is
   refused.
7. **The list shows recordings only** (D9): regular, visible files of an
   audio content type.
8. **The level meter is in Preferences**, under the microphone, and
   measures only while the dialog shows: `source ! level ! fakesink`, the
   loudest channel's peak each tenth of a second. The design placed it on
   the empty page; a meter there would capture the whole time the window
   is open, which shows the session's microphone indicator, costs power,
   and switches a Bluetooth headset from its music profile to its call
   profile.
9. **A recording deleted while it is made** is ended at once and kept,
   marked discarded; the window defers its deletion behind an Undo toast,
   as a row's deletion is, where upstream asked in an alert (the design's
   §2.8). One with no sound yet is deleted at once.
10. **The search** (R23.4): a search bar under the header bar, opened by
    Ctrl+F, by typing and by a toggle beside the main menu button,
    filtering the list by name through a filter model, with a "No
    Results Found" page. The window follows each listed recording's name
    once, so that a rename into or out of the search is heard whether its
    row shows or not; GTK's filter model watches its items only from 4.20
    on. A recording started closes the search, so that the new one is
    listed and opened for its name. Single-letter keys stay the app's (B,
    N, S), and Space and Delete typed into any text field are text.
11. **The D items**: a row being renamed is played, exported and deleted
    (D1); the playback position shows beside the duration while the
    player holds the recording (D4); an age is counted in calendar days of
    the local time zone (D5); the paused time blinks by an
    `AdwTimedAnimation` of its opacity, ended while the page is hidden
    (D10). D8 is deferred: see Alternatives.

## Consequences

- Recordings are visible in the file manager and to every music player,
  and named so that their type is known without reading them.
- A machine without GStreamer's bad plugins records every format.
- MP3 recordings carry no tag; with D8 deferred, no format carries a
  title, and the file's name is the title players show.
- The folder dialog's path is shown as a path; a folder on a network share
  mounted without a local path cannot be chosen, and the toast says so.
- The level meter starts a second capture of the microphone while
  Preferences is open; a recording made from the same source meanwhile
  shares it through the sound server.
- At the compact width the search toggle is hidden: with Record, the main
  menu and the close button it cut the window's title, which R23.7 keeps
  whole. Ctrl+F and typing search there. R23.1 and R23.7 cannot both be
  kept at 360 pixels by an app with a labelled action and a search; the
  rulebook should say which gives way.
- A file copied into the folder while the window is open is listed the
  next time it opens; a file moved in is listed at once (upstream's
  monitor, unchanged).

## Alternatives

- **PipeWire's own device provider and source.** It lists every node with
  its own names, and records through `pipewiresrc`, a second capture path
  beside `pulsesrc` with no gain here; the `PulseAudio` protocol is
  PipeWire's own compatibility layer and the one decision 0111 chose.
- **The bad plugins in the image** for `id3mux`. Rejected: one plugin set
  more for a tag nobody reads while D8 is deferred, against decision
  0111's list; the Xing frame of `xingmux` is the part a player needs.
- **A translated folder name.** Rejected for stability: a change of
  language would start a second folder.
- **D8, the title tag.** GStreamer re-tags Vorbis, FLAC and MP3 without
  re-encoding (`vorbistag`, `flactag`, `id3v2mux`), but has no such element
  for Ogg Opus, the default; writing the tag by hand into the Opus header
  packet means rewriting the Ogg stream's first pages and checksums. A
  title written for some formats and stale for others is worse than none.
  Deferred until a re-tagger for Opus exists, in GStreamer or adopted.
- **The meter on the empty page**, as the design proposed: see point 8.
