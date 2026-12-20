# 0132 — The Sound Recorder's quality steps

**Date:** 2026-12-20
**Question:** The Sound Recorder's Preferences gain a row "Quality" with
three steps per lossy format, Speech, Standard and High: Opus at 32, 96
and 160 kbit/s, Vorbis at quality 0.2, 0.5 and 0.8, MP3 at LAME's V7, V4
and V0, and FLAC with no steps at its compression level 5. Which encoder
and muxer does `encodebin` pick for each profile on GStreamer 1.26, does a
property set on the encoding profile reach the encoder, and what do the
steps give in bitrate, megabytes per hour and processor time, on speech
and on noise, mono and stereo?
**Answer:** **The steps work as proposed, with one correction to the
design's text and one change to FLAC.** `encodebin` picks `opusenc` and
`oggmux`, `vorbisenc` and `oggmux`, `lamemp3enc` with `mpegaudioparse` and
`id3mux`, and `flacenc` with `flacparse` and `flactag`. A structure set
with `gst_encoding_profile_set_element_properties` on the **audio**
profile reaches the encoder, in both the simple form (`element-properties,
bitrate=(int)32000`) and the map form (`element-properties-map,
map={[opusenc, bitrate=(int)32000]}`): the encoder reports the value back
from the running `encodebin` and the file has the bitrate asked for. Set
on the container profile, neither form reaches the encoder. Enumerated
properties must be given as integers or as typed enumeration values; a
string is refused with a GLib warning and the encoder keeps its default.
All three steps are monotone and distinct in every format, input and
channel layout; the smallest step is a factor of 1.26. Opus lands within
3.2 % of each target on speech. The design calls Opus's default
`bitrate-type` VBR; it is `constrained-vbr`, and that default is the one
to keep: unconstrained VBR puts speech at 164 and 260 kbit/s for targets
of 96 and 160. FLAC's level 8 makes speech 5.3 % smaller than level 5 for
at most 1.0 ms more processor time per second of audio, and is
recommended instead of 5. Every configuration costs at most 0.016 s of
processor time per second of audio, 1.6 % of one hardware thread. One
finding beyond the question: `id3mux` is in `gstreamer1.0-plugins-bad`,
and without it the MP3 profile makes no stream at all.

---

## Input and hardware

The workstation the block runs on: an AMD Ryzen 7 PRO 8700G (8 cores, 16
threads), 60.5 GiB of memory, Debian 13.8, Linux 6.12.121+deb13-amd64.
Packages, from `dpkg-query -W`:

| Package | Version |
|---|---|
| `libgstreamer1.0-0`, `gstreamer1.0-tools` | 1.26.2-2 |
| `gstreamer1.0-plugins-base` | 1.26.2-1+deb13u3 |
| `gstreamer1.0-plugins-good` | 1.26.2-1+deb13u3 |
| `gstreamer1.0-plugins-bad` | 1.26.2-3+deb13u4 |
| `gstreamer1.0-plugins-ugly` | 1.26.3-4+deb13u1 |
| `gstreamer1.0-libav` | 1.26.2-1+deb13u1 |
| `libopus0` | 1.5.2-2 |
| `libvorbis0a`, `libvorbisenc2` | 1.3.7-3 |
| `libmp3lame0` | 3.100-6+b3 |
| `libflac14` | 1.5.0+ds-2 |
| `python3-gi` | 3.50.0-4+b1 |
| `gir1.2-gst-plugins-base-1.0` | 1.26.2-1+deb13u3 |
| `espeak-ng`, `libespeak-ng1` | 1.52.0+dfsg-5 |

The candidates for each caps and their ranks (`gst-inspect-1.0`):
`opusenc` primary (plugins-base) and `avenc_opus` secondary (libav);
`vorbisenc`, `lamemp3enc` and `flacenc` primary and alone; for the ID3
container `id3mux` primary (plugins-bad) and `id3v2mux` rank none
(plugins-good, TagLib).

Two input signals, each made by the commands below, which nobody needs
anything but Debian's packages to run again. No microphone, sound server
or audio device took part: every pipeline read a file and wrote a file.

- **Speech:** `espeak-ng` reading this paragraph (175 words), written to
  `paragraph.txt`:

  > The sound recorder keeps what the microphone hears in a file on the
  > disk. A recording begins when the button is pressed and ends when it
  > is pressed again. While it runs, a line of bars shows how loud the
  > room is, and a clock counts the minutes and the seconds. When it ends,
  > the recording is given a name from the date and the time, and it
  > appears at the top of the list. Each recording in the list can be
  > played, paused, renamed, exported or deleted. The format a recording
  > is made in is chosen in the preferences: Opus or Vorbis in an Ogg
  > file, lossless FLAC, or MP3 for the oldest players. A smaller file
  > keeps less of the sound, and a larger one keeps more. Speech needs far
  > fewer bits than music does, since a voice covers a narrow band of
  > frequencies and changes slowly. This paragraph is read by a speech
  > synthesiser, so that anyone can make the same recording again, on any
  > machine, at any time, without a microphone.

  The file holds the paragraph as one line, the sentences separated by
  one space, with a final newline.

  ```
  espeak-ng -v en -s 150 -f paragraph.txt -w speech-native.wav
  gst-launch-1.0 -q filesrc location=speech-native.wav ! wavparse ! audioconvert ! audioresample \
    ! audio/x-raw,format=S16LE,rate=48000,channels=1 ! wavenc ! filesink location=speech-mono.wav
  gst-launch-1.0 -q filesrc location=speech-native.wav ! wavparse ! audioconvert ! audioresample \
    ! audio/x-raw,format=S16LE,rate=48000,channels=2 ! wavenc ! filesink location=speech-stereo.wav
  ```

  `espeak-ng` writes 16-bit mono at its native 22,050 Hz, 1,345,138
  frames, 61.004 s; two runs gave the same file (SHA-256 `07206b0e...`).
  At 48 kHz: 2,928,190 frames, an RMS level of -20.3 dBFS and a peak at
  0.0 dBFS (-0.1 dBFS before resampling). `audioconvert` puts the voice
  into both channels of the stereo file sample for sample (the channels
  are identical, correlation 1.0). Identical channels are the case a
  joint-stereo coder gains most on, so the stereo speech rows are the
  best case for a stereo file's size; a recorder set to stereo with a
  single microphone records exactly this.
- **Noise:** pink noise from `audiotestsrc` at its default volume of 0.8,
  60 s, 2,880,000 frames at 48 kHz:

  ```
  gst-launch-1.0 -q audiotestsrc wave=pink-noise num-buffers=600 samplesperbuffer=4800 \
    ! audio/x-raw,format=S16LE,rate=48000,channels=1 ! wavenc ! filesink location=noise-mono.wav
  gst-launch-1.0 -q interleave name=i ! audioconvert ! audio/x-raw,format=S16LE,rate=48000,channels=2 \
    ! wavenc ! filesink location=noise-stereo.wav \
    audiotestsrc wave=pink-noise num-buffers=600 samplesperbuffer=4800 \
      ! audio/x-raw,format=S16LE,rate=48000,channels=1 ! i.sink_0 \
    audiotestsrc wave=pink-noise num-buffers=600 samplesperbuffer=4800 \
      ! audio/x-raw,format=S16LE,rate=48000,channels=1 ! i.sink_1
  ```

  The stereo file is two independent sources interleaved, not
  `audiotestsrc` with two channels (which draws both channels from one
  pink-noise generator in turn). Its channels are uncorrelated
  (correlation -0.0036); RMS -17.8 and -17.9 dBFS, peaks near -4.5 dBFS.
  `audiotestsrc` seeds its generator anew in every run, so the noise is
  not the same file twice; a second mono draw, encoded once in six of the
  configurations, changed the file sizes by 0.31 % at most (MP3 V7) and by
  0.05 % or less in the other five.

## Method

The scripts of the block's research (Python, run with `python3 -I` and
`nice -n 19` under `timeout`, not committed, as for 0103 and 0104) are
described here closely enough to write them again.

- **`encode.py`** encodes one input with one configuration, in a process
  of its own, and prints one JSON object. It builds the profile as the
  recorder does (`encoding` in `crates/atomos-sound-recorder/src/recorder/mod.rs`):
  `GstPbutils.EncodingAudioProfile.new(caps, None, None, 1)` with the
  audio caps of `Profile::audio_caps` in
  `crates/atomos-sound-recorder-model/src/profile.rs` and
  `channels=(int)1` or `2` added, inside
  `GstPbutils.EncodingContainerProfile.new("record", None, container_caps, None)`
  with `Profile::container_caps`. It then sets the encoder's properties
  by one of the mechanisms under test (below), sets the profile on an
  `encodebin` and links `filesrc ! wavparse ! audioconvert ! audioresample
  ! encodebin ! filesink sync=false`. A `deep-element-added` handler on
  the pipeline records the factory of every element made. The processor
  time is `resource.getrusage(RUSAGE_SELF)` (user plus system, all of the
  process's threads) taken right before `set_state(PLAYING)` and right
  after the bus's end-of-stream message: it leaves out the interpreter's
  start and the pipeline's construction and counts the source, parser,
  converters, encoder, parser, muxer and file writes. After the end of
  stream it walks `encodebin` with `iterate_recurse` and reads the
  encoder's properties back (`bitrate`, `bitrate-type` and `audio-type`
  of `opusenc`; `quality`, `bitrate` and `managed` of `vorbisenc`;
  `target`, `quality` and `encoding-engine-quality` of `lamemp3enc`;
  `quality` of `flacenc`). A baseline mode replaces `encodebin` and its
  sink by `fakesink sync=false`.
- **`run.py`** runs `encode.py` for each of the four inputs, with the
  channels of the profile equal to the input's, in five rounds; each
  round runs the baseline and the 17 configurations of the tables once,
  each in a fresh `python3 -I` child. 360 runs from 17:14:17 to 17:16:43
  local time; the slowest single run (Vorbis, stereo noise) took 0.93 s
  of wall time for 60 s of audio, the fastest (FLAC, mono speech) 0.03 s.
- **Summary:** for every configuration the five runs gave the same file
  size, the same elements and the same properties read back. The bitrate
  is the file size times 8 over the input's duration (61.004 s for speech,
  60.000 s for noise), so it includes the container's overhead (Ogg
  pages, the ID3 tag, FLAC's metadata); a megabyte is 10^6 bytes. The
  processor time per second of audio is the median of the five runs,
  with their minimum and maximum.
- **The mechanisms** were tested on mono speech with Opus at 32 kbit/s
  (and the value types also on the other three encoders): the simple
  `element-properties` structure and the `element-properties-map`
  structure, each on the audio profile and on the container profile; the
  map form with an entry for another factory only (`vorbisenc`); setting
  the property from an `element-added` handler on `encodebin` and from a
  `deep-element-added` handler on the pipeline, each connected before and
  after the profile was set; and the value types `(int)`, `(double)`,
  `(float)`, an untyped string and a typed enumeration
  (`(GstOpusEncAudioType)voice`).
- **Single runs outside the series:** the mechanisms above; the MP3
  files' sample rate and channels, read with `GstPbutils.Discoverer`;
  the second noise draw; and the two MP3 runs without `id3mux` or with
  the codec's caps as container, below. Each was one run of `encode.py`.
- **What else ran:** the machine was shared with other blocks' work; one
  other process kept a hardware thread busy throughout. The one-minute
  load average was 1.35 before the series and 3.18 after it, on 16
  threads. Each encode is single-threaded in the encoder, so the medians
  are taken on a machine with idle threads left over; the spread of the
  five runs is at most 0.0010 s per audio second.

## Results

### What `encodebin` makes

The same for mono and stereo, speech and noise, every step:

| Profile | Container caps | Audio caps | Encoder | Further elements |
|---|---|---|---|---|
| Opus | `application/ogg` | `audio/x-opus` | `opusenc` | `oggmux` |
| Vorbis | `application/ogg;audio/ogg;video/ogg` | `audio/x-vorbis` | `vorbisenc` | `oggmux` |
| MP3 | `application/x-id3` | `audio/mpeg,mpegversion=1,layer=3` | `lamemp3enc` | `mpegaudioparse`, `id3mux` |
| FLAC | `audio/x-flac` | `audio/x-flac` | `flacenc` | `flacparse`, `flactag` |

In front of every encoder `encodebin` puts `audioconvert`,
`audioresample`, `audioconvert`, `audiorate` and a `capsfilter`; behind
it a `queue`, its stream splitter and combiner, a `capsfilter` and a
`queue` before the muxer. LAME at V7 negotiates 32 kHz output through
that `audioresample` (the file's stream reads `rate=32000`); V4 and V0
keep 48 kHz. `avenc_opus` and `id3v2mux` are never picked: they rank
below `opusenc` and `id3mux`.

`id3mux` comes from `gstreamer1.0-plugins-bad`. With its rank lowered to
none for one run (`GST_PLUGIN_FEATURE_RANK=id3mux:NONE`, the MP3 profile
at V4, mono speech), `encodebin` made no encoder and no muxer at all, and
the pipeline stopped at once with `wavparse`'s "streaming stopped, reason
not-linked": it does not take a muxer of rank none, so `id3v2mux` does
not stand in, and neither does `avmux_mp3`.

### Whether the properties reach the encoder

Opus, mono speech, 61.004 s. "Read back" is `opusenc`'s property in the
running `encodebin` after the end of stream; its default is 64,000 and
`generic`.

| Mechanism | Read back | File, bytes |
|---|---|---|
| none | `bitrate` 64000 | 475,432 |
| `element-properties, bitrate=(int)32000` on the audio profile | 32000 | 250,110 |
| `element-properties, bitrate=32000` (parsed as `(int)`) on the audio profile | 32000 | 250,110 |
| `element-properties-map, map={[opusenc, bitrate=(int)32000]}` on the audio profile | 32000 | 250,110 |
| `element-properties, bitrate=(int)32000` on the container profile | 64000 (GLib warning: `GstOggMux` has no property `bitrate`) | 475,432 |
| `element-properties-map, map={[opusenc, bitrate=(int)32000]}` on the container profile | 64000 | 475,432 |
| `element-properties-map, map={[vorbisenc, quality=(double)0.8]}` on the audio profile | 64000, nothing set, no warning | 475,432 |
| `element-added` on `encodebin`, connected before the profile is set | 32000 | 250,110 |
| `element-added` on `encodebin`, connected after the profile is set | 64000: the handler never runs | 475,432 |
| `deep-element-added` on the pipeline, before or after the profile is set (before `encodebin` is added) | 32000 | 250,110 |
| `audio-type=voice` (a string) in `element-properties` | `generic` (GLib warning: unable to set a `GstOpusEncAudioType` from a `gchararray`) | 250,110 |
| `audio-type=(int)2048` | `voice` | 247,330 |
| `audio-type=(GstOpusEncAudioType)voice`, simple or map form | `voice`, but only once `opusenc`'s class is loaded: before that the structure does not parse | 247,330 |
| `bitrate-type=vbr` (a string) | `constrained-vbr` (GLib warning) | 250,110 |
| `bitrate-type=(int)1` in the map form | `vbr` | 247,330 with `audio-type=(int)2048` |

The other encoders, simple form on the audio profile: `vorbisenc`
`quality=(double)0.8` and `quality=(float)0.2` read back 0.8 and 0.2;
`lamemp3enc` `target=(int)0, quality=(double)0` and `quality=(int)7` read
back `quality` and 0.0 and 7.0 (integers convert to the float property);
`flacenc` `quality=(int)8` reads back `8`. `encodebin` builds its encoder
and muxer inside the call that sets `profile`: the GLib warnings of the
container-profile and string rows are raised from that call, and an
`element-added` handler connected after it sees no element at all.

### Speech

61.004 s of `espeak-ng`; stereo is the same voice in both channels.
Rows marked "today" are what the recorder makes now, with no property
set; the VBR and `audio-type` rows are variants of Opus, not steps.

| Format | Step | Channels | Encoder and muxer | kbit/s | MB/hour | CPU s per audio s, median | min | max |
|---|---|---|---|---|---|---|---|---|
| Opus | today (64 kbit/s, CVBR) | mono | `opusenc` + `oggmux` | 62.3 | 28.1 | 0.0030 | 0.0030 | 0.0030 |
| Opus | today (64 kbit/s, CVBR) | stereo | `opusenc` + `oggmux` | 62.3 | 28.1 | 0.0043 | 0.0043 | 0.0044 |
| Opus | Speech | mono | `opusenc` + `oggmux` | 32.8 | 14.8 | 0.0069 | 0.0069 | 0.0071 |
| Opus | Speech | stereo | `opusenc` + `oggmux` | 32.6 | 14.7 | 0.0081 | 0.0080 | 0.0083 |
| Opus | Standard | mono | `opusenc` + `oggmux` | 93.2 | 41.9 | 0.0032 | 0.0032 | 0.0033 |
| Opus | Standard | stereo | `opusenc` + `oggmux` | 93.1 | 41.9 | 0.0049 | 0.0049 | 0.0050 |
| Opus | High | mono | `opusenc` + `oggmux` | 154.9 | 69.7 | 0.0034 | 0.0033 | 0.0035 |
| Opus | High | stereo | `opusenc` + `oggmux` | 154.9 | 69.7 | 0.0057 | 0.0057 | 0.0059 |
| Opus | Speech, VBR | mono | `opusenc` + `oggmux` | 32.8 | 14.8 | 0.0069 | 0.0069 | 0.0070 |
| Opus | Speech, VBR | stereo | `opusenc` + `oggmux` | 32.6 | 14.7 | 0.0081 | 0.0081 | 0.0081 |
| Opus | Standard, VBR | mono | `opusenc` + `oggmux` | 164.3 | 74.0 | 0.0034 | 0.0034 | 0.0035 |
| Opus | Standard, VBR | stereo | `opusenc` + `oggmux` | 152.2 | 68.5 | 0.0053 | 0.0053 | 0.0054 |
| Opus | High, VBR | mono | `opusenc` + `oggmux` | 260.5 | 117.2 | 0.0036 | 0.0036 | 0.0037 |
| Opus | High, VBR | stereo | `opusenc` + `oggmux` | 235.6 | 106.0 | 0.0063 | 0.0063 | 0.0064 |
| Opus | Speech, `audio-type` voice | mono | `opusenc` + `oggmux` | 32.4 | 14.6 | 0.0069 | 0.0069 | 0.0069 |
| Opus | Speech, `audio-type` voice | stereo | `opusenc` + `oggmux` | 32.3 | 14.6 | 0.0082 | 0.0082 | 0.0083 |
| Vorbis | today (q0.3) | mono | `vorbisenc` + `oggmux` | 67.3 | 30.3 | 0.0079 | 0.0079 | 0.0083 |
| Vorbis | today (q0.3) | stereo | `vorbisenc` + `oggmux` | 89.2 | 40.2 | 0.0142 | 0.0142 | 0.0143 |
| Vorbis | Speech | mono | `vorbisenc` + `oggmux` | 60.2 | 27.1 | 0.0078 | 0.0077 | 0.0081 |
| Vorbis | Speech | stereo | `vorbisenc` + `oggmux` | 78.3 | 35.2 | 0.0141 | 0.0141 | 0.0145 |
| Vorbis | Standard | mono | `vorbisenc` + `oggmux` | 81.4 | 36.6 | 0.0080 | 0.0080 | 0.0084 |
| Vorbis | Standard | stereo | `vorbisenc` + `oggmux` | 118.3 | 53.2 | 0.0143 | 0.0142 | 0.0150 |
| Vorbis | High | mono | `vorbisenc` + `oggmux` | 142.0 | 63.9 | 0.0088 | 0.0087 | 0.0090 |
| Vorbis | High | stereo | `vorbisenc` + `oggmux` | 223.8 | 100.7 | 0.0152 | 0.0152 | 0.0156 |
| MP3 | Speech (V7) | mono | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 65.5 | 29.5 | 0.0034 | 0.0034 | 0.0037 |
| MP3 | Speech (V7) | stereo | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 71.5 | 32.2 | 0.0058 | 0.0057 | 0.0066 |
| MP3 | Standard (V4, = today) | mono | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 91.4 | 41.1 | 0.0031 | 0.0030 | 0.0036 |
| MP3 | Standard (V4, = today) | stereo | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 100.9 | 45.4 | 0.0050 | 0.0048 | 0.0058 |
| MP3 | High (V0) | mono | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 132.3 | 59.5 | 0.0032 | 0.0032 | 0.0033 |
| MP3 | High (V0) | stereo | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 153.2 | 69.0 | 0.0051 | 0.0050 | 0.0054 |
| FLAC | level 5 (= today) | mono | `flacenc` + `flacparse` + `flactag` | 237.2 | 106.8 | 0.0007 | 0.0007 | 0.0007 |
| FLAC | level 5 (= today) | stereo | `flacenc` + `flacparse` + `flactag` | 237.5 | 106.9 | 0.0012 | 0.0012 | 0.0013 |
| FLAC | level 8 | mono | `flacenc` + `flacparse` + `flactag` | 224.7 | 101.1 | 0.0009 | 0.0009 | 0.0010 |
| FLAC | level 8 | stereo | `flacenc` + `flacparse` + `flactag` | 225.0 | 101.2 | 0.0018 | 0.0018 | 0.0019 |

### Pink noise

60.000 s; the stereo channels are independent.

| Format | Step | Channels | Encoder and muxer | kbit/s | MB/hour | CPU s per audio s, median | min | max |
|---|---|---|---|---|---|---|---|---|
| Opus | today (64 kbit/s, CVBR) | mono | `opusenc` + `oggmux` | 65.3 | 29.4 | 0.0032 | 0.0031 | 0.0033 |
| Opus | today (64 kbit/s, CVBR) | stereo | `opusenc` + `oggmux` | 65.3 | 29.4 | 0.0042 | 0.0041 | 0.0042 |
| Opus | Speech | mono | `opusenc` + `oggmux` | 28.6 | 12.9 | 0.0066 | 0.0066 | 0.0070 |
| Opus | Speech | stereo | `opusenc` + `oggmux` | 26.4 | 11.9 | 0.0119 | 0.0118 | 0.0119 |
| Opus | Standard | mono | `opusenc` + `oggmux` | 97.5 | 43.9 | 0.0033 | 0.0033 | 0.0033 |
| Opus | Standard | stereo | `opusenc` + `oggmux` | 97.5 | 43.9 | 0.0045 | 0.0044 | 0.0046 |
| Opus | High | mono | `opusenc` + `oggmux` | 162.3 | 73.0 | 0.0036 | 0.0035 | 0.0038 |
| Opus | High | stereo | `opusenc` + `oggmux` | 162.3 | 73.0 | 0.0049 | 0.0049 | 0.0050 |
| Opus | Speech, VBR | mono | `opusenc` + `oggmux` | 28.6 | 12.9 | 0.0066 | 0.0066 | 0.0069 |
| Opus | Speech, VBR | stereo | `opusenc` + `oggmux` | 26.4 | 11.9 | 0.0119 | 0.0119 | 0.0121 |
| Opus | Standard, VBR | mono | `opusenc` + `oggmux` | 86.5 | 38.9 | 0.0033 | 0.0033 | 0.0034 |
| Opus | Standard, VBR | stereo | `opusenc` + `oggmux` | 86.2 | 38.8 | 0.0044 | 0.0044 | 0.0046 |
| Opus | High, VBR | mono | `opusenc` + `oggmux` | 148.5 | 66.8 | 0.0035 | 0.0035 | 0.0037 |
| Opus | High, VBR | stereo | `opusenc` + `oggmux` | 146.5 | 65.9 | 0.0049 | 0.0049 | 0.0051 |
| Opus | Speech, `audio-type` voice | mono | `opusenc` + `oggmux` | 28.3 | 12.7 | 0.0067 | 0.0067 | 0.0068 |
| Opus | Speech, `audio-type` voice | stereo | `opusenc` + `oggmux` | 26.5 | 11.9 | 0.0121 | 0.0120 | 0.0121 |
| Vorbis | today (q0.3) | mono | `vorbisenc` + `oggmux` | 67.5 | 30.4 | 0.0075 | 0.0074 | 0.0075 |
| Vorbis | today (q0.3) | stereo | `vorbisenc` + `oggmux` | 108.6 | 48.9 | 0.0154 | 0.0154 | 0.0154 |
| Vorbis | Speech | mono | `vorbisenc` + `oggmux` | 64.2 | 28.9 | 0.0077 | 0.0076 | 0.0078 |
| Vorbis | Speech | stereo | `vorbisenc` + `oggmux` | 97.4 | 43.8 | 0.0159 | 0.0159 | 0.0160 |
| Vorbis | Standard | mono | `vorbisenc` + `oggmux` | 81.0 | 36.4 | 0.0070 | 0.0070 | 0.0072 |
| Vorbis | Standard | stereo | `vorbisenc` + `oggmux` | 156.1 | 70.2 | 0.0141 | 0.0140 | 0.0143 |
| Vorbis | High | mono | `vorbisenc` + `oggmux` | 125.0 | 56.2 | 0.0071 | 0.0070 | 0.0072 |
| Vorbis | High | stereo | `vorbisenc` + `oggmux` | 264.4 | 119.0 | 0.0141 | 0.0140 | 0.0142 |
| MP3 | Speech (V7) | mono | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 48.0 | 21.6 | 0.0037 | 0.0037 | 0.0043 |
| MP3 | Speech (V7) | stereo | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 92.9 | 41.8 | 0.0074 | 0.0074 | 0.0075 |
| MP3 | Standard (V4, = today) | mono | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 74.4 | 33.5 | 0.0034 | 0.0034 | 0.0036 |
| MP3 | Standard (V4, = today) | stereo | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 144.8 | 65.2 | 0.0072 | 0.0071 | 0.0074 |
| MP3 | High (V0) | mono | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 128.0 | 57.6 | 0.0044 | 0.0044 | 0.0047 |
| MP3 | High (V0) | stereo | `lamemp3enc` + `mpegaudioparse` + `id3mux` | 253.8 | 114.2 | 0.0093 | 0.0092 | 0.0094 |
| FLAC | level 5 (= today) | mono | `flacenc` + `flacparse` + `flactag` | 637.0 | 286.7 | 0.0008 | 0.0008 | 0.0009 |
| FLAC | level 5 (= today) | stereo | `flacenc` + `flacparse` + `flactag` | 1273.8 | 573.2 | 0.0015 | 0.0015 | 0.0016 |
| FLAC | level 8 | mono | `flacenc` + `flacparse` + `flactag` | 636.7 | 286.5 | 0.0010 | 0.0010 | 0.0011 |
| FLAC | level 8 | stereo | `flacenc` + `flacparse` + `flactag` | 1273.2 | 572.9 | 0.0025 | 0.0025 | 0.0025 |

The baseline (the same source, parser and converters into `fakesink`)
took 0.0001 s per audio second for every input.

## What it means

- **The mechanism for the implementation:** put the encoder's
  properties on the `EncodingAudioProfile` as an element-properties
  structure before the profile is set on `encodebin`. Both forms work in
  1.26; the map form, keyed by the factory the values are written for
  (`opusenc`, `vorbisenc`, `lamemp3enc`, `flacenc`), is the safer: the
  four `quality` properties mean four different scales, and an entry for
  a factory `encodebin` did not pick is skipped instead of being applied
  to whatever encoder it picked. Enumerated properties (`target`,
  `bitrate-type`, `audio-type`, `flacenc`'s `quality`) must be integers
  or typed enumeration values, never strings: a string is refused with
  only a GLib warning and the encoder keeps its default, so a test of the
  implementation has to read the property back or check the bitrate, as
  this record does. The `gstreamer-pbutils` crate the recorder uses
  (0.25.4, feature `v1_26`) has this as `ElementProperties::builder_map()`
  and `EncodingProfileBuilder::element_properties`; that crate is not
  exercised here. A signal handler also works, but only if it is
  connected before `profile` is set, since the encoder is made inside
  that call; it is the more fragile path and not needed.
- **Opus.** The steps land on their targets with constrained VBR, the
  encoder's default: 32.8, 93.2 and 154.9 kbit/s on mono speech (+2.5,
  -2.9 and -3.2 %, Ogg included), the same in stereo, and 28.6 or less,
  97.5 and 162.3 on noise. The design's "VBR, the default `bitrate-type`"
  is not what `opusenc` does: its default is `constrained-vbr`. Setting
  `bitrate-type` to `vbr` would make the Standard and High steps of
  speech 1.71 and 1.63 times their targets in mono (164.3 and 260.5
  kbit/s) and 1.59 and 1.47 times in stereo, while noise falls 7 to 10 %
  below them; the steps would no longer say what a file costs. The
  recommendation is to keep the proposed bitrates, set no `bitrate-type`,
  and write "constrained VBR, the encoder's default" in the design. At
  32 kbit/s the two types give files of the same size to the byte on all
  four inputs.
- **`audio-type` voice at 32 kbit/s** changes the size by -1.1 % on mono
  speech, -0.8 % on stereo speech and below 1 % on noise. Size gives no
  reason to set it; whether it sounds better on speech is a perceptual
  question this record does not answer and makes no claim on.
- **Vorbis.** Monotone and distinct on every input: 60.2, 81.4 and 142.0
  kbit/s on mono speech. Its Speech step is only 10.5 % below today's
  default q0.3 and twice Opus's Speech step; that is the format's floor,
  not a wrong value, and the proposed qualities stand.
- **MP3.** Monotone and distinct: 65.5, 91.4 and 132.3 kbit/s on mono
  speech. V0 is 1.45 times V4 on mono speech and 1.52 times in stereo, so
  High is not a step without effect on size; whether it is audible on
  speech is again not judged here. V7 resamples to 32 kHz. The proposed
  values stand.
- **FLAC.** Level 8 makes speech 5.3 % smaller than level 5 (224.7
  against 237.2 kbit/s) and noise 0.05 % smaller, for 1.25 to 1.7 times
  the processor time: 0.0009 against 0.0007 s per audio second in mono,
  0.0025 against 0.0015 in the worst case, stereo noise. That is a quarter
  of a per cent of one hardware thread at most. Both levels are lossless.
  The recommendation is level 8 instead of the proposed 5, by the best by
  default of decision 0100: the smaller file costs nothing a recording
  could notice. Decoding cost was not measured.
- **MP3 needs `gstreamer1.0-plugins-bad`.** Its ID3 container is muxed
  by `id3mux` from that set; without it `encodebin` builds no stream and
  the recording fails at its start. `ci/host-setup.sh` installs only the
  base and good sets for the Sound Recorder and names MP3 among what they
  give, which holds for `lamemp3enc` and not for the muxer. One further
  run named the codec's caps as the container's too
  (`audio/mpeg,mpegversion=(int)1,layer=(int)3` for both, V4, mono
  speech): `encodebin` then picks `xingmux` (good set, rank marginal),
  with `id3mux` at its normal rank and with it lowered to none alike. That
  file (696,336 bytes) begins with an MPEG frame and carries a Xing
  header, which a variable-rate MP3 needs for its duration and for
  seeking; the `id3mux` file (697,216 bytes) begins with an ID3 tag and
  has no Xing header. Either the image carries the bad set for `id3mux`,
  or the MP3 profile names the codec's caps as its container and gives up
  the ID3 tag; this record measures both and chooses neither.
- **The steps are distinct everywhere.** The closest neighbours are
  Vorbis's Speech and Standard on mono noise (64.2 against 81.0 kbit/s, a
  factor of 1.26); every other pair differs by a factor of 1.35 or more.
- **Processor time decides nothing.** The dearest configuration, Vorbis
  on stereo, takes 0.016 s per audio second; Opus at 32 kbit/s costs 1.7
  to 2.6 times what it costs at 96 (0.0069 against 0.0032 on mono speech,
  0.0119 against 0.0045 on stereo noise), still about 1 % of one thread.
- **Stereo of one voice.** With the same signal in both channels, Opus
  and FLAC make the second channel free (within 0.5 %), MP3 costs 9 to
  16 % more and Vorbis 30 to 58 % more than mono. A recorder left on
  stereo with a single microphone therefore pays only in Vorbis and MP3.
- **Noise is not the ceiling of every coder.** It is for FLAC and for the
  stereo files, but for mono MP3 and mono Vorbis the synthetic speech
  needs more bits than pink noise (MP3 V7: 65.5 against 48.0 kbit/s),
  and Opus at 32 kbit/s stays below its target on noise. A perceptual
  coder spends its bits on tonal structure, which pink noise lacks.

## How to rerun

Make the four inputs with the commands under "Input and hardware";
rebuild `encode.py` and `run.py` from the method; run
`nice -n 19 timeout 1500 python3 -I run.py` and summarise its JSON lines
by configuration. The speech is the same file on every machine with
`espeak-ng` 1.52.0; the noise differs from run to run by well under 1 %
in the resulting sizes.

## Caveats

- No perceptual quality was judged: the record measures sizes, rates and
  processor time, not how the files sound.
- The speech is synthetic. A human voice in a room, with its background
  noise and reverberation, will give other bitrates, above all with the
  variable-rate encoders; the relative order of the steps is what this
  record establishes, not the absolute size of a real recording.
- The elements picked depend on the installed plugins. The missing
  `id3mux` was imitated by lowering its rank, not by removing
  `gstreamer1.0-plugins-bad`. Both leave no muxer above rank none for
  `application/x-id3`, but a host without the package was not tried.
- The machine was shared and the processor times are from one x86-64
  machine; on a slower processor they scale, but stay far below real time.
