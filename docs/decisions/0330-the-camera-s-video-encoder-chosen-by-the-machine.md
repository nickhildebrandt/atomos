# 0330 -- The Camera's video encoder is chosen by the machine: one table, the graphics processor first

**Date:** 2026-12-23 · **Status:** amended 2026-12-26 by 0399 (the table's
keys, the sound's encoder, the muxers); accepted: the graphics processor first,
H.264 with the consent, a free format without it, libvpx as the fallback,
by the owner's decisions of 2026-12-22 (23:43, D-20261222-2343; 23:46,
D-20261222-2346); no format setting and no kept camera mode by the
coordinator's ruling on archreview-r31 (R31-5, 2026-12-23) under the
owner's rule of 2026-12-23 02:51 (D-20261223-0251-3); the table's order,
the rule "a recording plays where it was made", the settings and the bit
rates the lane's (cameraencode, roadmap M22.299); what a project without
the consent records is the owner's question below; the settings left
out are the owner's to add back by his answer of 2026-12-24 (01:45,
D-20261224-0145-3, section 7), a block of its own · **Amends:**
[0266](0266-the-camera-s-second-slice.md) (its item 2's video formats and
the settings `video-format` and `camera-modes`),
[0223](0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md)
(its hardware encoders waiting for ME-4), the rulebook's R22.20 ·
**Paragraphs:** §3, §12 · [the port's
specification](../desktop/ports/camera.md) ·
[decision 0118](0118-one-consent-for-everything-proprietary.md) ·
[measurement 0164](../measurements/0164-the-camera-s-video-encoder.md) ·
[measurement 0185](../measurements/0185-the-camera-s-av1-encoder.md) ·
**Amended by:** [0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (the table's keys, the sound's encoder, the muxers)

> **Amended 2026-12-26** by
> [decision 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md)
> (the owner, 2026-12-26 22:40 and 22:50, D-20261226-2240 and -2250:
> atomos Media in GStreamer's place). The owner's order stands -- the card
> first, H.264 with the consent, a royalty-free format without it, libvpx
> on the processor as the fallback (D-20261222-2343) -- and the table's
> order with it. Its keys become libavcodec's encoders, in the confined
> worker `atomos-media-host`, with the Camera's port onto the engine (the
> brief uimediahost4, which deletes the GStreamer table in the same
> block): rows 1 and 2 `h264_vaapi`, 3 and 4 `av1_vaapi`, 5 and 6
> `vp9_vaapi` -- each low-power row the same encoder with its
> `low_power` option -- 7 `libvpx-vp9`, 8 `libsvtav1`. Point 2's "the
> registry has" reads "the worker's build has and the card's driver
> opens"; H.264's rows and AAC (point 6, FFmpeg's `aac` encoder) exist in
> the `_pool` build alone, under `proprietary: true`. MP4 is written in
> fragments by libavformat's MP4 muxer, `WebM` by its `webm` muxer.
> Point 3's post-processor and turning are libavfilter's in FFmpeg, whose
> named filters the build gives the converter alone: uimediahost4
> settles the Camera's turning, and a filter for recording goes to the
> coordinator first. The section
> on Q-653 below loses its premise: the royalty-free build decodes VP9
> and AV1 in every image with atomos Media, so a recording made without
> the consent plays on the machine that made it.

## Context

Until this block the Camera recorded VP9 by libvpx on the processor, or
AV1 by SVT-AV1 where the person chose it, always with Opus in `WebM`, and
never H.264 (0266). The owner decided on 2026-12-22: the Camera records
on the graphics card wherever it can, by `GStreamer`'s own VA-API
elements, unpatched -- H.264 in MP4 where the project consents to
patent-pool formats, since every device plays it, a free format
otherwise -- and libvpx on the processor stays the way for a card that
cannot (in his words, that is fine to bring in); a recording always plays
on the machine that made it. He asked for the recording to be adjustable
by the project's setting and the machine. On 2026-12-23 at 02:51 he ruled
that the desktop has no more settings than GNOME's, and a new one only for
a person's need; the coordinator applied it to the Camera's two settings
of the port's own, the video format and the camera modes (archreview-r31,
R31-5): the best format the machine encodes is taken by itself, and every
mode the camera has is offered in the app.

Three facts decide what a machine can do:

- **The consent decides the elements, not the program.** A project with
  `proprietary: false` installs `GStreamer`'s base and good sets alone
  (atomos-modules' `media`): the bad set depends on x265, `OpenH264`,
  FAAD2, libde265 and `VisualOn`'s AAC encoder, and the VA-API drivers --
  Mesa's and Intel's -- carry H.264 and HEVC in the same library
  (decision 0118). So without the consent the machine has neither
  VA-API, nor SVT-AV1, nor libaom, nor an AV1 or H.264 parser: of every
  video encoder Debian 13 ships, libvpx alone.
- **What plays is what is ranked.** The images rank libvpx's, `OpenH264`'s
  and libde265's decoders out of every player's choice (R22.18;
  `GST_PLUGIN_FEATURE_RANK` in the person's environment), and
  `decodebin3`, which `playbin3` and `GstPlay` decode through, takes no
  decoder below the marginal rank. With the consent, VA-API's and
  FFmpeg's decoders play H.264, VP9 and AV1; without it, nothing on the
  machine plays VP9, AV1 or H.264.
- **The card's encoders are registered by what the driver offers.**
  `GStreamer`'s VA plugin registers `vah264enc`, `vaav1enc`, `vavp9enc` and
  their low-power variants (`va...lpenc`, the fixed-function encoder) only for
  the codecs and entry points the card's driver has: the registry is the
  machine's real ability, read as the program runs.

## Decision

1. **One table, in the order it is preferred**
   (`atomos_camera_model::profile::ENCODERS`):

   | | Element | Codec | Who encodes | Container |
   |---|---|---|---|---|
   | 1 | `vah264lpenc` | H.264 | the graphics processor, low power | MP4 |
   | 2 | `vah264enc` | H.264 | the graphics processor | MP4 |
   | 3 | `vaav1lpenc` | AV1 | the graphics processor, low power | `WebM` |
   | 4 | `vaav1enc` | AV1 | the graphics processor | `WebM` |
   | 5 | `vavp9lpenc` | VP9 | the graphics processor, low power | `WebM` |
   | 6 | `vavp9enc` | VP9 | the graphics processor | `WebM` |
   | 7 | `vp9enc` (libvpx) | VP9 | the processor | `WebM` |
   | 8 | `svtav1enc` | AV1 | the processor | `WebM` |

   The card before the processor (the owner's order); on the card H.264
   first for the devices that play it, then AV1, smaller than VP9 at the
   same quality; a codec's low-power variant before its full one, as it
   spends the least power. On the processor libvpx before SVT-AV1, which
   costs two to two and a half times VP9's processor time for no smaller
   file (measurement 0185).
2. **The first row the machine encodes and plays.** As a video starts,
   the Camera takes the first row whose elements the registry has -- the
   encoder, its codec's parser (`h264parse`, `av1parse`), its container's
   muxer and, on the card, VA-API's post-processor -- and whose codec a
   decoder ranked for players takes. Where it plays none it encodes, the
   first it encodes records all the same, and the journal says it plays
   nowhere here; where it encodes none, no video is recorded and the
   person is told ("Could not record video"). Nothing is built or
   compiled for a project with or without the consent: the consent
   decides the elements, and the one table chooses among them. A decoder
   that takes only streams with an alpha channel (`vp9alphadecodebin`)
   plays no camera's video and does not count.
3. **On the card, the frames stay on the card.** VA-API's post-processor
   (`vapostproc`) takes the camera's frames in whatever memory they come
   -- system memory, a DMA-BUF, the card's own JPEG decoder's surfaces --
   hands the encoder its own surfaces and turns them by the camera's
   mounting there. Its `video-direction` is set only for a turned camera.
   Whether it turns is asked of it as a video starts: made ready, its
   driver open, it is set to the camera's direction and read back
   (`atomos_camera::pipeline::turns_by`); a driver that cannot turn by it
   puts the value back or has no such property, and there the card's rows
   are passed over for a turned camera, whose video the processor records
   and turns. On the processor the frames are
   brought to system memory and turned by `videoflip`, as before, and
   held in 8-bit I420 for the whole video
   (`atomos_camera_model::profile::PROCESSOR_FORMAT`): SVT-AV1 prefers 10
   bits, and a branch added to the running camera was reconfigured into
   them two seconds in, which restarted the encoder and changed its caps
   -- MP4's muxer refuses that once its header is written, and the video
   ended there.
4. **Each library is set in its own terms, from the model**
   (`Video::settings`), and applied by one function that reads each value
   by the property's own type and refuses a property the element lacks
   (`atomos_camera::pipeline::configured`): libvpx as measurement 0164
   chose; SVT-AV1 at preset 11 (0185); VA-API at the bit rate in
   kilobits and a key frame every two seconds, its rate control and speed
   the driver's defaults, which the laptop's measurement may change.
5. **The bit rate** is a tenth of a bit per pixel and frame for VP9 and
   AV1, as before, and half as much again for H.264, which needs about
   that much more for the same picture.
6. **The sound** is AAC by FFmpeg's encoder in MP4, which every device
   plays with H.264, where the machine has it -- it comes with the consent,
   as H.264 does -- and Opus otherwise, which MP4 holds too; Opus in
   `WebM`. **An MP4 is written in fragments** of a second, each with its
   own index, so that a recording cut short -- the program ended, the
   power lost -- plays up to its last second, as a `WebM` file does; a
   plain MP4's one index comes at its end, and without it nothing plays.
7. **No setting for it in this block.** The settings `video-format` and
   `camera-modes` are removed with their row and their tests: the format
   is the machine's best, and a camera's resolution and frame rate chosen
   in the preferences hold while the window is open, every mode the
   camera offers being offered. Upstream's `enable-hardware-encoding`
   stays untaken: the card is always used where it can be. Two of the
   owner's words met here: on 2026-12-22 (23:46, D-20261222-2346) the
   recording was to be adjustable by the project's setting and the
   machine; on 2026-12-23 (02:51, D-20261223-0251-3) the desktop has no
   more settings than GNOME's, and a new one only for a person's need,
   which the coordinator applied to the Camera's two settings (R31-5).
   Left out by that, and named so that none is lost: a quality in steps,
   each with the size a minute of video takes; the bit rate; the sound's
   codec, its quality and its channels; the card or the processor; and an
   "Advanced" step for the rest. The owner was asked which of them a
   person needs (fragen-an-nick, F5, the recommendation: the Camera
   chooses by itself). **He answered on 2026-12-24 (01:45,
   D-20261224-0145-3), against the reduced settings:** every sensible
   setting the machine can really do -- the format, the resolution, the
   frame rate, the quality in steps, the sound's quality, the picture's
   format and quality -- with "Automatic (recommended)" first, and beside
   each choice one plain sentence on its effect on quality, size and
   processor load, with the size a minute takes and whether the graphics
   card does the work; no codec switches (profile, key frame distance,
   rate control). The wording and the component that explains a choice
   are the Converter's too: they are built once, on `atomos-encoding`,
   the one catalogue of encodings the Converter's design plans (roadmap
   M22.213), whose first user the Camera's settings are -- the next block
   of this lane, not this one. Until then the table of this decision is
   the Camera's, and it becomes that catalogue's.
8. **The journal says the choice** as each video starts, for example `a
   video: H.264 and AAC in MP4, encoded by vah264lpenc on the graphics
   processor`, and a warning where the machine plays it nowhere.

## What remains impossible, and the owner's question (Q-653)

Without the consent, on Debian 13's packages, a recording cannot play on
the machine that made it: libvpx's VP9 is the only video the machine
encodes, and nothing there is ranked to decode it. The card encodes
nothing either: its VA-API driver is refused with H.264 in it. The table
records VP9 all the same and the journal says so; the person is not yet
told. The owner decides one of:

- **(a) libvpx's decoder plays the Camera's own VP9** where the project
  does not consent: R22.18 relaxed for that case alone. One line in
  `media`, nothing installed; VP9 then plays here and on every other
  device. Recommended: libvpx is free software of no patent pool, the
  stream is the machine's own camera's, and the rule's aim -- the card's
  or FFmpeg's decoder where there is one -- is unchanged with the consent.
- **(b) atomos builds SVT-AV1's and dav1d's elements** (or adopts rav1d,
  roadmap's 10-rav1d) outside Debian's bad set, so that AV1 records and
  plays without the consent; a build and an element to keep.
- **(c) Mesa's VA-API driver built with the free codecs alone**
  (`-Dvideo-codecs=av1dec,av1enc,vp9dec`), so that the card records AV1 or
  VP9 without the consent; atomos building Mesa.
- **(d) Theora in Ogg**, which the base set encodes and plays: it plays
  here, but browsers have dropped it and its picture is far worse at the
  same size.

## Consequences

- The model chooses, the program asks the registry: every combination of
  the consent, the card's encoders and the machine's decoders is a test
  of the model's; a window test records with whatever the machine has,
  with VP9's decoders and then AV1's ranked out, and with no encoder at
  all; a pipeline test records with every row the machine has and with
  MP4 and AAC, and an MP4 copied while it records -- a recording cut off
  -- plays from its first frame at the time zero up to its last fragment.
- The measurement the brief asks for -- processor time, power, frames
  dropped and the picture's quality at the same size, the card against
  libvpx -- is the test laptop's, which belongs to QA: it waits for a run
  of the laptop's lane (roadmap M22.299). Until then the table's order and
  the VA-API settings are the lane's reading of the owner's order, not a
  measurement. M22.299 stays open until the laptop has recorded a video
  by its card and played it, in the laptop lane's next round, before
  2026-12-31 (the coordinator's ruling on this block's review, item 7):
  no build machine has a card, so the card's path is untried until then.
- **The next row where one fails before its first frame.** The table is
  asked of the registry once a video starts, and every row the machine
  has is kept in its order, those that play first
  (`atomos_camera_model::profile::encoders`). A row that is registered but
  fails before anything reached its file -- a size its encoder refuses, a
  frame its post-processor cannot take, caps its muxer refuses -- gives
  way to the next, and the journal says which failed, why and which
  records instead; the person sees one video, by the next row, and no
  empty file is left. Only where none is left is the person told. A
  failure after the first frame fails that video, what was written of it
  kept, said as any failed recording. The branch's failure is its own:
  the tee hears the buffer it handed the branch as taken
  (`atomos_camera::pipeline::shielded`) while the branch says the failure
  on the bus at once, so the camera's stream and its viewfinder go on; and
  the recording's file takes no part in the pipeline's preroll, since a
  branch that never wrote a frame would otherwise hold the whole camera
  paused until it is taken away. A person never ends without a video where the
  processor could have made one.
- The Camera's preferences lose the video format's row and gain nothing:
  the help page says what is recorded and why.
- The Sound Recorder keeps GNOME Sound Recorder's own settings -- the
  format, its quality and the channels -- and records sound alone, which
  no graphics processor encodes; it lacks nothing of this. The screen
  recording (R21.5) is the compositor's and not yet built: it takes this
  table's rule -- the card first, a recording that plays where it was
  made -- when it is (roadmap M22.13).
