# 0399 -- atomos Media: one media engine of atomos's own, in Rust on FFmpeg's codecs, in place of GStreamer

**Date:** 2026-12-26 · **Status:** amended; accepted: atomos's own media engine in
GStreamer's place, its codecs from FFmpeg where the study confirms it the
best basis, and its name, the owner's (voice, 2026-12-26 22:40,
D-20261226-2240; in writing 22:50, D-20261226-2250); FFmpeg confirmed by the
study ownmedia's measurement, the condition -2240 set; the binding's grant
under the owner's rule for C libraries (D-20261222-2036), the patent-pool
codecs as a second build under a name of their own (Q-650 for FFmpeg),
software-decoded pictures as `wl_shm` buffers, and "media" for sound and
video alone, the coordinator's rulings on the study's four questions
(2026-12-26 23:11, D-20261226-2311); the own AV1 element's end by -2240
with the owner's bar kept, the coordinator's ruling (below); the architecture's details the
study's, recorded by the block mediarecord · **Paragraphs:** §3, §4, §11,
§12 · **Evidence:** the study ownmedia (its report of 2026-12-26; the
prototype, the corpus and every run's raw line kept outside the
repository); for the amendment of 2026-12-27 the study mediaediting
(its report of 2026-12-27; its raw lines kept outside the repository) · roadmap M22.214 · [Q-650](../QUESTIONS.md), Q-653 ·
**Amended by:** the owner's decisions D-20261227-0900, D-20261227-0926-4,
D-20261227-1526-40, D-20261227-1526-41 and D-20261227-1555-4 (2026-12-27,
quoted in the amendment after point 12); [0421](0421-one-picture-library-of-atomos-s-own.md)
(point 4: FFmpeg's native decoders read GIF, AVIF, HEIC and the rare
still formats in the worker); the owner, 2026-12-29 (D-20261229-1147-10,
roadmap M3.356: point 8's consent gone, below); the block ffmpegone,
2027-01-01 (D-20261229-1147-10 and D-20261230-0011-2: one FFmpeg build;
fmt-1 and fmt-2: file playback's formats; amendment of 2027-01-01) ·
**Supersedes in part:**
[0111](0111-the-sound-recorder-records-through-gstreamer.md) (its means:
GStreamer by `gstreamer-rs`) · **Amends:**
[0118](0118-one-consent-for-everything-proprietary.md) (the named list's
FFmpeg, GStreamer's sets),
[0138](0138-alarms-ring-in-a-service-of-the-person-s-and-the-machine-wakes-by-a-broker.md)
(the alarm's sound),
[0143](0143-the-sound-recorder-s-capture-settings.md) (the microphones'
list, the encoders' settings, the MP3 file's header),
[0220](0220-the-media-stack-is-a-module-of-its-own.md) (points 1, 5 and
6), [0223](0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md)
(the Camera's pipeline), [0266](0266-the-camera-s-second-slice.md) (points
2 and 9, the microphones' reader),
[0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
(points 6 and 11), [0311](0311-no-plugins-and-no-webassembly.md) (§3's
count; GStreamer's elements), [0318](0318-one-build-for-every-image.md)
(point 7, for FFmpeg),
[0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md) (the
table's keys, the sound's encoder, the muxers), the rulebook's R22.18 and
R22.19 (rewritten) and R22.1 and R6.3 (the exceptions named), CONTRIBUTING
§3 and §15 (the exception of `atomos-media-codec`)

> **Amended 2026-12-29** by the owner (D-20261229-1147-10; roadmap
> M3.356, block closedparts; [decision
> 0118](0118-one-consent-for-everything-proprietary.md) superseded in
> part): no project consents to the proprietary parts any more; every image
> carries the codecs its hardware and its programs need, and building it
> agrees to their terms. Point 8 loses its reason: there is no
> `proprietary: false` whose image the `_pool` build would have to stay out
> of, and no format is refused by the consent's name. Whether FFmpeg stays
> two builds or becomes one with every codec in it is the briefs
> 01-ffmpegrecipe's and uimediahost1's to settle under decision 0318 (one
> content per name); until then point 6's "follow the consent" reads
> "are decoded on the card where its driver can".
>
> **Amended 2027-01-01** (block ffmpegone; D-20261229-1147-10 and
> D-20261230-0011-2): the choice is made -- FFmpeg is one build with every
> codec in it, under its own library names; no `_pool` build and no second
> worker (the amendment of 2027-01-01 below).

## Context

On 2026-12-26 the owner ordered research into an atomos free of GLib,
GIO, GStreamer and the desktop's other C bindings (22:24,
D-20261226-2224), and while it ran decided the media half: "atomos gets
its own media engine in Rust in place of GStreamer, with the codecs from
FFmpeg where the study confirms it as the best basis; it carries a name of
its own (atomos Media until a better one)" (22:40, D-20261226-2240),
confirmed in writing at 22:50 (D-20261226-2250). It reopens the owner's
decisions of the evening of 2026-12-22, which kept GStreamer in a chain
atomos builds and did not take libmpv (D-20261222-2333 and
D-20261222-2334; the playbackengine block's draft 0272, which never
reached `develop`).

The study ownmedia built a prototype -- a confined worker that reads the
file and decodes with FFmpeg 9.1 and dav1d 1.6.0, built minimal from the
official releases and unpatched, and a player in Rust that keeps the clock
and schedules the pictures -- and measured it against Debian 13's
GStreamer 1.26.2 on the playbackengine block's corpus, on one build VM,
each run confined to 512 MiB and 4 cores. The GStreamer column is the
explicit graph, 0272's form, with Debian's decoders -- AV1 by libaom, as
Debian 13 has no dav1d element, and the other video codecs by gst-libav on
Debian's FFmpeg 7.1.5 -- but for seeks and real time, which are
`playbin3`'s:

| | atomos Media's prototype | GStreamer |
|---|---|---|
| 2,520 mutated files: stalls | 0 | 68: 54 on libaom's AV1, 14 without AV1 |
| 80 broken files: stalls | 0 | 3 |
| 27 valid files ended | 27 | 27 |
| accurate seeks right, 60 per file | 60 of 60 on all 16 video files, HEVC's open GOP and MPEG-TS included, again on a fresh set of targets | `playbin3`: HEVC 36-41; MPEG-TS 0; Ogg Theora hangs |
| video decoding's processor time, 1080p30 | 9-36 % less (AV1 33-36 % less than libaom, 2.9 times faster) | the reference |
| first picture, cold, the worker's start included | 11-28 ms | 17.7-92 ms (Theora 17.7, AV1 25-27, gst-libav's files 54-92) |
| memory, 1080p | worker 43-82 MiB, player 8 MiB | 55-217 MiB in one process |
| libraries loaded for a video | 3 (FFmpeg linked statically in the lab) | 42-191 |
| 1080p60 in real time, at a load of twice the core count | H.264, HEVC, VP9 1,200 of 1,200 in 20 of 21 runs; AV1 1,196-1,199 | `playbin3`: AV1 on libaom 986-1,117, frames up to 436 ms late |

Two of these figures are not the engine's own, as the study says: AV1's
lead is dav1d's over libaom, which any dav1d-based GStreamer would share;
and almost all of the other codecs' lead in processor time is FFmpeg
9.1's over 7.1.5 -- the engine itself is within 0-5 % of FFmpeg's own
decoder. What is the engine's own is the stalls, the seeks, the start, the
memory and the libraries. Five faults injected into the worker -- a memory
fault, a hang, garbage on the socket, a slot outside the pool, a stride
past the slot -- were each named by the player, which started one new
worker at the position and played the file to its end, 60 runs of 60.

Rust's container readers were measured on the same mutants: Symphonia
never panicked or hung but ended 1,009 files against libavformat's 2,008,
and reads no MPEG-TS; mp4parse passes sample sizes of gigabytes
unchecked. Since the worker confines libavformat as it confines the
codecs, a Rust reader would gain no boundary and lose half the damaged
files. No pure-Rust decoder of quality exists for H.264, HEVC or VP9.

What gets worse, as the study says it: an `unsafe` binding of atomos's
own to a large C library, where GStreamer's lived in a foreign crate;
about 68 work-days of engine blocks (76 with the Video Player) -- on the
rows both ways needed, 66 against about 46-51 for GStreamer's way, which
would have kept GLib in the image; the clock, the sound card's
stream, time-stretching with the pitch kept, side subtitles and the
camera's capture written by atomos; FFmpeg's yearly change of its binary
interface; Theora at 16 % more processor time than libtheora, though 2.6
times faster in wall time, and sound-only files at 19-34 % more, mostly
the worker's start.

## Decision

1. **One engine.** atomos Media is atomos's one media engine: playback,
   capture, recording, conversion and short sounds, for every program of
   atomos's own that plays or records sound or video -- the Video Player,
   the Sound Recorder, the Camera, the Clocks and their alarm service,
   screen recording, Files' converting and its video thumbnails.
   GStreamer, its GLib and its plugin sets leave the media path. Chromium
   keeps the media it bundles (D-20261224-0138-4) and is untouched.
2. **Four crates, each one job** (§5's direction; Q-497's one
   responsibility per program):
   - `atomos-media`, the engine: a library in the app's own process, safe
     Rust with `#![forbid(unsafe_code)]`, linking no codec; the memory
     map of the frame pool and the descriptors it passes are
     `atomos-syscall`'s. It keeps the clock -- the sound card's, from
     PipeWire's graph position and delay -- schedules the pictures to it,
     seeks, chooses tracks, sets the volume and the speed with the pitch
     kept, reads side subtitles in Rust, bounds a stall, and turns a worker's end or silence into a named
     error and one restart at the position. An accurate seek re-seeks
     from up to 16 s back; past that it shows a later frame and says the
     seek was inexact. atomos's own short sounds -- the bell, the alarm,
     feedback -- are its module `sounds`: PCM held in memory and played by
     role, with no codec and no worker (the brief 04-soundevents).
   - `atomos-media-host`, the worker: one confined process per app
     instance, never a shared daemon (Q-497), started through
     `atomos-confinement`'s helper start. It is roadmap M22.214's one
     confined media worker: the player's decoder and the converter's
     worker are one program with a plan per purpose.
   - `atomos-media-protocol`, the messages between the two; the app
     trusts no number the worker sends -- a frame's slot, size, stride
     and height are checked against the pool before use.
   - `atomos-media-codec`, the one binding to FFmpeg (point 5).

   Sound and camera capture happen in the app, through `atomos-pipewire`'s
   stream client ([decision 0332](0332-atomos-pipewire-the-one-native-protocol-client.md);
   Q-593: PipeWire alone), and enter the worker as samples or frames; the
   worker holds no PipeWire socket.
3. **Every byte a demuxer or a decoder reads is read in the worker
   alone.** The worker is handed descriptors -- the file or the output,
   its socket pair, the app's frame pool (a memory file the app made and
   sealed), and a render node only for VA-API -- and no path, no network
   and no PipeWire socket. It confines itself before it reads a byte:
   limits, no new privileges, a Landlock domain without paths whose scope
   keeps every other process out of its reach, a seccomp allow-list.
   libavformat reads through I/O callbacks over the descriptor, with no
   protocol of FFmpeg's. A picture crosses as one message and a slot of
   the pool; its bytes stay in the pool. A crash or a hang of the worker
   costs a moment, never the app. Two readers in the app are atomos's
   own Rust and decode nothing: side subtitles, read as text
   (D-20261222-2335), and the metadata engine's walkers of ISO BMFF and
   Matroska, which read and write tags.
4. **FFmpeg, built by atomos.** The codec and container basis is FFmpeg's
   libavcodec, libavformat and libavutil, with libswresample, which
   FFmpeg's own Opus decoder needs -- the four libraries of playback,
   recording and capture -- built by atomos from FFmpeg's signed official
   release, unpatched and linked dynamically
   ([decision 0300](0300-the-exit-from-debian.md)), under the LGPL 2.1 or
   later alone (no `--enable-gpl`): every component off
   (`--disable-everything --disable-autodetect`), no programs, no network,
   no `libavdevice`, and only the components listed turned on. libswscale
   and libavfilter, with exactly the named filters, serve the converter
   and libswscale the video thumbnails, never playback. FFmpeg
   decodes and encodes no still picture: a camera's MJPEG, stills,
   thumbnails and covers are atomos-picture's and atomos-picture-write's
   ([decision 0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
   point 7; decision 0235). The first list is the study's, less its
   side-subtitle demuxers (side files are read in the app) and with the
   FLAC muxer the recorder needs: the decoders
   of H.264, HEVC, VP8, VP9, AV1 (by dav1d), Theora, AAC, Opus, Vorbis,
   FLAC, MP3, ALAC, PCM and embedded text subtitles; the demuxers of MP4
   and MOV, Matroska and WebM, Ogg, MPEG-TS, FLAC, MP3, WAV and AAC; their
   parsers; the encoders libopus, libvorbis, FLAC, LAME, VA-API's,
   libvpx's VP9 and SVT-AV1; the muxers of Ogg, WebM, fragmented MP4,
   FLAC and MP3 -- H.264's, HEVC's and AAC's decoders, parsers and
   encoders in the `_pool` build alone (point 8). The component list is
   one file of the recipe (the brief 01-ffmpegrecipe), reviewed as a
   dependency (§4): each component added names the purpose that needs it.
   The configure line of each build is published with it, as the LGPL
   asks of a library linked dynamically; the converter's software H.264
   encoder stays decision 0296's open matter (no x264, no x265).
   **AV1** is dav1d, built by atomos unpatched, through libavcodec's
   `libdav1d` decoder with dav1d's own frame threads; on the graphics card
   through FFmpeg's `av1` decoder with VA-API. The encoders' libraries --
   libopus, libvorbis, LAME, libvpx, SVT-AV1 -- are atomos's recipes as
   well; libvpx encodes only, never plays (D-20261222-2339). A third build,
   `_corpus`, adds BSD-licensed encoders the test corpus needs; it is
   built on the build VMs for atomos-testkit's corpus generator alone and
   carried by no image.
5. **The binding, `atomos-media-codec`: an exception of CONTRIBUTING §3,
   named by its crate.** The one crate whose `unsafe` touches FFmpeg, in its `raw`
   module (`src/raw/`, one `#[allow(unsafe_code)]` as §3 asks), in
   exactly five submodules:
   - `ffi`: the declarations, generated from the headers of atomos's
     build for the symbols its `bindings.list` names by `cargo xtask
     binding`, the one generator of every C library's binding (§3),
     checked in and written again by the `deps` stage, which fails a file
     that differs by a byte; layout tests on; a libavcodec major other
     than the pinned one refused at build;
   - `io`: the read, write and seek callbacks over a descriptor the
     caller owns;
   - `frame`: a frame's planes as bounded slices borrowed from the frame,
     their sizes from `av_image_fill_plane_sizes`;
   - `pool`: `get_buffer2` into the caller's shared memory, so that a
     decoder that renders directly writes into the slot the compositor
     reads;
   - `hardware`: a VA-API device from a render node's descriptor, and a
     frame's DRM PRIME descriptor read into a description it owns.

   Granted by the owner's own engine in GStreamer's place
   (D-20261226-2250), his codecs from FFmpeg where the study confirms it
   (D-20261226-2240) and his rule that a yes to a C library is a yes to
   its one checked binding, generated and wrapped once
   (D-20261222-2036) -- the coordinator's ruling of 2026-12-26 23:11
   (D-20261226-2311). Anything past the five submodules -- a sixth, a
   second crate, a C shim -- goes to the coordinator before it is built.
   The crate denies `unsafe_op_in_unsafe_fn`.
   Every `unsafe` block names its preconditions (identifier MC), each
   held by a test (C-UNSAFE-2); the crate's fuzz target drives its safe
   interface, and the corpus gate drives the worker. Every other crate of
   atomos Media forbids `unsafe`. In an image only the worker depends on
   it -- `atomos-media-host`, and the same program linked to the `_pool`
   build; on the build VMs test code may too: atomos-testkit's corpus
   generator, linked to the `_corpus` build, and the metadata engine's
   decoding oracle (the brief 05-metadataaudio).
6. **Hardware first.** Decoding goes to the graphics card through
   FFmpeg's VA-API hardware acceleration, Intel's driver and Mesa's; its
   frames are exported as DRM PRIME DMA-BUFs and handed to the compositor
   as they are, with no copy and scan-out possible. Each driver's
   patent-pool formats follow the consent (decision 0118), Mesa's by
   Q-650's half for Mesa, still open; VP9 and AV1 decode on the card
   either way. The worker's confinement has not yet run against a real
   driver; the test laptop's run is its first. Vulkan Video through
   FFmpeg is the later single way for every vendor. NVIDIA's own driver
   stays out (Q-072).
7. **Software-decoded pictures as `wl_shm` buffers.** A software decoder
   writes into a slot of the app's frame pool -- directly where it renders
   directly (point 5's `pool`; H.264's, HEVC's and VP9's decoders), by
   one copy into the slot otherwise (dav1d's; 10-bit pictures, which the
   compositor takes in another layout) -- and the slot reaches the
   compositor as a `wl_shm` buffer, which the compositor uploads once per
   frame. Not `/dev/udmabuf`: it would open a new door into the kernel to
   every program that shows video (the coordinator's ruling, 2026-12-26
   23:11: not before it is measured). The block uiexternalsurface
   measures the upload and the 10-bit layout on the test laptop (the
   study's estimate: about 12 MB a 2160p frame, 750 MB/s at 60 frames a
   second), and the coordinator puts it to the owner if a person would
   notice it.
8. **The consent, by two builds, each built once** (Q-650, for FFmpeg; the
   coordinator's derivation, 2026-12-26 23:11, D-20261226-2311):
   [decision 0118](0118-one-consent-for-everything-proprietary.md) keeps
   the patent-pool codecs out of a project that says `false`;
   D-20261222-2343 wants a royalty-free format there; [decision
   0318](0318-one-build-for-every-image.md) wants one content per name.
   So two names, each built once for every image that carries it:
   - `libav*`, royalty-free -- VP8, VP9, AV1, Theora, Opus, Vorbis, FLAC,
     MP3, ALAC, PCM and the subtitles -- with the worker
     `atomos-media-host`, in every image with atomos Media;
   - `libav*_pool` (FFmpeg's `--build-suffix=_pool`), which adds H.264,
     HEVC and AAC -- their decoders, parsers, VA-API acceleration and
     encoders -- with its worker `atomos-media-host-pool`, linked to it,
     in an image under `proprietary: true` alone.

   An image under `proprietary: true` carries both, and its programs
   start the `_pool` worker; elsewhere they start `atomos-media-host`.
   Without the consent the three formats are refused by name
   (D-20261222-2340), as "H.264 is not played under `proprietary:
   false`", and the rest of the file plays. Which worker an image's
   programs start is said in one place by the image's composition; the
   engine never probes the file system for a worker and falls back (the
   briefs 01-ffmpegrecipe and uimediahost1 settle the place).
9. **No registry, no autoplugging, no plugins.** The build's component
   list is the allow-list, as Chromium's is: what is not built cannot be
   reached. A profile per purpose refuses by name what its purpose does
   not take. FFmpeg loads no module at run time; decision 0311 holds
   unchanged.
10. **AV1's bar stays.** A GStreamer element has no place where
    GStreamer is gone, so atomos's own AV1 element falls by
    D-20261226-2240; the owner's bar in D-20261225-0922 does not fall.
    AV1 in software stays "optimised to the utmost, at least as good as
    the project's own, better if possible", now asked of dav1d in atomos
    Media's worker and tested against the project's element,
    gst-plugins-rs's `dav1ddec` (measurement 0236, on the av1element lane,
    not on `develop`), by the corpus gate (the brief 02-mediacorpus): no
    stall, the seeks exact, real time at 1080p60, the processor time
    against `dav1ddec`'s. The study did not measure against it. Its
    output without a copy -- direct rendering into the pool's slots -- is
    the later improvement D-20261225-0926-4 named.
11. **The name.** atomos Media; its crates `atomos-media`,
    `atomos-media-host`, `atomos-media-protocol` and
    `atomos-media-codec`. In atomos's texts "media" means sound and
    video; disks, sticks and cards are "removable storage" (the
    coordinator's ruling, 2026-12-26 23:11). The storage texts that still
    say "removable media" or "foreign media" are listed below for the
    rulebook's owner; none is rewritten here.
12. **No interim** (D-20261226-1701). Each app keeps its GStreamer code
    until its port lands on the engine, and the port deletes it in the
    same block: never a GStreamer path beside an engine path for one app.
    The last block, gstreamerexit, removes every GStreamer package, rank,
    claim and tool and adds the hard check that no crate depends on a
    GStreamer binding and that no file of an image links GStreamer.

> **Amended 2026-12-27** (the owner, dictated in the chat at 09:00,
> D-20261227-0900: "atomos Media must be able to carry a complex video
> editor the owner plans to build one day: full-featured beyond
> playback, and laid out from the start in performance, extensibility
> and design so that such an editor can stand on it; world class is the
> measure"; and at 09:26, D-20261227-0926-4, quoted at items 9 and 10;
> the coordinator's rulings on the study's questions, 2026-12-27 (intake
> mediaeditingintake); the owner's answers to the study's three
> questions, dictated in the chat at 15:26 and 15:55, D-20261227-1526-40,
> D-20261227-1526-41 and D-20261227-1555-4, quoted at the items they
> answer; the study mediaediting, its report of 2026-12-27 and its raw
> lines, kept outside the repository). The editor itself is planned
> (item 10), its blocks briefed when the engine's have landed. What
> changes now, so that nothing built for playback is thrown away when
> the editor comes -- "item" names this amendment's items, "point" the
> record's points above:
>
> 1. **Exact time.** Every time in atomos Media is an exact rational
>    number of seconds: a frame's or a sound block's ticks over its
>    stream's time base, a composition's over its own; never a
>    floating-point number; a time turned into a frame or a sample names
>    its rounding. Point 2's protocol carries ticks and time bases.
> 2. **One worker per source.** Point 2's "one confined process per app
>    instance" reads: one confined worker for every source an app
>    instance opens -- a player one, an editor one for every file on its
>    timeline -- never shared between app instances, never a daemon
>    (Q-497). The app's engine gives every worker its threads and slots
>    from one budget. Measured: a worker costs about 5 MB before decoding
>    (0.9 MB private, on a statically linked lab build; the product's
>    dynamic link measured by uimediahost1); one per source confines a
>    file to itself.
> 3. **Source, plan, renderer, playback.** atomos-media separates a
>    *source* (one file in its worker: frames and sound by exact time,
>    seeks, read-ahead bounded by a credit and by its slots; no clock)
>    from *playback* (the clock, the schedule, sound out, the picture
>    sink), which plays a *composition*: a plain value of tracks of
>    clips, gaps, transitions, nested compositions and generated items,
>    with parameters constant or keyed at exact times, holding no file
>    and no handle, so that an edit is a new value and undo a list of
>    values. A player plays a composition of one clip. A pure *plan* says
>    what a composition shows at a time, or that one source's frame
>    passes through untouched.
> 4. **One renderer.** A crate of its own, `atomos-media-render`, safe
>    Rust on atomos-graphics, draws a plan on the graphics card, in
>    linear light in half floats (32-bit floats where an export asks),
>    and does every pixel operation of a composition atomos Media draws:
>    scaling, cropping, rotation, colour conversion, and later effects,
>    transitions and titles. A frame that passes through is not drawn:
>    the player's zero copy and scan-out stay as point 6 says. The
>    renderer runs in the process that draws the composition: an app, or
>    for the converter the convert purpose's worker (the owner,
>    2026-12-27 15:26, D-20261227-1526-40: "The converter's confined part
>    uses the graphics card (med-1); FFmpeg's resampler is used with its
>    small unsafe module (med-2). The way we do media may always be
>    criticised."); so point 3's "a render node only for VA-API" reads "a
>    render node for VA-API and, in the convert purpose, for the
>    renderer, also where it decodes in software", its EGL context made
>    before the worker confines itself; point 2's one worker program
>    links the renderer, made only in the convert purpose. A recording
>    program converts and turns its frames by the renderer before the
>    encoding worker takes them; a quarter turn is the container's
>    display matrix where the container has one (MP4), drawn only where
>    it has none (WebM) (the coordinator's ruling (h)). The converter is
>    an export of a one-clip composition; an export copies the packets of
>    every range that passes through untouched and re-encodes only the
>    groups of pictures at its cuts (smart cut). Point 4 changes:
>    **libswscale is not built** (the coordinator's ruling (a): one pixel
>    path, D-20261226-2153); libavfilter is built only for the ready-made
>    stages a source needs before anything is composed -- `bwdif` and
>    `deinterlace_vaapi`, and the HDR conversion of D-20261225-0427-4 --
>    with `buffer`, `buffersink` and `format`; a video thumbnail is
>    converted out of YCbCr by atomos-colour and scaled by
>    atomos-resample, the one resampler. The muxers gain `matroska`, for
>    the export: WebM is a subset of Matroska, and libavformat writes
>    both with one writer, WebM's the stricter list (the coordinator's
>    ruling of 2026-12-27 on coretech-r20; D-20261227-0926-4). Point 2's
>    four crates are five, the renderer the fifth, and point 11's names
>    gain `atomos-media-render`.
> 5. **Pictures keep their depth and say their colour.** Point 7 reads: a
>    frame keeps its decoder's depth and layout (8 to 12 bits; planar, or
>    P010 from VA-API), described in its event with its colour
>    description of ITU-T H.273 (matrix, range, primaries, transfer,
>    chroma siting); nothing in the worker lowers a depth or converts
>    colour; a slot is sized for its stream's format. The surface hands
>    matrix and range to the compositor by `color-representation-v1`.
>    Colour transforms have one owner, atomos-colour. The working space
>    is linear BT.709, and HDR output stays out (D-20261225-0414-6, and
>    D-20261227-1526-28, which the register reads as "Colours are shown
>    rightly on strong displays automatically, HDR content too, quick,
>    safe and stable (r80-5); HDR output itself stays out"): an HDR
>    picture shown -- in playback and in an editor's preview -- reaches
>    the working space by atomos-colour's one mapping of HDR content to
>    an ordinary panel (the brief screencolour), never as HDR output.
>    The converter's HDR path is the coordinator's open reading: whether a
>    conversion may take atomos-colour's one mapping beside FFmpeg's
>    ready-made filter, a source stage of the worker (D-20261225-0427-4
>    as decision 0399 reads it), is a reading of D-20261225-0427-4 against
>    D-20261227-1526-28 that the coordinator makes (the brief 05-tonemap).
> 6. **Sound at one rate.** The worker hands sound in 32-bit float at the
>    rate and channel layout its playback asks (the engine's `Playback`,
>    item 3), converted by atomos Media's one sample-rate conversion,
>    libswresample through atomos-media-codec (built for the Opus decoder
>    already), its first sample exact and the codec's delay removed; the
>    engine mixes in 32-bit float at that rate and hands PipeWire one
>    stream at the rate it asks, so PipeWire converts nothing in the
>    usual case. libswresample's calls are a sixth submodule of point
>    5's `raw` module, past point 5's five: the owner's answer to med-2
>    (D-20261227-1526-40, quoted at item 4). The block
>    samplerateconversion names it, its name passing the rulebook, builds
>    it, each `unsafe` block with its precondition and test as point 5
>    asks, and counts it in CONTRIBUTING §3; anything past the six goes
>    to the coordinator before it is built.
> 7. **Extensible without plugins** (0311 unchanged): an effect, a
>    transition or a generator is a module of the renderer, in a folder
>    of its own, with typed parameters, its program and a reference model
>    its tests alone use, listed by one registration from which an
>    editor's controls derive; looks are data (3D LUTs, presets, title
>    templates) read by atomos's own checked readers; a format is a
>    component line of the recipe with its purpose and a row of the
>    corpus generator.
> 8. **Proxies** are renditions the converter writes with every frame's
>    time kept and every frame a key frame; a composition names one
>    beside its source, and the renderer takes it for preview.
> 9. **At least as good as GStreamer in every case** (the owner, 09:26,
>    D-20261227-0926-4: "atomos Media gets every optimisation and is at
>    least as good as GStreamer in every case, special formats included,
>    better wherever possible"): sound goes through the app's pool as
>    pictures do, in blocks of about 100 ms converted by the one
>    sample-rate conversion of item 6, never as a message's payload;
>    every decoder runs with the threads its purpose needs from the app's
>    one budget; the corpus gate compares every format's processor time
>    with GStreamer's, recorded once as ratios to FFmpeg's own `ffmpeg`
>    program on the same files (AV1 with `dav1ddec`'s, point 10), and is
>    red where atomos Media's ratio is worse beyond the runs' spread; no
>    GStreamer runs in a check after it leaves atomos. Theora and raw
>    FLAC files, which the study measured worse (9-22 % and 14 % more
>    processor time), are held to the same bar with no exception, by the
>    owner's answers to med-3 (15:26, D-20261227-1526-41: "Video is
>    encoded on the graphics card whenever it can be, and nowhere may
>    atomos fall behind GStreamer: so H.264 is also written without a
>    card (h264-1), and Theora and raw FLAC must become as quick as
>    GStreamer's (med-3)."; 15:55, D-20261227-1555-4: "All codecs by one
>    clean way: FFmpeg's official release, unpatched. Theora and FLAC at
>    least as fast as GStreamer, better if possible. An AV1 decoder of
>    our own is not kept beside it unless it is better."): the block
>    mediaspeed names each cause by measurement and mends it within
>    FFmpeg's official release, unpatched. The converter's software
>    H.264 encoder, which point 4 left decision 0296's open matter, is
>    to be built by that answer (h264-1); which one is open: the block
>    transcoder compares the encoders atomos may ship and brings its
>    choice to the coordinator before it is built, and until the
>    coordinator rules point 4's LGPL build ("no x264, no x265") stands.
> 10. **The editor is a core task** (D-20261227-0926-4: "a full, fast
>     video editor with all core functions is planned on it from the
>     start as a core task"): its blocks are planned after the engine's,
>     on the engine's composition, renderer and workers -- roadmap
>     M22.640 to M22.660 the core editor and M22.661 to M22.664 beyond
>     it (the study's blocks E1 to E25), each briefed when the engine's
>     blocks have landed (the coordinator's ruling (d)); the engine's new
>     blocks are M22.637 (colourmatrix), M22.638 (graphicsmedia) and
>     M22.639 (mediarender1).
>
> **Consequences:** mediaengine1 and mediaengine2 carry the time, the
> source and playback split, the composition with clips and gaps, the
> plan and the mix; uimediahost1 the protocol's ticks, layouts, colour
> descriptions, credits and the sound ring; the block
> samplerateconversion sound at a playback's rate (item 6); the new
> block colourmatrix atomos-colour's matrix coefficients and range; the
> new block graphicsmedia what atomos-graphics lacks for the renderer;
> the new block mediarender1 the renderer with the converter's stages;
> uiexternalsurface the planar uploads and the colour representation;
> uimediahost4 frames converted and turned by the renderer in the
> recording program, so that the Camera's and the shell's recording wait
> for mediarender1; the converter draws through the renderer in its
> convert worker (item 4), and the smart cut plans through the
> composition's plan, drawing only where a range has a stage; the block
> mediaspeed brings Theora and raw FLAC files to GStreamer's speed
> (item 9); the effect library, transitions, titles, key frames'
> curves, the render cache and the editor's views wait for the editor,
> built on these. Amended with it, each by a dated amendment of its own:
> [0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
> point 6 and
> [0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md) as
> this record amended them (libswscale's scaling and libavfilter's
> turning give way to the renderer), CONTRIBUTING §3
> (`atomos-media-codec`'s exception: libswscale not built, the sixth
> submodule granted), and the roadmap's rows M22.170, M22.214, M22.220,
> M22.222, M22.595, M22.598 and M22.600 by dated notes.

### The owner's earlier words on media, as they stand now

- **D-20261222-2333** (GStreamer kept for playback, libmpv not taken, no
  automatic bins, the chain built by atomos): **superseded** by
  D-20261226-2240. The chain built by atomos lives on as the engine,
  which autoplugs nothing; libmpv stays untaken. Of the weak points it
  left the coordinator, the stalls, HEVC's seeks and VP8 and VP9 are
  answered by the measurement above; side ASS is the engine's text reader
  (D-20261222-2335), measured by the corpus gate, not by the study.
- **D-20261222-2334** (patent-pool formats needed; GStreamer never
  patched; weak points solved beside it): **amended**. The patent-pool
  formats are kept, by the `_pool` build (point 8); "never patched" now
  holds of FFmpeg and dav1d, as of every library atomos builds (0300); a
  weak point is solved in atomos Media's own Rust or by leaving a
  component out of the build, and the means "a separate plugin" goes.
- **D-20261222-2335** (side ASS as readable plain text): kept, by the
  engine's own reader.
- **D-20261222-2337** (AV1 through the GStreamer project's dav1d element):
  **amended**: AV1 is dav1d inside the worker through libavcodec.
- **D-20261225-0922 and D-20261225-0926-4** (AV1 by atomos's own GStreamer
  element, built in first and improved right after): **amended.** A
  GStreamer element has no place where GStreamer is gone, so the own
  element (the lanes av1element and av1harden, and 00-av1zerocopy) falls
  by D-20261226-2240 -- the coordinator's ruling (2026-12-26), which he
  tells the owner, since -2240's text does not name these two. The
  owner's bar does not fall: AV1 in software stays optimised to the
  utmost and at least as good as the project's own, now asked of dav1d
  in the worker (point 10), with output without a copy as the later
  improvement -0926-4 named; av1harden's picture limits become the
  worker's bound on a picture's size and its pool's slots.
- **D-20261222-2338 and D-20261222-2339** (VP8 and VP9 played by FFmpeg;
  libvpx never for playback): kept exactly.
- **D-20261222-2340** (patent-pool formats off: refused by name, nothing
  built for that case): kept. The royalty-free build is every image's,
  not that case's.
- **D-20261222-2343** (the Camera on the card where it can, H.264 with the
  consent, a free format without, libvpx on the processor as the
  fallback): kept, in libavcodec's encoders
  ([decision 0330](0330-the-camera-s-video-encoder-chosen-by-the-machine.md)
  as amended).
- **D-20261222-0404** (no own Rust AV1 decoder now): kept; rav1d is not
  taken. It is weighed again only when it reaches dav1d's speed and
  OSS-Fuzz.
- **D-20261225-0425-2 and D-20261225-0427-4** (converting HDR videos to
  ordinary ones stays, as an ordinary part of the framework; by a
  ready-made element if the newest version has one, else none before
  1.0): **amended**, read onto FFmpeg, now the framework. Such a
  conversion is a stage of atomos Media's converter by a filter FFmpeg's
  newest release has ready -- in 9.1 `tonemap_vaapi`, on the card -- never
  a GStreamer element and never one atomos writes before 1.0; a filter
  that needs a new library (zscale's libzimg, libplacebo) goes to the
  coordinator first (the brief 05-tonemap, restated). HDR stays out of
  screens, programs and the desktop (D-20261225-0414-6).
- **D-20261224-0147** (Chromium built once with H.264 and AAC and counted
  proprietary; no Chromium without the consent): untouched, and its way
  is not taken for FFmpeg (Alternatives).
- **Q-521** (decision 0118, one consent) and **Q-593** (PipeWire alone):
  kept.

### Records and texts

- **Superseded in part:** decision 0111, its means (GStreamer by
  `gstreamer-rs`).
- **Amended, each with a dated amendment of its own:** 0118, 0138,
  0143, 0220, 0223, 0266, 0296, 0311, 0318 and 0330; the rulebook's
  R22.18 and R22.19, rewritten, and R22.1 and R6.3, the exceptions
  named; CONTRIBUTING §3 and §15; Q-650, answered for FFmpeg; Q-653,
  whose premise this changes.
- **Not on `develop`, superseded whole:** the draft 0272 ("playback stays
  with GStreamer, in an explicit graph of atomos's own"), on the lane
  av1harden alone, and the video1 block's draft 0218 (the Video Player
  through `playbin3` and its own allow-list), in its uncommitted tree.
  Neither is to land; should 0272 land all the same, the act that lands
  it gives it `Superseded by` this record and this record the inverse
  field.
- **Left to the blocks that build atomos Media, each named in its brief:**
  the roadmap rows planned on GStreamer -- M22.21, M22.28, M22.85,
  M22.146, M22.170 to M22.172, M22.214, M22.220, M22.299 -- and every
  other text that plans GStreamer: the module page `media`, the ports'
  specifications of the Camera, the Clocks and the Sound Recorder, the
  warning `proprietary-left-out`, decision 0264's `gstreamer` slot (not
  amended here: gstreamerexit removes it), the rulebook's R22.17, which
  the UI library's external surface rewrites (the brief
  uiexternalsurface), the dependencies' and host tools' lists. The briefs carry them;
  gstreamerexit carries what is left and the roadmap rows no other brief
  names.

### "Media" in the storage texts, for the rulebook's owner

The texts that call disks, sticks or cards "media" (read on `develop`,
2026-12-26): decisions 0203, 0296 (its Amends list, at M22.23:
"removable media"), 0298 and 0340 (the Settings page "Removable Media");
the specification of the Files port; roadmap M15.48, M22.23 and its row
in the closing table, and the release document with its placement
(M22.123, M22.164); `docs/cli.md`; the code of `atomos-cli`'s installer
and `atomos-config`'s expectations module `hardening::media`; and the
queued briefs 06-mediatools, 47-udfmedia, 05-appconfine3, 05-disksview,
07-disksencryption, 43-imagewrite, 43-windowsstick, 55-fattool and
56-fsdispatch.

## Alternatives

- **GStreamer in an explicit graph** (0272): half built, maintained
  upstream; 68 stalls on the corpus (14 of them without AV1), HEVC's and
  MPEG-TS's seeks wrong in `playbin3`, AV1 on libaom in Debian, faults of
  its autoplugging patched around, GLib kept in the image, about 190
  libraries in a player. Superseded by the owner.
- **libmpv**: no stall and good seeks (the playbackengine block's
  measurement), but a player, not an engine: no recording, no capture, no
  DMA-BUF export, OpenGL its only drawing interface, about 40 libraries
  more, Lua and network protocols to take away. Not taken, as before.
- **Pure Rust**: no decoder of quality for H.264, HEVC or VP9, no Opus in
  Symphonia, half the damaged files lost by Rust's container readers, and
  rav1d 5 % slower than dav1d with about 300 `unsafe` blocks. Weighed
  again codec by codec when one matures.
- **Each codec's own reference library** (dav1d, libvpx, libopus,
  libvorbis, libFLAC and the rest): many bindings and binary interfaces,
  libvpx's decoding which D-20261222-2339 refuses, and still no container
  reader.
- **A foreign binding crate** (ffmpeg-next, rsmpeg, ffmpeg-the-third):
  the `unsafe` someone else's and less reviewed; ffmpeg-next is in
  maintenance without hardware decoding in its safe layer, rsmpeg has no
  release for FFmpeg 9.
- **A small C shim with opaque handles** (ac-ffmpeg's way): C of atomos's
  own to fuzz and review; declarations generated from the very headers
  give the layout by construction.
- **`/dev/udmabuf` for software-decoded pictures**: no copy at 4K, but a
  device node in every program with video; not before the copy is
  measured (point 7).
- **One FFmpeg with the patent-pool codecs in every image**: distributes
  them where the project said `false`, which 0118 forbids. **None
  anywhere**: a consenting project's H.264, HEVC and AAC lost, against
  D-20261222-2334's "patent-pool formats needed".
- **Chromium's way** (D-20261224-0147: one build with the codecs, counted
  proprietary, and none without the consent): an image under
  `proprietary: false` would have no media engine at all and lose VP9,
  AV1, Opus and FLAC with H.264, where D-20261222-2340 refuses the
  patent-pool formats by name and plays the rest. The study named the
  precedent for the coordinator, who ruled the two builds; whether it
  goes to the owner is the coordinator's to judge.

## Consequences

- One library for every codec and container, in one confinement, with
  every byte a demuxer or decoder reads read there; no GLib on the media
  path; the measured figures above as the engine's bars.
- §3 names one exception more, `atomos-media-codec`'s, and counts seven. FFmpeg's yearly change of its binary
  interface is a regenerated binding and a review, refused at build
  until both are done, never a silent mismatch of layouts.
- atomos writes what GStreamer gave: the clock and the pictures'
  schedule, the sound card's stream (the brief pipewirestream),
  time-stretching with the pitch kept, the side subtitles' reader, the
  camera's capture path.
- Two container readers stand for one format on purpose: the metadata
  engine's walkers of ISO BMFF and Matroska read and write tags in the
  app, without decoding; libavformat demuxes samples inside the worker
  and never leaves its confinement.
- Reversing it costs the engine's blocks and brings GStreamer and GLib
  back into the image.

## Amendments

### 2026-12-27: still pictures in the worker (decision 0421)

- Point 4, "FFmpeg decodes and encodes no still picture: a camera's MJPEG,
  stills, thumbnails and covers are atomos-picture's and
  atomos-picture-write's": the sentence was set as a boundary, not
  measured; the owner reopened it on 2026-12-27 20:12 ("Wenn FFmpeg hier
  das alles schon mitbringt ... dann nimm doch das einfach",
  D-20261227-2012), and decision 0421 point 3 answers it format by format.
  FFmpeg's native decoders read GIF, AVIF (through libdav1d and the `mov`
  demuxer), HEIC (the `_pool` build's HEVC alone), QOI, the PNM family,
  TGA, XBM, XPM, DDS, Radiance HDR and OpenEXR, as stills and animations,
  in the worker under a still purpose of its own, one worker per file
  (05-mediastills, roadmap M22.693); its `gif` encoder with the filters
  `palettegen` and `paletteuse` writes GIF. The component list gains those
  decoders, demuxers, the encoder and the two filters, each with its
  purpose (01-ffmpegrecipe); no still decoder that needs a foreign library
  beyond libdav1d is turned on.
- What stays as point 4 says: a camera's MJPEG (decoded by `atomos-jpeg`
  in the Camera's confined capture process), PNG, JPEG, WebP, TIFF,
  BMP, ICO, JPEG XL, JPEG 2000, SVG, camera RAW and every colour profile
  are atomos's own (decision 0421 point 2), read in the decode helper and
  written through `atomos-picture-write`; thumbnails and covers are
  decoded there too.
- A profile in a file the worker decodes is turned into `atomos-raster`'s
  closed form by `atomos-colour` inside the worker; metadata is read by
  the metadata engine in the app, never from FFmpeg (decision 0233), the
  pair of "Consequences" above holding for stills as for video.

### 2027-01-01: one FFmpeg build, and the formats file playback takes from GStreamer

**One build** (the owner, D-20261229-1147-10 and D-20261230-0011-2; block
ffmpegone, roadmap M24.23). The amendment of 2026-12-29 above left two
builds or one to the recipe's blocks; the owner's rule of 2026-12-30 -- "No
licence is ever a reason to build a thing twice; every part uses the
others, cleanly, as the book says" -- closes two builds as an option, and
D-20261229-1147-10 ("no switch and no question: whoever builds an atomos
image agrees") left the royalty-free build no image to go to. So:

- Point 8 is void: there is one build, `libav*` under FFmpeg's own names
  (no `--build-suffix`), with one worker, `atomos-media-host`, in every
  image with atomos Media. It carries H.264's, HEVC's and AAC's decoders,
  parsers, VA-API accelerations and encoders, which point 4 put in the
  `_pool` build alone; `atomos-media-host-pool` and the names `_pool` are
  built by no one, and no format is refused by a consent's name.
- Point 6's "follow the consent": every codec is decoded on the graphics
  card where its driver can.
- The recipe `ffmpeg-pool` and its reproducibility build go; `ffmpeg` is
  the one build (component list build `image`), and `ffmpeg-corpus` stays
  the test kit's alone (point 4; decision 0318 point 5).

**The first list's new lines, each with the purpose "file playback"**
(fmt-1 (a), the coordinator, D-20261230-1909; D-20261227-0926-4, "at least
as good as GStreamer in every case, special formats included"). Point 4's
list gains the decoders of MPEG-1 and MPEG-2 video, MP2 (`mp2float`, the
one that mixes in floating point), AC-3, E-AC-3, LPCM (`pcm_dvd`), MPEG-4
Part 2, H.263, AMR narrow and wide band, A-law, mu-law and big-endian PCM,
DV, WMV 7, 8 and 9 (`wmv1`, `wmv2`, `wmv3`), VC-1 and WMA 1, 2, Pro,
Lossless and Voice; the demuxers of the MPEG program stream, AVI, AIFF,
DV, ASF and AMR; and the parsers of MPEG video, MPEG-4 Part 2, H.263 and
VC-1. `mpeg1video` is there because the program stream's and the
transport stream's parser names MPEG-1 video apart from MPEG-2
(`libavcodec/mpegvideo_parser.c:150@n9.1`). WavPack's decoder and demuxer,
which four lines of the list carried under roadmap M24.23 with no word of
this record, are point 4's too. The corpus build gains the encoders and
muxers of these formats where FFmpeg 9.1 has them: 9.1 names the program
stream's muxer `mpeg1system` and 3GP's `tgp`; it has no native encoder
of AMR, WMV 9 or VC-1, or WMA Pro, Lossless or Voice.

**Everything else Debian's GStreamer played** (fmt-2 (a), the
coordinator's ruling of 2026-12-31 17:1x). The list is a measurement:
GStreamer 1.26's registry with the sets the images carried (base, good,
bad, ugly, libav), read in a throwaway Debian 13 root on two build VMs on
2027-01-01, each decoder and demuxer its playback plugs put in FFmpeg
9.1's names (the base line's `tests/fixtures/gstreamer/plays.tsv`, 298
components). Every one is the one build's, with the purpose "file
playback", or left out in the list's `left_out` with why -- a test holds
both. With them come the parsers of the codecs now played and VA-API's
accelerations of H.263, MPEG-2, MPEG-4 Part 2, VC-1, WMV 9 and VVC (point
6). Left out:

- DTS (`dca`), Dolby TrueHD with MLP, Apple ProRes and MS-MPEG4 versions 1
  to 3: until the owner answers pat-1 on their patents; each an open
  departure from D-20261227-0926-4 in the list.
- Motion JPEG (`mjpeg`): a Motion JPEG video's frames are decoded by
  `atomos-jpeg` in the worker, on the camera's one path, never by FFmpeg
  (fmt-1; the last point below). FFmpeg demuxes such a stream in AVI, MOV
  or a multipart file.
- Twelve picture codecs of video tracks, each an open departure from
  D-20261227-0926-4 in the list until its frames play (the coordinator's
  ruling 1 on this block's review, 2027-01-01; carrier: the brief
  05-ownframes, roadmap M22.831). The frames of a PNG, TIFF or JPEG 2000
  video track (a screen recording in MOV, an MXF or MJ2 file) are decoded
  in the worker by atomos's own `atomos-png`, `atomos-tiff` and
  `atomos-jpeg2000` (decision 0421 point 2), as Motion JPEG's are by
  `atomos-jpeg`, never by FFmpeg. BMP, PCX, SGI, Sun Rasterfile and PGMYUV
  frames and the JPEG variants MJPEG-B, MxPEG, Sunplus JPEG (`sp5x`) and
  AMV are judged in that brief by what Debian's GStreamer really played,
  each one it played given its path.
- The decoders another decoder of the same codec is found before
  (`aac_fixed`, `ac3_fixed`, `mp3`, `mp3adu`, `mp3on4`, `mpegvideo`):
  never chosen, so not built (point 4, built minimal); and `mp2`, which
  would be found before `mp2float`, the one that mixes in floating point.

GStreamer elements the measurement found with no FFmpeg 9.1 component to
take their place, so that nothing is lost unsaid: MIDI (`fluiddec`,
`wildmididec`, `midiparse`), tracker modules (`modplug`, `openmptdec`) and
game music (`gmedec`), each of which FFmpeg reads only through a foreign
library; SID tunes (`siddec`); CEA-708 captions (`cc708overlay`; FFmpeg's
`ccaption` reads CEA-608 alone); the PARIS and XI sound files of
`sfdec`; SVG (`rsvgdec`) and WebP (`webpdec`), atomos's own (0421); and
adaptive streaming (`dashdemux`, `hlsdemux`, `mssdemux`), which needs the
network point 4 turns off. SVG and WebP files are read by atomos's own
crates. The rest are open departures from D-20261227-0926-4, for the
owner; their one carrier row is roadmap M22.832.

The amendment of 2026-12-27 (decision 0421) above: its second point
gains one sentence, the frames of a Motion JPEG video are decoded by
`atomos-jpeg` in the worker, and those of a PNG, TIFF or JPEG 2000 video
by `atomos-png`, `atomos-tiff` and `atomos-jpeg2000` there; and its first
point's "HEIC (the `_pool`
build's HEVC alone)" reads "HEIC (the one build's HEVC)", as decision
0421 point 3 does by its amendment of 2027-01-01.
