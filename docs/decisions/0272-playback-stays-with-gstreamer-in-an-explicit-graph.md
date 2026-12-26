# 0272 -- Playback stays with GStreamer, in an explicit graph of atomos's own; libmpv is not taken

**Date:** 2026-12-22 · **Status:** accepted: GStreamer kept, libmpv not
taken, no automatic bins anywhere, every weak point of GStreamer the
coordinator's to solve beside it -- the owner (voice, 2026-12-22 23:33);
no patch to GStreamer, its plugin sets, FFmpeg, dav1d or libass (23:34);
side subtitles as plain text (23:35); AV1 through dav1d by the GStreamer
project's own element, built by atomos, unpatched (23:37); libvpx played
nowhere, VP8 and VP9 through FFmpeg and refused by name where the
patent-pool formats are off (23:38, 23:39); nothing built only for a
project with the patent-pool formats off (23:40). The AV1 decoder's form
(point 5) is the av1element block's, within those -- save one departure:
the element is atomos's own, adopted from the project's without its
picture allocator, where the owner's word of 23:37 is the project's
element unpatched; the coordinator chose it meanwhile (2026-12-23 17:58),
and it waits for the owner's word (point 5). Recorded 2026-12-23 by the
av1element block from the playbackengine block's draft ·
**Evidence:** [measurement
0189](../measurements/0189-libmpv-and-gstreamer-on-one-corpus.md),
[measurement 0236](../measurements/0236-the-av1-decoder-dav1d-against-libaom-and-rav1d.md)
· **Roadmap:** M22.85 (the AV1 decoder), M22.170, M22.171, M22.172;
M22.146 dropped

**Amends:**
- [decision 0220](0220-the-media-stack-is-a-module-of-its-own.md), whose
  AV1 without the consent through dav1d's element and an atomos-built
  `va` plugin (roadmap M22.146) gives way to point 6;
- rulebook R22.18 and roadmap M22.28, whose `playbin3` / `GstPlay` gives
  way to the explicit graph (M22.171 writes the amendment where it builds
  the graph); R22.18's "libaom only while no dav1d element ships" now
  (point 5);
- the video1 block's decision for the Video Player, recorded where the
  Video Player lands (roadmap M22.28): points 3, 5 and 6, once M22.170
  measures it;
- the playback half of
  [decision 0111](0111-the-sound-recorder-records-through-gstreamer.md);
- M22.21's "registry tests per profile", which become tests of the graph's
  tables.

## Context

The owner asked whether libmpv (mpv with FFmpeg) should replace GStreamer
for every playback in the desktop: the Video Player, the Sound Recorder's
playback, notification and preview sounds, and Files' previews. GStreamer
stays for recording, the camera and PipeWire in any case.

The trigger was the GStreamer faults that the Video Player's first slice met
(the video1 block, roadmap M22.28):
- a `urisourcebin` deadlock;
- a `decodebin3` side-input fault;
- a subtitle missing after a seek;
- the allow-list bypass through lazy plugin loading.

Measurement 0189 compared three things on one corpus:
- GStreamer's `playbin3`;
- an explicit GStreamer graph (typefind, then a demuxer, parser and decoder
  from fixed tables);
- libmpv.

The corpus: 27 valid files, 80 broken ones, 2,880 mutants, four 1080p60
sync files and side subtitles. Each engine ran confined (no network,
512 MiB, a deadline) on Debian 13's versions: GStreamer 1.26.2, gtk4 sink
0.13.5, mpv 0.40.0 and FFmpeg 7.1.6.

## What was measured

**Robustness:**

| | `playbin3` | explicit graph | libmpv |
|---|---|---|---|
| Valid files that never end | 1 of 27 (Ogg Theora), plus subtitles longer than the video | 0 | 0 |
| Stalls in 2,880 mutants | 244 | 68 (54 of them AV1 on libaom) | 0 |
| Crashes | 0 | 0 | 0 |

- Side SRT starts in `playbin3` fail 36 of 150.
- A side `.ass` has no styled path in GStreamer; libmpv draws it with
  libass.

**Seeks:**
- Both are frame-exact, by different conventions.
- GStreamer shows open-GOP HEVC wrong on 24 to 26 of 60 seeks (RASL
  frames), a defect in its elements. libmpv gets 59 or 60 of 60.
- libmpv seeks are 20 to 70 % faster.
- In MPEG-TS, libmpv lands on the next keyframe. GStreamer is consistent
  on a timeline that starts at the PCR.

**CPU:**
- libmpv uses 8 to 16 % less than the explicit graph, and 16 to 30 % less
  than `playbin3`, for the same FFmpeg decoders.
- AV1: Debian's only GStreamer decoder, libaom, uses 1.6x the CPU of mpv's
  dav1d, takes 2 to 3x the wall time, and loses 253 of 1,200 frames at 2:1
  load.

**Start-up:**
- Warm, the first frame comes in 14-20 ms (GStreamer) against 16-36 ms
  (libmpv).
- A short sound costs +23 MiB in-process with GStreamer against +65 MiB
  with libmpv.

**Into GTK4, in software GL** (llvmpipe, as in QEMU; 1080p60, 21 s):

| | Frames on screen | CPU-s |
|---|---|---|
| GStreamer | 742-751 | 19-20 |
| libmpv, `profile=fast` | 734-746 | 25-27 |
| libmpv, default quality | 294-299 | 68-69 |

Neither reaches 60 fps in this stand-in.

**Where the faults are.** Every failure on a valid file and the side-file
race sit in GStreamer's autoplugging bins (`playbin3`, `uridecodebin3`,
`decodebin3`, `parsebin`): the explicit graph has none of them. What remains
is element-level: libaom, a few demuxer stalls, and HEVC RASL frames after a
seek.

## Decision

1. **GStreamer remains the one media engine.** libmpv is not taken for any
   playback.
2. **Playback goes through one explicit graph, built by atomos from the
   app's allow-list** (M22.171). It replaces `playbin3`, `GstPlay`,
   `uridecodebin3`, `decodebin3` and `parsebin`.
   - **The container** is found by calling only the allow-listed typefind
     factories (`gst_type_find_factory_call_function`), never the
     `typefind` element. Then that demuxer is made.
   - **Per stream:** the allowed parser and decoder, with `va*dec` first,
     then dav1d or avdec (R22.18's order); AV1's decoder is point 5's.
   - **Sinks:** `gtk4paintablesink` in `GtkGraphicsOffload`, with
     `glupload ! glcolorconvert` for software-decoded frames; the sound
     sink.
   - **Side subtitles:** through `subparse` into the overlay; a side `.ass`
     file as readable plain text, without its styling (the owner, 23:35).
   - **A stall deadline** per pipeline.
   - Nothing outside the tables is ever made.
3. **Every player is held to one corpus gate** (M22.170), with bars per
   test:
   - every valid file ends or is refused by name;
   - every engine stall becomes a named error within 10 s;
   - the engine stall rate is at most 2.4 %, and at most 0.6 % once dav1d
     replaces libaom. The 0.6 % took the 54 AV1 stalls for libaom's;
     with dav1d 45 of the same 54 files still stall (measurement 0236): a
     decoder that drops every frame of a broken stream without an error,
     in a graph of plain queues that then never prerolls. So the bar is the
     graph's to meet (M22.171), not the decoder's: a bound on a decoder's
     consecutive errors turned all 45 into a named error within 12 ms;
   - seeks are 60/60 in GStreamer's convention;
   - 0 drops at 2:1 load (measurement 0236, dav1d through `playbin3`:
     1,198 to 1,200 of 1,200 frames shown, libaom 1,109 to 1,189);
   - side SRT/VTT start 150/150, with text after a seek in the window path;
   - 300 start/stop cycles without a hang.
4. **The HEVC seek defect is solved in the player's way of seeking**
   (M22.172), never by a change of `avdec_h265` or `h265parse`: GStreamer,
   its plugin sets, FFmpeg, dav1d and libass are taken as their projects
   publish them, built by atomos unpatched (the owner, 23:34; and 2026-12-23
   02:06, which takes every one of them from its project's own release); a
   weak point is solved by atomos's own code around an element, by a
   separate plugin, or by leaving the element out. An upstream report is
   filed only with the owner's yes.
5. **AV1 is decoded by dav1d, through an element of atomos's own adopted
   from gst-plugins-rs's `dav1ddec`** (M22.85), before the Video Player
   reaches an image.
   - **The departure, which waits for the owner's word.** The owner's
     word (23:37) is the GStreamer project's own element, built by atomos,
     unpatched. As published, the crate `gst-plugin-dav1d` 0.15.4 builds
     through its release helper `gst-plugin-version-helper`, whose build
     script takes the release date through `chrono`, which RustSec marks
     unmaintained (RUSTSEC-2026-0543): `cargo deny` refuses it. Taken in
     as code of atomos's own with everything it does, it brings its
     picture allocator, eleven `unsafe` sites through which dav1d decodes
     into GStreamer's buffers. The owner's word and two of his rules -- no
     advisory exception, no new `unsafe` exception -- cannot all be kept,
     so the choice is his. The coordinator put it to him with this form
     recommended and had it built meanwhile (2026-12-23 17:58): the
     element without its allocator, under a name of atomos's own. The
     alternatives are his as well: the project's element as published,
     with the advisory exception; or adopted whole, with a new `unsafe`
     exception for its allocator.
   - **atomos's own, under its own name.** `atomos-av1-decoder` adopts
     `src/dav1ddec/imp.rs`, `src/dav1ddec/mod.rs` and `src/lib.rs` of
     `gst-plugin-dav1d` 0.15.4
     (MIT OR Apache-2.0, taken under Apache-2.0; the crate's
     `ATTRIBUTION.md` and `ci/adopted.tsv`, under the adopted-code rule
     of 2026-12-20), without its picture allocator, its buffer pool, its
     four properties and its build script: dav1d decodes into its own
     memory, and the crate forbids `unsafe`. Each picture's planes were
     first copied into GStreamer's output frame, 0.33 ms of processor
     time a 1080p frame and 1.22 to 2.77 ms a 2160p frame, 8.7 % to
     25.7 % on light files (measurement 0236). The owner then ordered no
     copy and no `unsafe` (2026-12-24 ~01:24); lending dav1d's own
     picture -- a read-only memory a plane, held by dav1d's reference
     count until the last holder lets go, and a video meta with each
     plane's offset and stride -- costs what the project's element does
     into a sink that reads system memory, but through the player's
     `glupload`, which copies a lent picture into a pixel buffer object
     of its own every frame, 15 to 30 % more processor time than the
     write into `glupload`'s pool (measurement 0236, section 6). So the
     order's aim is reached by the form with the fewest copies in the
     graph atomos ships (the coordinator, 2026-12-24 08:47), one rule
     decided at each allocation query: where downstream offers a pool of
     its own, the picture is written straight into it, for that write is
     the upload; where it offers none, the picture is lent; the property
     `copied` says which. Open: at 2160p a frame costs 1.2 to 2.7 ms of
     processor time above the project's element, which has dav1d decode
     into that pool; the real graphics card's figures are M22.360's. The element is `atomosav1dec`, never the
     project's `dav1ddec`: registered by atomos's program that decodes,
     in that process alone, with no plugin and at rank none -- built once,
     with every other program of the release, for every image, and no
     plugin file in any image: nothing another program's registry or
     autoplugging finds. dav1d itself is linked dynamically, asked of
     `pkg-config` (CONTRIBUTING §3: one copy of each C library, nothing
     bundled): Debian's 1.5.1 until the exit programme builds it from its
     release.
   - **As AV1 defines its pictures, always.** The project's element runs
     none of AV1's in-loop filters and no film grain unless told: so made,
     15 of 16 of libaom's conformance streams decode to other pictures
     than AV1's (measurement 0236). atomos's element has no such
     property: deblocking, CDEF, loop restoration and film grain are
     always on, only the highest spatial layer is handed on, and
     monochrome of every depth is handed on as the 4:2:0 format of its
     depth with neutral chroma. Every one of the crate's 19 vectors of
     libaom's then decodes to the MD5s libaom publishes, frame for frame
     -- the two of spatial layers and the 10-bit monochrome, which the
     project's element gets wrong or refuses, among them -- and the
     Matroska ones without `av1parse` too, as a project without the
     consent has no bad set.
   - **One frame at a time** (the coordinator, 2026-12-24 17:20). dav1d
     1.5.1's frame threading can wait forever at the end of a broken
     stream for a frame no thread takes, and the pipeline's stop waits
     with it; the crate's robustness test found it (measurement 0236,
     section 6). So the element holds one frame back for every stream,
     dav1d's threads sharing each frame's tiles and filters: on a 2160p60
     film faster than frame threads on 4 cores and within 7 % of their
     wall time on 8 and 16, with less processor time, on light test files
     1.2 to 2.0 times it; 2160p60 is reached on 4 cores. Frame threading
     comes back once atomos builds dav1d 1.6 or newer (unreleased on
     2026-12-24; its news names scheduling flaws that could deadlock),
     with the same test as its proof.
   - **The graphics card's decoder first**, GStreamer's `va` plugin's,
     where its sink takes the stream as the parser says it -- profile,
     depth, size; atomos's otherwise.
   - **libaom's `av1dec` never**: no player's table names it, and it is no
     kind of decoder the choice can name. It is ranked out of the
     autoplugging that remains until M22.171 replaces it (decision 0220's
     ranks, R22.18).
   - **One seam**: the choice of AV1's decoder is this one crate's, so that
     rav1d could take dav1d's place by changing it alone. rav1d is not
     taken (measurement 0236: about 8 % slower, conformant, without a
     release since 2025-05 and no shared library) under the owner's rule
     of 2026-12-18 (within about 5 %, conformant, maintained).
   - **The dependency** (CONTRIBUTING §4): `dav1d`, rust-av's Rust wrapper
     of dav1d (0.11.1; 0.12.1 since 2026-12-26), the one code that calls
     dav1d -- through its binding `dav1d-sys`, which links the system's
     library -- and the wrapper the project's element is built on. The
     alternatives were the project's element (above), libaom's `av1dec`
     (measured against: point 3, measurements 0189 and 0236), FFmpeg
     through `gst-libav`, whose own AV1 decoder decodes only through a
     hardware accelerator and whose software AV1 is dav1d again behind a
     second wrapper and the patent-pool consent, and atomos's own binding
     of dav1d's C API -- a sixth `unsafe` boundary where a maintained
     wrapper exists. Dropping it costs the element and its tests: the seam
     stays.
   - **The owner's rule for every C library (2026-12-22 20:36)** -- the
     library linked dynamically, a generated binding, one checked wrapper
     -- is met but for the binding, which is a grant, the owner's.
     `dav1d-sys` 0.8.3's binding is 705 lines its maintainers keep by
     hand in the crate; nothing generates it at build. Generated by
     bindgen 0.73.2 against dav1d 1.5.1's headers (`dav1d.h` and what it
     includes; functions, types and constants named `dav1d_`, `Dav1d`,
     `DAV1D_`) and set beside it (block av1element, 2026-12-23), it
     differs: in form throughout -- nested types named by hand, constants
     of other integer types, the logger's callback as an untyped pointer
     -- and in three places in what the library is called with:
     - `dav1d_get_frame_delay` is declared to take a decoder
       (`*mut Dav1dContext`) where dav1d 1.5.1 takes its settings
       (`const Dav1dSettings *`): the wrapper's `Decoder::get_frame_delay`
       hands dav1d the wrong object. atomos never calls it: its frame
       delay is one, fixed.
     - `Dav1dPicture` lacks `n_itut_t35` after `itut_t35` and carries an
       `n_itut_t34` after `itut_t35_ref`, so that its size agrees and the
       six fields between (`reserved` and five references) lie 8 bytes
       off. The wrapper reads none of them.
     - `Dav1dSequenceHeaderOperatingPoint` has two fields' types swapped,
       so that `Dav1dSequenceHeader` is 744 bytes where dav1d's is 808 and
       every field after the operating points lies elsewhere. The wrapper
       reads only fields before them (offsets up to 33), which agree.

     So the binding is not the generated one, and the one wrapper,
     `dav1d`, is checked by atomos's tests -- 19 conformance vectors to
     their published MD5s -- in what atomos calls of it alone.
     **Amended 2026-12-26** (block av1harden, roadmap M22.458; the owner's
     order of 12:00 to optimise adopted code for speed, security and
     stability): the wrapper is 0.12.1 and the binding `dav1d-sys` 0.9.1,
     their newest releases, and none of the three divergences is left. The
     same comparison against the generated binding (`semdiff.py` of the
     av1element block over both) shows two of them gone:
     `dav1d_get_frame_delay` takes the settings, and `Dav1dPicture` carries
     `n_itut_t35` where dav1d does. The third it cannot show, for it lists
     the operating point's structs of the two bindings under different names,
     each only in one of them; it rests on the binding's own unit test
     instead, which asserts `Dav1dSequenceHeader`'s 808 bytes -- an operating
     point's `initial_display_delay` and `idc` of dav1d's types -- with
     `Dav1dPicture`'s 272. What still differs is form alone, the logger's
     callback an untyped pointer among it: dav1d calls it with a `va_list`,
     and atomos sets none. The binding is still kept by hand in the crate,
     not generated, so the grant the C-library rule asks for is unchanged and
     still the owner's. The upgrade also ends a panic: 0.11.1 had no arm for
     15 of the code points AV1 reserves in a sequence header's colour
     description and chroma sample position (colour primaries 0, 3 and 13 to
     21, transfer characteristics 0 and 3, matrix coefficients 3, chroma
     sample position 3) and met each with `unreachable!()`, which a program
     built with `panic = "abort"` died of -- the chroma sample position from
     a change of two bits of a file; 0.12.1 reads every reserved code point
     as unspecified (measurement 0422).
6. **No replacement is built only for a project with the patent-pool
   formats off** (the owner, 23:40): such formats are refused there by
   name; VP8 and VP9, which only FFmpeg plays (never libvpx, 23:39), are
   among them. AV1 plays there as everywhere, through atomos's element
   over dav1d, which needs nothing of the bad set, once the players' graph
   makes it (M22.171): until then GTK's media backend, which autoplugs,
   finds no software AV1 decoder there or anywhere, libaom's being ranked
   out -- with the consent, only a graphics card's `vaav1dec`. The
   graphics card decodes no AV1 there: GStreamer's `va` plugin is of the
   bad set, and none is built for that project alone. Roadmap M22.146 is
   dropped.

## Why not libmpv, per consent setting

**`proprietary: true`.**
- VA drivers are present. GStreamer hands a hardware-decoded frame as a
  DMA-BUF to `gtk4paintablesink` and `GtkGraphicsOffload`, so a plane can
  show it with no 3D pass (R22.17).
- libmpv 0.40 can render only through OpenGL into a `GtkGLArea`: a GPU pass
  per frame, with no dmabuf export and no Wayland embedding.
- Published overlay savings are 1-2 W of 11-13 W. That saving is
  *inferred* here, and is measured on the laptop in M22.33.

**`proprietary: false`.**
- `ffmpeg` and `mesa-va-drivers` are refused (decision 0118), so there is
  no `libavcodec61` and no `libmpv2`.
- libmpv would need an FFmpeg of atomos's own for that setting alone,
  against point 6.
- GStreamer plays there with its free sets and dav1d; VP8 and VP9 are
  refused by name (point 6).

**Both settings.**
- **One framework.** libmpv would add a second engine: about 40 more
  libraries, a second sandbox profile, and a single-maintainer binding or a
  sixth `unsafe` boundary.
- **libmpv's run-time restriction is partial.**
  - `codec_whitelist` is sound.
  - `format_whitelist` probes first, and misses mpv's own demuxers.
  - The defaults open playlists to `http://`, `av://lavfi`, EDL and HLS.
    A hardened profile closes these (measured). Only a build of its own
    removes them.

## Consequences

- R22.18 keeps its intent: GStreamer, DMA-BUF into `gtk4paintablesink`, VA
  first, no app-bundled codecs, and no libvpx, openh264, libde265 or libaom
  for playback. Its mechanism changes.
- **The video1 block's decision** (roadmap M22.28):
  - the registry cut and `element-setup` backstop (point 3) go;
  - the held side source (point 5) goes;
  - the stall bound (point 6) becomes the graph's deadline, once M22.170
    shows the faults gone.
- **Decision 0111:** playback moves to the graph; recording is unchanged.
- **The cost:** atomos takes on what `playbin3` gave for free: track
  selection, chained Ogg, end of stream, and seeking across branches.
  Estimated at 12 days in M22.171.
- **Two faults of the project's `dav1ddec` are mended in atomos's
  element, not in theirs** (measurement 0236): monochrome of more than 8
  bits, which the project's element maps to no video format and refuses
  frame after frame though dav1d decodes it, is handed on as the 4:2:0
  format of its depth; and of a stream with spatial layers the project's
  element hands on every layer, where AV1's reference and FFmpeg hand on
  the highest -- it leaves dav1d's `all_layers` at dav1d's own default and
  offers no property for it, so that a player shows such a file's frames
  in alternating sizes. atomos's element hands on the highest. Each is an
  upstream report, filed with the owner's yes, and so are the three
  defects of `dav1d-sys`'s binding (point 5).
- **AV1's stalls are the graph's, not dav1d's** (measurement 0236): of
  0189's 240 AV1 mutants the explicit graph stalls on 45 with dav1d, 54
  with libaom. `dav1ddec` refuses every frame of those 45 and, as
  `GstVideoDecoder` does by default (`max-errors` -1), never posts an
  error; the video sink never prerolls, the audio branch's queue fills,
  and the demuxer blocks. The seam leaves `max-errors` as GStreamer sets
  it: whether the graph bounds a decoder's errors (10 consecutive: none
  stalls, and 57 files that ended at the stream's end without the bound
  end in an error, 10 of them files that had played whole) or keeps one
  branch's preroll from blocking another's (`multiqueue`), or both, is
  M22.171's choice, held to point 3's bars.
- **Without the consent there is no `av1parse`**, which is of the bad
  set: the demuxer hands its stream straight to the decoder, and the
  choice reads the demuxer's caps. atomos's element takes AV1 as a stream
  of OBUs, as Matroska, MP4 and WebM carry it, and every layout and depth
  in it, so no picture there is refused by its form (Annex B's framing,
  which none of them carries, it does not take); the crate's test
  decodes libaom's Matroska vectors so, to the published MD5s.
- **The owner's to decide:**
  - point 5's departure from his word of 23:37: atomos's element
    adopted without its allocator (built, the coordinator's
    recommendation), or the project's element as published with the
    advisory exception, or adopted whole with a new `unsafe` exception;
  - `dav1d-sys`'s hand-kept binding as the C-library rule's grant
    (point 5);
  - filing the upstream reports (recommended: yes);
  - the QEMU 1080p60 "no dropped frame" bar of M22.21 and M22.28, which
    neither engine meets on llvmpipe (restated by M22.170).
- **Reopened if** M22.171 misses M22.170's bars, or if a release of mpv's
  render API gains a dmabuf handover or Wayland embedding.

## References

From the playbackengine block's research agents; details are in its
report.

- **mpv:**
  - `include/mpv/render.h` and `render_gl.h` (v0.40.0 and master);
  - `DOCS/client-api-changes.rst`;
  - issues 9654, 1242 and 18523;
  - `etc/builtin.conf`, `demux/demux_lavf.c`, `stream/stream.c`;
  - OSS-Fuzz `projects/mpv`.
- **GTK:**
  - blog.gtk.org: "Graphics offload revisited" (2024-04-17) and "The
    colors of GTK" (2024-08-11);
  - `GraphicsOffload` and `DmabufTextureBuilder` docs;
  - GTK 4.18 NEWS.
- **GStreamer:**
  - gst-plugins-rs CHANGELOG (gtk4 0.12.5, 0.13.1, 0.14.0), and
    `gst-plugin-dav1d` 0.15.4's `src/dav1ddec/imp.rs` (its defaults, lines
    55-58, and its formats, lines 156-183);
  - `gst-plugin-version-helper` 0.8.4's build script and RustSec's
    RUSTSEC-2026-0543 (`chrono`).
  - centricular.com devlog 2024-04;
  - `gstreamer.freedesktop.org/security/`;
  - the 1.26 and 1.28 release notes;
  - OSS-Fuzz `projects/gstreamer`;
  - GitHub Security Lab, "Bugs that survive the heat of continuous
    fuzzing".
- **AV1:** libaom's test vectors and their per-frame MD5s
  (`test/test_vectors.cc`, `storage.googleapis.com/aom-test-data`); AOM's
  Argon conformance streams v2.1.1 (measurement 0236).
- **Power:**
  - zamundaaa.github.io (KWin overlays, 2025-10-23);
  - Chromium issue 576072388.
- **FFmpeg:**
  - `ffmpeg.org/security.html`;
  - 7.1 `libavformat/demux.c`, `avio.c`, `hls.c`, `concatdec.c`, `mov.c`;
  - `libavcodec/avcodec.c`, `libavcodec/libdav1d.c` (its `all_layers`
    option, off by default);
  - Chromium's `media/ffmpeg/scripts/build_ffmpeg.py`.
- **Debian:**
  - the security tracker and DSA list;
  - `security-support.deb13`;
  - `packages.debian.org` for trixie;
  - mpv and ffmpeg `debian/rules`.
- **Binding:** crates.io `libmpv2`; `dav1d-sys` 0.8.3's `src/lib.rs`
  against dav1d 1.5.1's `include/dav1d/` through bindgen 0.73.2 (the
  av1element block's logs, `av1element-bindgen/`).
