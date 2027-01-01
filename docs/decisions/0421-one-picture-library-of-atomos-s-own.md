# 0421 -- One picture library of atomos's own: one pixel and colour model, one owner per format, FFmpeg's native still decoders in atomos Media's worker

**Date:** 2026-12-27 · **Status:** amended 2027-01-01 (point 3's HEIC and
point 4's video frames, block ffmpegone); accepted 2026-12-27 21:20 by the
coordinator's intake of the study imagelibrary: the owner's words of
2026-12-27 19:53 (D-20261227-1953-3: every picture format and colour
profile atomos's own; `png`, `zune-jpeg` and `moxcms` adopted, not kept as
dependencies) and 20:12 (D-20261227-2012: FFmpeg where it is measured good
enough; one set of building blocks; one command), read into a design by
the study; with the coordinator's rulings of the intake (PNG's fast
compressor, the converter's tone mapping, wide gamut, the 3 % rule; below)
and point 5 written on measurement 0474, its route for vector code
confirmed by the coordinator on 2026-12-28 (the ruling on this record's
review) · **Paragraphs:** CONTRIBUTING §3 (no exception by this record:
the vector module's, where a block needs it, is named in its table by
that block), §4, rule 47 (adopted code), C-FORMATS-1,
C-PROCESSOR-2 · **Evidence:** the study imagelibrary (its report of
2026-12-27 with its strands T, Q, W and M, kept outside the repository);
[measurement 0173](../measurements/0173-the-decode-helper-s-first-frame.md),
[measurement 0217](../measurements/0217-the-pdf-syntax-s-open-its-hash-and-the-one-inflater.md),
[measurement 0474](../measurements/0474-a-safe-intrinsic-and-the-baseline-in-every-build-mode.md);
the picture lab's records (roadmap M22.685) · **Rows:** M22.684 to
M22.697 · **Amended by:** the owner's D-20261229-1147-10 and
D-20261230-0011-2 (point 3's HEIC, block ffmpegone, 2027-01-01);
the coordinator's ruling 1 on ffmpegone's review (point 4: video frames,
2027-01-01) ·
**Amends:**
[0070](0070-the-manual-built-by-mdbook-as-a-library.md) (the website's
WebP writer),
[0223](0223-the-camera-reaches-cameras-only-through-the-portal-and-pipewire.md)
(the Camera's JPEG writer),
[0235](0235-files-decodes-thumbnails-in-rust-and-reads-gio-s-unix-half.md)
(point 1: no C decoder outside the worker),
[0246](0246-the-document-scanner-s-pages-decoded-in-process-encoded-by-gdkpixbuf.md)
(the Scanner's JPEG writer; `jpeg-encoder` still refused),
[0247](0247-the-decode-helper.md) (accepted as amended),
[0251](0251-one-reader-of-a-png-s-framing.md) (train J's narrowing
reversed),
[0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
(its dependency paragraphs and the one inflater),
[0296](0296-files-is-the-one-place-for-work-on-a-person-s-files.md)
(point 7: the writers),
[0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md) (point
4: stills) · **Narrows:** D-20261227-1953-3's "GIF ... atomos's own", by
D-20261227-2012, for the formats of point 3 · **Stands beside:**
[0233](0233-one-metadata-reader.md) (one metadata reader) and the metadata
engine's record of block metadatacore (one writer; not yet on develop),
[0300](0300-the-exit-from-debian.md) point 3 (zlib-rs the one zlib),
[0301](0301-x86-64-v3-the-processor-baseline.md) (the baseline),
D-20261225-0414-6 (no HDR output), D-20261227-1526-28 (colours right; HDR
content shown), D-20261227-1555-4 (one AV1 decoder), D-20261226-2311 (the
pool codecs)

> **Amended 2027-01-01** (block ffmpegone; the owner's D-20261229-1147-10
> and D-20261230-0011-2; [decision
> 0399](0399-atomos-media-one-media-engine-on-ffmpeg-s-codecs.md),
> amendment of 2027-01-01): FFmpeg is one build with every codec in it, so
> point 3's HEIC is read by the one build's HEVC decoder, in every image
> with atomos Media; "the pool build's HEVC only" is void. Point 4 gains
> (the coordinator's ruling 1 on ffmpegone's review, 2027-01-01): the
> frames of a PNG, TIFF or JPEG 2000 video track are decoded in atomos
> Media's worker by `atomos-png`, `atomos-tiff` and `atomos-jpeg2000`, as a
> Motion JPEG video's are by `atomos-jpeg`, never by FFmpeg; until they
> are (the brief 05-ownframes, roadmap M22.831), such a file is an open
> departure from D-20261227-0926-4.

## Context

atomos decodes PNG and JPEG in a confined helper (decision 0247) through
three foreign crates, writes pictures through GdkPixbuf, GStreamer and two
crates, and describes pixels by 41 types, three of them the same channel
enumeration. The owner wants every picture format and colour profile to be
atomos's own, divided, modern, tested and tuned together ("dass wir das
eigentlich alles selber haben, maximal optimiert ... und zusammenarbeitet",
19:53), and asked, the same evening, what FFmpeg, which atomos builds
anyway, already brings: "Wenn FFmpeg hier das alles schon mitbringt ...
dann nimm doch das einfach" (20:12).

The study imagelibrary applied his test to each format: speed and memory
against the best known engine, colour profiles, high bit depth, CMYK,
reduced decode, animation, writing quality, hostile files in the confined
process, and use without atomos Media's worker. Its pilot, on the build
VMs (AMD EPYC 9V45, one thread, processor time, every engine built from
source for x86-64-v3, ratios between engines stable to 0.05 across four
VMs), measured: `zune-jpeg` 0.5.19 decoding to RGB in 0.86 to 0.91 of
libjpeg-turbo 3.1.0's time, bit for bit equal; `png` 0.18.1 decoding in
0.80 to 0.85 of the better of libpng 1.6.59 and libspng 0.6.3, and FFmpeg
9.1 in 1.00 to 1.02; `moxcms` 0.9.3 transforming colours in 0.14 to 0.16
of lcms2 2.20's time; `image-webp` 0.2.5 decoding lossy WebP in 1.7 to 3.1
times libwebp 1.6.0's; FFmpeg reading a CMYK JPEG with its black as alpha,
and its JPEG encoder topping out at SSIMULACRA2 82.8; zlib-rs inflating
PNG data in 1.55 times the time of the better of libdeflate and zlib-ng,
against fdeflate's 1.59 to 1.63 (measurement 0217 found the two equal on
the PDF corpus). The study's report gave FFmpeg's PNG decode as 1.00 to
1.04; its pilot's own summary (strand M) gives 1.00 and 1.02, the
geometric means of its two runs, written here.

## Decision

1. **One pixel and colour model.** `atomos-raster` (Apache-2.0, a leaf)
   describes every raster in memory: planes and strides, interleaved or
   YCbCr layouts with subsampling and siting, samples of 8 or 16 bits (with
   significant bits) or 16- or 32-bit floats, alpha, and the colour by
   ITU-T H.273's code points or a bounded closed form (chromaticities and
   white, a named or sampled transfer of at most 4,096 entries, a 3D table
   of at most 33^3). Pictures, atomos Media's frames, the writers and both
   renderers use it; the raster bounds (65,535 a side, 2^28 pixels) are
   its own. One description serves a PDF page's images too (the
   coordinator's ruling R3 of 2026-12-28): its layouts also hold `Cmyk`
   and an n-colourant layout (1 to 32 colourants, a DeviceN or Separation
   image's samples), whose colour description states no colour of its own
   where the document's colour space governs the samples, since a page's
   own colourants reach the printer unconverted where the job asks it and
   overprint needs them; and a tile program's decoded image strips are
   `atomos-raster` rasters, not a type of the tile program's own.
2. **One owner per format, atomos's own code:** `atomos-png` (with `png`
   adopted), `atomos-jpeg` (`zune-jpeg` and `zune-core` adopted; its
   encoder from jpegli's methods), `atomos-webp` (`image-webp` and
   `webp-lossy` adopted), `atomos-tiff` (`tiff` adopted), `atomos-bmp`
   (BMP, ICO, CUR), `atomos-jxl` (`jxl` adopted), `atomos-jpeg2000`,
   `atomos-jbig2` and `atomos-ccitt` (decision 0254), `atomos-svg` (the
   icon pack's), the RAW chain (M22.162), `atomos-colour` (`moxcms`
   adopted). An adopted crate becomes a member under rule 47 and leaves the
   dependency lists; D-20261227-2012-4 ("what is not taken over stays an
   ordinary dependency") does not apply to them.
3. **FFmpeg's native decoders, in atomos Media's confined worker,** read
   GIF, AVIF (dav1d), HEIC (the pool build's HEVC only), QOI, PNM, TGA,
   XBM, XPM, DDS, Radiance HDR and OpenEXR, and its `gif` encoder with the
   filters `palettegen` and `paletteuse` writes GIF. A format is FFmpeg's
   where FFmpeg passes every part of the owner's test that applies; it
   moves between the two only by a recorded measurement. No still decoder
   that needs a foreign library beyond libdav1d is enabled in FFmpeg.
4. **Where a picture is decoded:** atomos's own formats in the decode
   helper (Rust only); FFmpeg's in the worker, one per file; in a
   program's own process only pixels the program made, files of this
   repository (the manual builder) and tests, and two confined processes
   that hold the bytes already: the terminal's (a kitty PNG payload, by
   `atomos-png`, within its memory bound) and the Camera's capture process
   (a camera's MJPEG frames, by `atomos-jpeg`). The client picks by one
   format table, and the program does not know which process answered.
5. **The compiler's vectoriser first, intrinsics in one vector module,
   and no format slower than what it replaces** (the coordinator,
   2026-12-28). Every format crate forbids `unsafe`. Its vector code is
   first safe Rust the compiler vectorises for x86-64-v3, the baseline
   decision 0301 gives every function, as measurement 0175 vectorised the
   editor's colour step. An explicit `std::arch` intrinsic is no form
   `forbid(unsafe_code)` admits: Rust 1.101 accepts its call without
   `unsafe` only inside a function that enables the instruction set by its
   own attribute, and refuses the call into such a function from any
   function that does not itself enable it by attribute, whatever the
   build's `-C target-cpu`, so the first caller of every chain needs
   `unsafe` (measurement 0474). An adoption replaces upstream's
   intrinsics by such safe code and measures it against the crate it
   replaces on the same pictures, by instruction counts and by time.
   Where it loses more than 3 %, intrinsics are written, in one vector
   module of the picture library that every format uses, never in a
   format's own crate: the `unsafe` there is the coordinator's to allow
   (D-20261227-1526-33: only where it is needed or clearly better, well
   enclosed, tested, reasoned), named in CONTRIBUTING §3's table by the
   block that needs it, and the module calls an intrinsic safely wherever
   the compiler allows it. No format is adopted slower than what it
   replaces. The baseline reaches every workspace-wide build and the fuzz
   build, rustc's and rustdoc's: `atomos-hardware` refuses at compile time
   such a build for any other processor, below the baseline or beyond it
   (C-PROCESSOR-2).
6. **Colour:** `atomos-colour` is the one engine, with black-point
   compensation and the rendering intent named at every call; a profile
   reaches a renderer or another process only as the closed form of point
   1. No picture decoder for the screen hands out CMYK: the decode
   helper's answer is grey or RGB, a CMYK or YCCK picture converted by its
   profile in the helper before it (point 1's `Cmyk` is a PDF page's,
   never a photograph's). HDR content is mapped to the panel by 03-screencolour's one BT.2390
   function, which the converter also uses where FFmpeg has no ready
   filter; a gain map's SDR base is shown on an SDR panel; HDR output stays
   out (D-20261225-0414-6). Wide gamut beyond sRGB -- a picture wider than
   sRGB reaching a wide panel unclipped -- is built whole by 03-screencolour,
   its cost reported.
7. **The graphics card** does every display and export step: YCbCr to RGB,
   transfer, primaries, panel, scaling, effects. A codec's own reduction
   is decoding; a resampler is drawing. The decode helper hands planes or
   RGB at the codec's reduced scale and never resizes. One processor
   scaler, `atomos-resample`, serves machines without a card (the
   converter's worker, the manual builder) and the tests as reference. The
   programs of these steps exist once in `atomos-graphics`, for
   `atomos-renderer` and `atomos-media-render` alike. Pictures are not
   decoded by VA-API.
8. **Shared pieces:** one inflater and zlib compressor (zlib-rs, decision
   0300 point 3), and beside it PNG's fast level, fdeflate's PNG-specific
   compressor kept inside `atomos-png` by the coordinator's ruling (its
   figures brought by 04-pngadopt); one CRC-32 (`atomos-crc`); one
   Adler-32 (zlib-rs's); one LZW (`atomos-archive-decoder`'s); one PNG
   predictor (`atomos-png`'s, also the PDF engine's); one IFD reader
   (`atomos-metadata`'s); one ISO BMFF walker for metadata, with
   libavformat's `mov` for samples in the worker (decision 0399's pair).
9. **Writing:** `atomos-picture-write`'s one table, content only; PNG,
   WebP, JPEG, TIFF and JPEG XL by their owner crates, AVIF and GIF by the
   worker. No C picture library is bound for reading or writing pictures
   (libpng, libjpeg-turbo, libwebp, libjxl and lcms2 stay out; libpng,
   libjpeg-turbo and libtiff are built only as GTK's requirement while GTK
   stays).
10. **Effects once:** a picture effect is an entry of
    `atomos-media-render`'s registry, used by the Image Viewer's editor,
    the converter and `transcode`, the one command for pictures, sound and
    video.
11. **Bounds and proof:** one budget per request, every allocation counted;
    a fuzz target per entry point of every codec; each format's public
    conformance corpus pinned by hash; speed and memory targets held as
    budgets by the picture lab; energy as a laptop claim.

## Amendments, each with its words

- **0399 point 4**, "FFmpeg decodes and encodes no still picture" (the
  study and its brief called it point 3): replaced by point 3 above for
  the formats it names; a camera's MJPEG, PNG, JPEG, WebP, TIFF and the
  other formats of point 2 stay atomos's.
- **0235 point 1**, "no C decoder ever reads an untrusted image" (the
  study called it point 3): now "no C decoder reads an untrusted picture
  outside atomos Media's confined worker"; inside it, FFmpeg's native
  decoders read the formats of point 3. In a program's own process no C
  decoder ever reads one: the Clippy ban of R22.16 (decision 0247, as
  amended 2026-12-24) stays, and gains the codec crates' decode functions
  as rows.
- **0247**: accepted, as amended: its protocol takes `atomos-raster`'s
  types, a region and the `Planes` answer (02-pictureraster); point 1's
  "the two decoders it would call" become atomos's adopted codec crates;
  point 10's `moxcms` is adopted into `atomos-colour`; its open point --
  the reduced JPEG decode slower than the whole -- is carried by
  04-jpegadopt. With it, the `moxcms` row of `ci/dependencies.tsv` that
  ended on 2027-01-07 is replaced by its adoption.
- **0251**: `atomos-png` frames every PNG atomos reads or writes again;
  train J's narrowing to "atomos's own code ... while a codec atomos
  depends on frames what it decodes" loses its reason with `png`'s
  adoption, and ends when 04-pngadopt lands.
- **0254**: its paragraphs on `zune-jpeg` and `moxcms` as dependencies:
  both are adopted (into `atomos-jpeg` and `atomos-colour`), no longer
  dependencies; its "one inflater" (M22.198): zlib-rs is that inflater
  (decision 0300 point 3; measurement 0217 and the study's pilot found it
  as fast as fdeflate). The JPEG, PNG-predictor and colour paths the PDF
  engine calls stay without `unsafe` of atomos's own.
- **0296 point 7**: the writers are those of point 9; 03-picturewrite's
  door to C encoders is closed.
- **0246 and 0223**: the Scanner's and the Camera's JPEG are written by
  `atomos-jpeg`'s encoder when 09-jpegwriteusers lands, the Camera's
  `jpegenc` ending with it; 0246's refusal of `jpeg-encoder` for its IJG
  licence stands.
- **0070**: the website's WebP is written through `atomos-picture-write`
  (`atomos-webp`) when 08-picturewriteusers lands.
- **D-20261227-1953-3**: its registrar row names GIF among the formats
  atomos owns; D-20261227-2012, later the same evening, narrows it for the
  formats of point 3.

## Consequences

- 14 blocks of about 68.5 work-days (roadmap M22.684 to M22.697), 26
  queued briefs changed by the study; the crates `png`, `zune-jpeg`,
  `zune-core`, `moxcms`, `pxfm`, `image-webp`, `byteorder-lite` and
  `quick-error` leave the lock files with their adoptions (the workspace's,
  and the fuzz targets' where they stand in it); `crc32fast`,
  `miniz_oxide`, `adler2` and `simd-adler32` stay beneath `flate2`, which
  decision 0254's amendment keeps as zlib-rs's way in, until its
  replacement (M3.308); `fdeflate` leaves the dependency lists with
  04-pngadopt, its compressor living on inside `atomos-png`. FFmpeg's recipe gains the still decoders, one
  encoder and two filters of point 3.
- Every workspace-wide build and the fuzz build, in every mode, is built
  for the baseline (measurement 0474): rustdoc is given it by
  `.cargo/config.toml`, the driver hands its own flags by `--config`, and
  `cargo afl` is handed it; such a build for another processor -- below the
  baseline, or the building machine's own -- is red (measured, 0474). A
  build of one package that does not link `atomos-hardware` meets no guard.
- Where a format's adoption loses more than 3 % to the crate it replaces,
  its block writes the intrinsics in the vector module, its `unsafe`
  allowed by the coordinator and named in §3's table: the study measured
  `zune-jpeg`'s SIMD at 0.49 to 0.74 of its scalar time (train Z's
  measurement of jpegowner), so 04-jpegadopt very likely writes the module
  first.
- Reversing it costs the adoptions and brings back the foreign crates as
  dependencies, their `unsafe` in the helper with them.

## Alternatives

- **FFmpeg for every format:** fails the owner's test for PNG and JPEG
  (needed without the worker: the PDF engine, screenshots, the manual
  builder, tests), JPEG (no arithmetic or hierarchical decode, CMYK
  without its profile, a baseline-only encoder), TIFF (CMYK without its
  profile), JPEG XL and SVG (only through foreign libraries) and colour (no
  engine of its own).
- **Keeping the crates as dependencies:** against the owner's words of
  19:53; and two framings, two CRCs, five inflaters and `unsafe` in the
  helper would stay.
- **C libraries bound** (libjpeg-turbo, libpng, lcms2, libwebp, libjxl):
  decision 0235 and the owner's "all ours"; the measured Rust codecs are as
  fast or faster.
- **glycin or the `image` crate:** a second loader framework beside the
  helper; GNOME's glycin is the upper bound of what to open
  (C-CURATION-3), not a part to take.
- **SIMD by intrinsics in safe code** (the study's draft of point 5):
  measured impossible under `forbid(unsafe_code)` (measurement 0474).
- **The vectoriser alone, accepting its loss:** against "no format is
  adopted slower than what it replaces" (the coordinator, 2026-12-28).
- **Intrinsics in each format's crate, or a foreign crate of safe
  wrappers per place:** `unsafe` spread over many crates, or a
  dependency's beside the library; one vector module every format uses
  keeps it in one enclosed place (D-20261227-1526-33).
