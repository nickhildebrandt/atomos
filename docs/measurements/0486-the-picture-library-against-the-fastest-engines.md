# 0486 -- The picture library against the fastest engines

**Date:** 2026-12-31 (the run 05:51:45Z to 06:55:37Z)
**Question:** The owner asks for the picture library to be atomos's own
and as fast as the fastest known engine of each format (D-20261227-1953-3;
the study imagelibrary sections 4 and 5.13). How fast, how large in
memory and how exact are the codecs atomos runs today -- zune-jpeg, png,
image-webp and moxcms, each as atomos-picture-loader and atomos-colour
call it -- against libjpeg-turbo, jpegli, FFmpeg, libpng, libspng,
libwebp, giflib and lcms2, each built from its official release, on the
same pictures? Which target of `atomos-picture-lab` does each meet, and
where it does not, what is the gap and which block closes it?
**Answer:** PNG decodes in 0.83 of the fastest of libpng, libspng and
FFmpeg's processor time (target 0.85: met, but within the 0.05 this run
cannot tell apart), and png's fast level encodes in 0.90 of the faster
of libpng's and FFmpeg's level 1 (target 1: met). zune-jpeg decodes in
0.86 of libjpeg-turbo's time and 0.96 of the fastest reference's (target
0.95: a gap, within the 0.05 this run cannot tell apart): 0.83 on
baseline files and 1.11 on progressive ones; its reduced decodes take
about 1.2 of the references'. image-webp decodes lossy WebP in 3.12 of
the fastest reference's time and lossless in 0.99 (target 1: met, within
0.05; 0.94 with alpha). png's balanced level takes 2.63 of the faster
reference's time at level 6. moxcms transforms colour in 0.16 of lcms2's
time at 8 bits (target 0.2: met, within 0.05; the 0.27 of the run of
2026-12-28 was its machine's load of 125, as this run at load 2 bears
out) and 0.13 at 16 (met); its 8-bit output is never more than one code
value from lcms2's, but its 16-bit output is up to 1721 apart, a gap
whose cause is not found. Every gap is named in `targets.tsv` with
its cause, the block that closes it and its ceiling; atomos has no JPEG
encoder, GIF, JPEG XL or TIFF decoder yet, and their targets say so.

## The question's frame

The figures are the lab's (`crates/atomos-picture-lab`): its corpus
(`data/corpus.tsv`, 409 files of 13 sources, each by its SHA-256), its
engines (`data/engines.tsv`, each release by URL, SHA-256 and size, with
the line it was built with), the run's readings (`data/readings.tsv`,
2295 rows, every measured run's processor and wall time in nanoseconds),
the pictures the run made (`data/derived.tsv`, 174), the colour
deviations (`data/deviations.tsv`) and the targets (`data/targets.tsv`).
Those tables are the raw numbers of this record. Every timing, peak,
size, score, ratio and deviation in the tables below is computed from
them by `atomos_picture_lab::measures` and `atomos_picture_lab::targets`
in the crate's test `the_record_s_figures_are_the_tables`, which holds
them as this record prints them; `every_target_holds_on_the_pinned_run`
judges every target on them. Three kinds of figure are in no table: the
load at the run's end and its end time (read from the machine as the run
ended), the conformance counts (the run's `conformance.tsv`) and
libjxl's own figures of the metric checks, which the crate's tests hold
as constants; the first two are kept with the lane's logs.

This is the lab's third run. The first, on 2026-12-28 04:43Z to 05:54Z,
measured the Kodak set, libwebp's test vectors and all of libtiff's
pictures; the coordinator ruled on 2026-12-28 that sources whose terms
are not stated are not taken, so its tables were replaced by the second
run's, which measures CC0 pictures in their place (below). The second
ran on 2026-12-28 09:16:33Z to 10:41:35Z, on another build VM of the
same model, at load 125.57. Cut 4 then moved zune-jpeg to 0.5.19, so the
second run was measured again on 2026-12-31 with the same harness
reconstructed, all 174 derived pictures byte for byte as before; its
tables replace those of 2026-12-28.

## The machine and its load

| Item | Value |
| --- | --- |
| Machine | A build VM: Azure Standard_D64ads_v7, AMD EPYC 9V45 96-Core Processor, 64 vCPUs |
| Kernel | 6.12.122+deb13-amd64 |
| Load | 2.32 (one-minute average) at the start, 32.76 at the end (the scoring step, 24 at once), on 64 vCPUs: the machine was shared |
| Compilers | rustc 1.101.0 (4fe83d837 2026-12-22); gcc 14.2.0 (Debian 14.2.0-19); NASM 2.16.03 |
| atomos | b10fa04e47f; atomos's `[profile.release]` (opt-level 3, fat LTO, one codegen unit, panic abort, overflow checks) and `-C target-cpu=x86-64-v3` |
| C and C++ | each engine's CMake Release or `-O3`, with `-march=x86-64-v3`, static, never installed |

The load is why the lab compares processor time, not wall time, and
ratios on the same picture, not absolute times. The pilot of strand M saw
ratios move by at most 0.05 between four loaded machines, and a ratio
within 0.05 of its bound is no verdict this run can give. The run of
2026-12-28 had a machine loaded far beyond that pilot's, and one ratio
moved further: moxcms's 8-bit transform took 0.273 of lcms2's time there
and 0.160 in the lab's first run, at load 73.66. This run, at load 2.32,
measures 0.157, which bears out the load as the cause. The ratios are
this record's figures, but a single run on a shared machine does not
settle a bound; the lab's next block judges the targets as shares of
paired runs on one processor
(CONTRIBUTING section 5d rule 45), in the budgets stage.

## The engines

Each engine's release, SHA-256, size, licence and exact build line is a
row of `data/engines.tsv`; the run names the SHA-256 of the archive it
built each from (`# run: release <engine>`), and the readings' reader
refuses a reading of another.

| Engine | Version | Kind | Notes |
| --- | --- | --- | --- |
| libjpeg-turbo | 3.2.2 | reference | SIMD required (NASM) |
| jpegli | 0+git.c7d342c25d35 | reference | google/jpegli main at c7d342c2: libjxl 0.13.0 removed jpegli, and google/jpegli has no release or tag |
| mozjpeg | 4.1.5 | reference | encoder only; the newest tag (the releases page stops at 4.1.1) |
| FFmpeg | 9.1 | reference | still decoders and encoders only, swscale for the output |
| libpng | 1.6.59 | reference | its Intel filters on, zlib-ng 2.3.3 beneath |
| libspng | 0.7.4 | reference | `SPNG_SSE=4`, zlib-ng beneath |
| libwebp | 1.6.0 | reference | SSE2, SSE4.1 and AVX2 chosen at run time |
| giflib | 6.1.3 | reference | |
| lcms2 | 2.20 | reference | the newest release; the brief named 2.17. Its fast-float plugin is not built |
| libjxl | 0.13.0 | reference | its `ssimulacra2` and `butteraugli_main` score the encoders' files |
| zune-jpeg | 0.5.19 | atomos | as `atomos-picture-loader`'s `decode/jpeg.rs` calls it, through `atomos-jpeg` (a memory budget, a cancellation check each row of blocks); its archive's SHA-256 `e39092388c778273591853da532df6a144145767ed5e4f7ab7c909e1bd59ca15` |
| png | 0.18.1 | atomos | decode as `decode/png.rs`; encode at `Fast` (through fdeflate), `Balanced` and `High` (through flate2 and the system's zlib) |
| image-webp | 0.2.5 | atomos | decode; the lossless encoder atomos writes with today |
| moxcms | 0.9.3 | atomos | through `atomos-colour`'s transforms |

atomos's engines are the crates the workspace's lock pins, held to their
checksums by the crate's test `atomos_s_engines_are_the_locked_crates`.

## The method

- **Pictures:** the CC0 and public-domain photos of 12 and 24 megapixels
  (`commons`, `commons-pd`) and the pictures the run derived from them:
  box-filtered scales of 2, 12 and 24 megapixels; 24 pictures of 768 by
  512 cut from the CC0 photos A, B, D and E -- each whole, and five tiles
  of it box-filtered to 2304 by 1536 -- in place of the Kodak set, whose
  terms are not stated; JPEGs written by libjpeg-turbo at quality 85 and
  95, 4:2:0 and 4:4:4, baseline and progressive; PNGs written by libpng
  at level 6; WebPs at quality 75 and lossless, with and without alpha;
  generated screenshots and an icon. Each reading names the SHA-256 of
  the bytes it measured.
- **Runs:** two warm-ups, then fifteen measured runs of each engine,
  task, output and picture -- fifty-one where the first call, the one
  whose peak is taken, took under 20 ms of wall time, so that a short
  task's median rests on more of them: 1293 of the 2295 readings have 51
  runs, 1002 have 15. The median and the 90th percentile are the one
  estimator's (decision 0343, Hyndman and Fan's eighth quantile).
- **Threads:** every engine with one thread, FFmpeg also with eight (no
  gain on single pictures). atomos's engines have no other figure: the
  helper (`atomos-picture-loader`) decodes a picture on one thread, its
  metadata read on a thread beside the decode, so one thread is the
  helper's whole decode.
- **Peak memory:** the first decode in a fresh process: its rise in
  `ru_maxrss`, a high-water mark.
- **Ratios:** on each picture the atomos engine's median processor time
  over the least of the references' at the same output; over the
  pictures, their geometric mean.
- **Exactness:** moxcms's output against lcms2's on the same raster and
  the same ICC bytes, the largest difference of a sample in code values.
- **Encoders' quality:** each lossy file decoded (JPEG by libjpeg-turbo
  `djpeg`, WebP by `dwebp`) and scored against its source by libjxl
  0.13.0's `ssimulacra2` and `butteraugli_main` (the 3-norm). The lab's
  own SSIMULACRA2 is the port in `atomos_picture_lab::ssimulacra2`; it
  gives libjxl's figures on libjxl's checks (below). Butteraugli has no
  port: its distances here are libjxl's tool's.

The run's harness -- the build scripts, the C drivers and a Rust harness
of its own workspace that calls atomos's crates by path -- is not in the
repository; it is kept with the lane's logs and is brought in by the
block after this one, so that an adoption block runs it as a task.

## The corpus and its terms

A source whose terms are not stated is not taken: unstated terms allow
nothing (the coordinator's ruling of 2026-12-28). Three left the corpus,
and with them their readings:

- **The Kodak set** (24 photos of 768 by 512): the speed set's small
  natural photos. Covered by the 24 crops of the CC0 photos above, each
  measured as a PNG and as the four JPEGs, as the Kodak photos were.
- **libwebp's test vectors** (libwebp-test-data): WebP conformance, among
  them malformed and corner-case files and animations. The WebP files
  derived from the CC0 photos now make the WebP conformance set; they are
  valid files of libwebp's encoder only, so the malformed and the
  animated cases are not covered, and no CC0 source in the table holds
  them.
- **libtiff's pictures outside `depth/`**: TIFF's compressions (CCITT,
  JPEG, LZW and others) and tiled files. `depth/` stays, placed in the
  public domain by its author: its bit depths, palettes and planar and
  separated layouts, all uncompressed. The CC0 sources in the table hold
  no TIFF file but camera raws, and no TIFF engine is pinned to write the
  compressed cases.

## The targets

As `targets.tsv` holds them and `atomos_picture_lab::targets::judge`
judges them on this run (processor time, one thread, geometric mean; the
exact targets the largest deviation in code values):

| Target | atomos engine | Against | Figure | Bound | Ceiling | Verdict | Block |
| --- | --- | --- | --- | --- | --- | --- | --- |
| jpeg-decode | zune-jpeg | libjpeg-turbo, jpegli, FFmpeg | 0.956 (125 pictures) | 0.95 | 0.957 | gap | 04-jpegadopt |
| jpeg-decode-half | zune-jpeg | libjpeg-turbo, FFmpeg | 1.238 (29) | 1 | 1.239 | gap | 04-jpegadopt |
| jpeg-decode-quarter | zune-jpeg | libjpeg-turbo, FFmpeg | 1.231 (29) | 1 | 1.232 | gap | 04-jpegadopt |
| jpeg-decode-eighth | zune-jpeg | libjpeg-turbo, FFmpeg | 1.207 (29) | 1 | 1.208 | gap | 04-jpegadopt |
| jpeg-encode | none yet | libjpeg-turbo, jpegli, mozjpeg | -- | 1 | -- | pending | 05-jpegwrite |
| png-decode | png | libpng, libspng, FFmpeg | 0.829 (35) | 0.85 | -- | met | 04-pngadopt |
| png-encode-fast | png (`Fast`) | libpng, FFmpeg at level 1 | 0.904 (3) | 1 | -- | met | 04-pngadopt |
| png-encode-balanced | png (`Balanced`) | libpng, FFmpeg at level 6 | 2.630 (3) | 1 | 2.631 | gap | 04-pngadopt |
| webp-decode-lossy | image-webp | libwebp, FFmpeg | 3.123 (7) | 1 | 3.124 | gap | 04-webpadopt |
| webp-decode-lossy-alpha | image-webp | libwebp, FFmpeg | 2.518 (1) | 1 | 2.519 | gap | 04-webpadopt |
| webp-decode-lossless | image-webp | libwebp, FFmpeg | 0.989 (8) | 1 | -- | met | 04-webpadopt |
| webp-decode-lossless-alpha | image-webp | libwebp, FFmpeg | 0.943 (1) | 1 | -- | met | 04-webpadopt |
| gif-decode | none yet | giflib, FFmpeg | -- | 1 | -- | pending | 05-picturereaders |
| jxl-decode | none yet | libjxl | -- | 1 | -- | pending | 05-jxladopt |
| tiff-decode | none yet | none yet | -- | 1 | -- | pending | 05-tiffadopt |
| still-decode | none yet | none yet | -- | 1 | -- | pending | 05-mediastills |
| colour-8 | moxcms | lcms2 | 0.157 (4) | 0.2 | -- | met | 03-colouradopt |
| colour-16 | moxcms | lcms2 | 0.125 (4) | 0.2 | -- | met | 03-colouradopt |
| colour-8-exact | moxcms | lcms2 | 1 code value (4) | 1 | -- | met | 03-colouradopt |
| colour-16-exact | moxcms | lcms2 | 1721 code values (4) | 257 | 1721 | gap | 03-colouradopt |

A gap's ceiling is the figure measured when the gap was named; a run past
it is judged missed, no longer the gap, so that a regression of a codec
with a gap fails its target. Three targets are met within 0.05 of their
bound -- png-decode, webp-decode-lossless and colour-8 -- and
jpeg-decode misses its bound by less than that, so none of the four is
settled by this run. webp-decode-lossless and colour-8 were gaps in the
run of 2026-12-28 (1.041 and 0.273) and are met in this one; their rows
name no gap now.

The gaps' causes, as far as this run shows them:

- **JPEG:** zune-jpeg is 0.857 of libjpeg-turbo alone, 0.565 of jpegli
  and 0.666 of FFmpeg over all 125 files; against the fastest on each,
  0.827 on the 60 baseline files and 1.110 on the 60 progressive ones.
  Its progressive decode and its scaled decodes are the causes; neither
  is profiled yet. Both came closer with zune-jpeg 0.5.19 and
  `atomos-jpeg`: in the run of 2026-12-28, with 0.5.17 called directly,
  the progressive files took 1.546 of the fastest and the scaled decodes
  1.48 to 1.75.
- **PNG:** `Balanced` makes files of level 6's size (3,444,882 bytes on
  A-2mp against libpng's 3,435,443 and FFmpeg's 3,440,435) in 2.63 of the
  faster one's time; `High` is 1.444 of level 9's. Both now deflate
  through flate2 and the system's zlib: `atomos-png`, which the loader
  links, turns on flate2's zlib backend through `atomos-archive-encoder`,
  and png's encoder shares it. In the run of 2026-12-28 they deflated
  through miniz_oxide, and their files' sizes differ from that run's.
  `Fast` deflates through fdeflate, as before.
- **WebP:** image-webp forbids unsafe code and has no SIMD; libwebp's
  VP8 decoding uses SSE2, SSE4.1 and AVX2. The lossy decode with alpha
  is one picture: its figure moved from 2.400 to 2.518 between the two
  runs with image-webp unchanged, and its ceiling is this run's.
- **Colour, exactness:** moxcms's 16-bit output lies up to 1721 code
  values from lcms2's (6.7 steps of 8 bits), where its 8-bit output of
  the same raster lies at most one from it (below). The cause is not
  found; until it is, a 16-bit transform of moxcms's is not known to be
  right, and 03-colouradopt owns it.

## Times on the photos

Median and 90th percentile of the processor time, one thread, and the
megapixels a second of the median:

| Picture | Engine | Median | 90th percentile | MP/s |
| --- | --- | --- | --- | --- |
| A-24mp, JPEG q85 4:2:0 baseline | libjpeg-turbo | 49.02 ms | 50.21 ms | 489.6 |
| | jpegli | 86.71 ms | 88.38 ms | 276.8 |
| | zune-jpeg | 41.28 ms | 41.76 ms | 581.4 |
| | FFmpeg | 86.69 ms | 88.69 ms | 276.8 |
| A-24mp, JPEG q85 4:2:0 progressive | libjpeg-turbo | 140.29 ms | 143.98 ms | 171.1 |
| | jpegli | 196.59 ms | 199.23 ms | 122.1 |
| | zune-jpeg | 136.20 ms | 138.41 ms | 176.2 |
| | FFmpeg | 139.29 ms | 143.30 ms | 172.3 |
| A-24mp, PNG | libpng | 256.54 ms | 263.47 ms | 93.6 |
| | libspng | 250.48 ms | 253.66 ms | 95.8 |
| | png | 207.54 ms | 208.42 ms | 115.6 |
| | FFmpeg | 275.45 ms | 277.02 ms | 87.1 |
| A-12mp, WebP q75 | libwebp | 64.94 ms | 65.77 ms | 184.9 |
| | image-webp | 210.80 ms | 213.26 ms | 57.0 |
| | FFmpeg | 86.48 ms | 87.91 ms | 138.9 |

On this one photo png's decode takes 0.81 of libpng's time and 0.83 of
libspng's, the faster of the two here; over the 35 PNGs its geometric
mean is 0.829. zune-jpeg is the fastest of the four on both of photo A's
JPEGs, the progressive one included, while over all 60 progressive
files it takes 1.110 of the fastest reference's time.

## Peak memory

The first decode's rise in the high-water mark, the atomos engine's over
the least reference's, geometric mean, per decode target: jpeg-decode
1.142 (125 pictures), jpeg-decode-half 2.083 (29), jpeg-decode-quarter
1.840 (29), jpeg-decode-eighth 1.694 (29), png-decode 1.183 (35),
webp-decode-lossy 1.417 (7), webp-decode-lossy-alpha 1.378 (1),
webp-decode-lossless 0.903 (8), webp-decode-lossless-alpha 0.530 (1). No
target holds memory yet; the adoption blocks take these as their
starting figures.

## Encoders

Lossless, on A-2mp, the file's bytes and the median processor time:

| Encoder | Level | Bytes | Median |
| --- | --- | --- | --- |
| libpng | 1 | 4,808,064 | 69.68 ms |
| FFmpeg | 1 | 4,814,772 | 33.23 ms |
| png | `Fast` | 3,520,587 | 24.55 ms |
| libpng | 6 | 3,435,443 | 158.23 ms |
| FFmpeg | 6 | 3,440,435 | 120.08 ms |
| png | `Balanced` | 3,444,882 | 379.70 ms |
| libpng | 9 | 3,386,374 | 761.19 ms |
| FFmpeg | 9 | 3,415,782 | 685.31 ms |
| png | `High` | 3,427,905 | 778.08 ms |
| libwebp | lossless | 2,613,788 | 563.03 ms |
| image-webp | lossless | 2,997,312 | 11.16 ms |

At equal quality: sizes summed over the three sources (A-12mp, A-2mp,
shot-1080), read between each encoder's settings at the same score
(`measures::size_at_quality`), in bytes:

| Encoder | At SSIMULACRA2 70 | At SSIMULACRA2 80 | At Butteraugli 1.0 |
| --- | --- | --- | --- |
| libwebp (lossy) | 1,461,139 | 2,441,135 | 1,859,637 |
| FFmpeg (`mjpeg`, by `qscale`) | 1,604,442 | -- | -- |
| mozjpeg | 1,648,210 | 2,691,199 | 2,264,968 |
| jpegli | 1,677,178 | 2,717,608 | 2,263,303 |
| libjpeg-turbo, Huffman optimised | 1,932,909 | 2,960,544 | 2,466,742 |
| libjpeg-turbo | 1,976,529 | 3,040,914 | 2,501,031 |

FFmpeg's JPEG encoder brackets SSIMULACRA2 70 on all three sources and
makes the smallest JPEGs there; at SSIMULACRA2 80 and at Butteraugli 1.0
its settings bracket only two of the three, so it has no sum.

## Colour deviations

moxcms 0.9.3 against lcms2 2.20, the same raster of the 24-megapixel
photo A (72,000,000 samples) and the same ICC bytes, from Display P3 and
Adobe RGB (1998) to sRGB, in code values:

| Depth | Intent | Source | Largest | Mean | Differing | By more than one |
| --- | --- | --- | --- | --- | --- | --- |
| 8 | perceptual | P3 | 1 | 0.019560 | 1,408,345 | 0 |
| 8 | perceptual | Adobe RGB | 1 | 0.039002 | 2,808,162 | 0 |
| 8 | relative | P3 | 1 | 0.019560 | 1,408,345 | 0 |
| 8 | relative | Adobe RGB | 1 | 0.039002 | 2,808,162 | 0 |
| 16 | perceptual | P3 | 1445 | 1.929138 | 57,758,514 | 25,912,875 |
| 16 | perceptual | Adobe RGB | 1721 | 4.065939 | 64,070,010 | 33,545,524 |
| 16 | relative | P3 | 1445 | 1.929138 | 57,758,514 | 25,912,875 |
| 16 | relative | Adobe RGB | 1721 | 4.065939 | 64,070,010 | 33,545,524 |

The 16-bit input is the 8-bit raster times 257. The same figures for
both intents say that these matrix profiles carry no perceptual table.
The 8-bit output never differs by more than the rounding of either side;
the 16-bit output differs by up to 6.7 steps of 8 bits, on more than a
third of its samples by more than one code value. That is an open
finding: its cause is not found (a coarser transfer curve or matrix in
one engine's 16-bit path is the first to look for), and the target
`colour-16-exact` holds it as a gap of 03-colouradopt until it is.

## Conformance

Each conformance file decoded once by every engine of its format against
the format's reference (libjpeg-turbo, libpng, libwebp):

| Engine | Equal | Different | Refused |
| --- | --- | --- | --- |
| png | 161 | 0 | 14 |
| libspng | 161 | 1 | 13 |
| libpng | 161 | 0 | 14 |
| image-webp | 17 | 0 | 0 |
| libwebp | 17 | 0 | 0 |
| zune-jpeg | 2 | 0 | 2 |
| jpegli | 0 | 2 | 2 |
| libjpeg-turbo | 3 | 0 | 1 |
| FFmpeg | 169 | 14 | 13 |

png refuses exactly what libpng refuses. libspng decodes PngSuite's
`xcsn0g01`, which libpng refuses. zune-jpeg and jpegli refuse the
arithmetic-coded and the 12-bit JPEG; jpegli differs by 14 on two.
libjpeg-turbo's release carries four test JPEGs only. The WebP set is
the 17 files derived from the CC0 photos (above).

## The quality metric

libjxl 0.13.0's own tools on libjxl's checks; the crate's tests hold the
lab's port of SSIMULACRA2 within 0.01 of each:

| Reference | Distorted | Size | libjxl SSIMULACRA2 | Butteraugli (3-norm) |
| --- | --- | --- | --- | --- |
| ramp | ramp | 64 by 64 | 100.000000 | 0.000000 |
| ramp | ramp-darker | 64 by 64 | 60.804796 | 22.394273 |
| checker | checker-shifted | 64 by 64 | 3.150586 | 5.597309 |
| texture | texture-noisy | 257 by 263 | 93.098811 | 0.322219 |

The texture pair has odd sides and is large enough for all six of the
metric's scales, which the 64-pixel pairs (four scales) do not reach.

## Energy: not measured

No energy was measured: the VMs have no powercap, and the test laptop
runs claims only by QA. What is written here is the claim the test
laptop is to answer, run by QA and never by a lane, once the lab's
harness is a task in the repository: as root, with the laptop idle on
mains, read the package's RAPL counter
(`/sys/class/powercap/intel-rapl:0/energy_uj`) before and after fifteen
decodes of each speed-set picture by each engine, one thread, then over
an idle span of the same length; the energy of a decode is the
difference less the idle span's, over fifteen, per megapixel.

## Reproduction

The run is three scripts on a build VM: `build.sh` (fetch each release
by its SHA-256 and build it into the lab's own directory), `stage2.sh`
(fetch the pictures the run reads from their pinned origins, derive the
pictures) and `measure.sh` (every reading, score, deviation and
conformance answer). The readings' reader then holds every reading to
the corpus's or the derived table's SHA-256. Until the block after this
one brings the scripts into the repository as a task, they are kept
beside the lane's logs; the tables they wrote are the crate's.

## Limits

- One machine and one run, at load 2.32 on 64 vCPUs at the start, where
  the run of 2026-12-28 had 125.57. Between the two runs moxcms's 8-bit
  ratio moved by 0.116, and the one picture of webp-decode-lossy-alpha
  by 0.118 with image-webp unchanged. The ratios are the figures to
  trust, and they need paired runs.
- The 16-bit transforms start from 8-bit samples.
- JPEG encoders all at 4:2:0; mozjpeg at its own defaults (progressive,
  trellis); FFmpeg's mjpeg time leaves out its RGB to YUV step.
- GIF pictures were quantised by the run's own median cut, giflib
  offering none.
- libtiff's `depth/` pictures, JPEG XL conformance, AVIF and
  raw.pixls.us are pinned in the corpus but not measured: no atomos
  engine reads them yet.
- WebP's malformed and animated files and TIFF's compressed ones are not
  in the corpus (above).
