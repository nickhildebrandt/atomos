# 0360 -- The PDF image codecs: SIMD, time, memory and samples

**Date:** 2026-12-24
**Question:** Four numbers decision 0254 and the block pdfcodecs (roadmap
M22.188) ask for:
1. What do zune-jpeg's SIMD features buy, decoding whole and at a half, a
   quarter and an eighth, on the corpus's JPEGs and on photographs -- the
   one feature set of the workspace, for the decode helper and the PDF
   engine alike?
2. What does hayro's own SIMD (`fearless_simd`, its `simd` feature) buy
   its JPEG 2000 and JBIG2 decoders, which atomos adopted without it (Q9)?
3. How do atomos's adopted codecs -- `atomos-jpeg2000`, `atomos-jbig2`,
   `atomos-ccitt` -- compare with upstream hayro at the pinned commit and
   with OpenJPEG in decode time and peak memory, on the corpus's 20
   largest images of each kind?
4. Do they decode the same samples?

**Answer:**
1. **zune-jpeg keeps its default features, SIMD on** (`x86`, `neon`,
   `std`): a whole decode takes 0.743 [0.733, 0.752] of the scalar time on
   all 2,259 of the corpus's JPEGs, 0.568 [0.502, 0.644] on its 20 largest
   and 0.490 on two photographs of 12 and 24 megapixels; at a half 0.951,
   0.914 and 0.815. At a quarter and an eighth it is one or two per cent
   slower on the corpus's small pictures (1.011 and 1.020 of microseconds)
   and level or faster on the large ones. Nothing in the workspace's manifests
   changes: its features are already the defaults.
2. **hayro's SIMD halves the time of the very largest JPEG 2000 images and
   does nothing for the rest.** JPX: 0.802 of the scalar time over the 20
   largest (geometric mean), but 0.40 on the one image of 212 megapixels
   and 0.71 on the next; 0.94 to 0.96 on the others. JBIG2 1.005, CCITT
   1.052 (no SIMD path). Peak memory is the same either way. atomos keeps
   SIMD out (Q9): it would bring `fearless_simd`, a dependency with unsafe
   code inside, for the images a PDF viewer decodes reduced anyway
   (REQ-PDF-23) and the budget refuses whole (below). It is put to the
   owner as a question in the block's report.
3. **atomos's codecs are as fast as upstream's within 13 %, and use less
   memory.** atomos over upstream, geometric mean with 95 % interval: JPX
   1.129 [1.076, 1.184], JBIG2 0.970 [0.906, 1.035], CCITT 0.668 [0.531,
   0.830]. Peak resident memory: JPX's largest image 5.1 GB against
   upstream's 7.5 GB (median ratio 0.93 over the 20), JBIG2 0.96, CCITT 0.34
   (the rows packed one bit a pixel, against upstream's eight bits).
   OpenJPEG 2.5.3 took 12.7 s for the 20 largest JPX images where upstream
   hayro took 6.6 s, slower on every one, and 3.3 GB peak on the largest
   against hayro's 7.5 GB.
4. **atomos decodes every one of the 60 images byte for byte as upstream
   does.** Against OpenJPEG, the 19 JPX images compared lie within 1 of its
   samples (one CMYK image: 61 of 1,642,659 by 2, through OpenJPEG's
   conversion to RGB); the 212-megapixel image was too large for the lab's
   comparison.

**Not reproducible:** of the lab -- a Cargo workspace of its own outside
the tree, 425 MB in all -- the workspace's two manifests, the copies of the
atomos and hayro crates its programs were built on and the corpus's images
they read were not brought into the repository; its bench programs, scripts
and logs were (the commands, below).

## What the numbers mean for the engine

The JPEG 2000 image of 212 megapixels (`issue19517`, 12,608 by 16,806, four
channels) is the corpus's worst case: its planes are 32-bit floats, so
any decoder holds gigabytes for it. Under the engine's default limits --
one stream decodes to at most 1 GiB (`pdf-syntax`'s `Limits::DEFAULT`,
which an image is held to) -- atomos refuses it whole, said as the budget's
end, before a plane exists; drawn on a screen it decodes at the reduced
resolution its drawn size asks for, a sixteenth of the samples at two
levels down. That is why hayro's SIMD, which pays only there, is not taken.

atomos's JPEG 2000 decoder is 13 % slower than upstream's, both built with
the product's profile and its overflow checks: the difference is the
budget's accounting (each list reserved as it grows, work spent per
code-block and row) and checked arithmetic where upstream indexes. It is
the price REQ-PDF-17 and REQ-PDF-18 set, measured here; a later block can
look for it in a profile.

## The machines

Every run was on a build VM of the same kind: 64 processors of an AMD EPYC
9V45 (Zen 5), 251 GB of memory, local NVMe, Debian 13's kernel
6.12.122+deb13-cloud-amd64.

- 1 and 2 (zune-jpeg, hayro's SIMD): atomos-build19 and atomos-build12;
  the load average was 10 to 20 during the runs (logged each round).
- 3 and 4 (atomos, upstream, OpenJPEG): atomos-build14; its
  load average was 150 to 184 during the runs (other lanes' builds), so the
  absolute times are pessimistic and the intervals wide. The two
  implementations ran alternately, each image one after the other, the
  order swapped each round, each run a fresh process (Georges et al. 2007),
  so the ratios are fair; their intervals say how firm. OpenJPEG's figures
  are from atomos-build11 (its load was not logged), against upstream's
  from atomos-build12.

rustc and cargo 1.101.0. The comparison of atomos and upstream (3) used the
product's release profile for both (opt-level 3, fat LTO, one codegen
unit, `panic = "abort"`, `overflow-checks = true`); the SIMD comparisons
(1, 2) the lab's release profile (opt-level 3, thin local LTO, overflow
checks off), the same for both sides of each ratio. All runs went on the
build VMs under `nice -n 19`.

## The statistics

Each image was decoded in 5 rounds, an image's value the median of its
rounds; for zune-jpeg in two rounds, one in each order (scalar first, then
SIMD first), each the median of 7 passes, an image's value the mean of the
two. A ratio over images is the geometric mean of
the images' ratios, with a 95 % percentile-bootstrap interval over the
images (5,000 resamples, seed 1; Kalibera and Jones 2013). Peak memory is
the process's `VmHWM` at the end of the decode (one process a decode, the
file read into memory first), its largest over the rounds.

## The input

Strand C's corpus of decision 0254's research (`pdfengine`): the pdf.js
test set at commit fee7cd0a70f98f3b3daed070ea6a3e16596b842d and GovDocs1's
`000.zip`, 1,341 files. Every image stream of every file was written out by
a lab program on `atomos-pdf-syntax` (its filters applied up to the image
filter, the image dictionary's `/Width`, `/Height`, `/BitsPerComponent`,
`/ColorSpace` and `/DecodeParms` kept, a JBIG2 stream's `/JBIG2Globals`
decoded beside it): 3,477 images -- 2,260 DCT, 1,039 CCITT, 113 JBIG2 and
65 JPX, 84 MB. "The 20 largest" are each kind's 20 of largest stated area.
The photographs are two synthetic pictures of 12 and 24 megapixels (4,000
by 3,000 and 6,000 by 4,000, RGB, 4:2:0) written by Pillow 11.1.0.

## 1. zune-jpeg's SIMD

zune-jpeg 0.5.17 built twice: `default-features = false, features =
["std"]` (scalar) and with `x86` and `neon` added (its defaults), each JPEG
decoded to RGB or grey as `atomos-pdf-image` asks, whole and with
`jpeg_set_scale` at a half, a quarter and an eighth. SIMD over scalar:

| Set | Images | Whole | Half | Quarter | Eighth |
| --- | --- | --- | --- | --- | --- |
| The corpus | 2,259 | 0.743 [0.733, 0.752] | 0.951 [0.945, 0.956] | 1.011 [1.006, 1.016] | 1.020 [1.016, 1.025] |
| Its 20 largest | 20 | 0.568 [0.502, 0.644] | 0.914 [0.879, 0.950] | 0.969 [0.950, 0.987] | 0.978 [0.964, 0.991] |
| Photographs | 2 | 0.490 [0.454, 0.530] | 0.815 [0.792, 0.840] | 0.959 [0.949, 0.969] | 1.006 [1.001, 1.012] |

The photograph of 24 megapixels: 78.2 ms scalar and 41.4 ms with SIMD
whole, 67.0 and 56.3 at a half, 42.7 and 41.4 at a quarter, 30.2 and 30.6
at an eighth; the one of 12 megapixels 37.2 and 16.9 whole. A first run on a VM with a load of about two per processor
(atomos-build10) gave the same order for the whole decode and a quarter
scale 16 % slower with SIMD; repeated on a quieter VM, that was the load.

## 2. hayro's SIMD

hayro-jpeg2000, hayro-jbig2 and hayro-ccitt at abc33a272, built with and
without their `simd` feature (`fearless_simd` 1, as their manifest asks),
decoded as
hayro-syntax's filters call them. With SIMD over without, 20 largest each:

| Codec | Ratio (geometric mean) | Lowest | Total without | Total with | Peak memory |
| --- | --- | --- | --- | --- | --- |
| JPX | 0.802 | 0.40 | 6,576.6 ms | 3,055.5 ms | 7,527 MB both |
| JBIG2 | 1.005 | 0.94 | 65.9 ms | 66.2 ms | 11 MB both |
| CCITT | 1.052 | 0.94 | 46.1 ms | 47.9 ms | 22 MB both |

The JPX images by time: `issue19517` 5,546.7 ms without and 2,206.7 ms
with (0.40); `issue5567` 385.2 and 272.5 (0.71); the next three 0.94 to
0.95.

## 3. atomos, upstream and OpenJPEG: time and memory

atomos's three codecs at the block's staged tree (`git write-tree`
e2d3a71960b8df64c56761a2e3aebdeb022c0594 on develop c533a1e053), decoded
as `atomos-pdf-image` calls them, under a budget of no limit; upstream as
in 2, without SIMD. atomos over upstream:

| Codec | Ratio [95 %] | Total atomos | Total upstream | Peak memory, median ratio | Largest peak |
| --- | --- | --- | --- | --- | --- |
| JPX | 1.129 [1.076, 1.184] | 10,230.0 ms | 10,898.2 ms | 0.93 | 5,104 MB against 7,525 MB |
| JBIG2 | 0.970 [0.906, 1.035] | 91.3 ms | 97.0 ms | 0.96 | 4 MB against 11 MB |
| CCITT | 0.668 [0.531, 0.830] | 50.5 ms | 57.6 ms | 0.34 | 5 MB against 22 MB |

The totals are the sum of the medians under the VM's load; the ratios are
the figures to read.

**Each image** (ms, median of 5 rounds with the lowest and highest; peak MB):

| Codec | Image | Size | atomos | upstream | atomos MB | upstream MB |
| --- | --- | --- | --- | --- | --- | --- |
| Jpx | 0030-8-pdfjs_test_pdfs_issue19517_pdf | 12608 by 16806 | 8765.86 (8322.93..9099.20) | 9621.58 (7665.13..11238.35) | 5104 | 7525 |
| Jpx | 0035-2-pdfjs_test_pdfs_perf_codecs_jpx_pdf | 1800 by 2330 | 147.96 (136.24..157.24) | 124.12 (114.82..147.24) | 87 | 85 |
| Jpx | 0029-11-pdfjs_test_pdfs_issue5567_pdf | 1500 by 1125 | 511.12 (490.58..577.62) | 448.76 (437.33..520.62) | 38 | 36 |
| Jpx | 0029-11-pdfjs_test_pdfs_issue5549_pdf | 1090 by 725 | 171.87 (157.73..176.82) | 153.12 (145.92..171.34) | 14 | 16 |
| Jpx | 0029-43-pdfjs_test_pdfs_issue5481_pdf | 1090 by 725 | 175.70 (164.82..186.93) | 153.80 (146.62..184.65) | 14 | 16 |
| Jpx | 0029-5-pdfjs_test_pdfs_issue5481_pdf | 1090 by 725 | 181.64 (145.29..206.66) | 162.11 (140.00..185.48) | 14 | 16 |
| Jpx | 0018-69-govdocs_000142_pdf | 1039 by 527 | 47.50 (36.92..52.08) | 40.45 (33.86..46.51) | 12 | 13 |
| Jpx | 0018-137-govdocs_000208_pdf | 461 by 719 | 27.11 (22.46..27.99) | 20.25 (20.11..33.99) | 4 | 4 |
| Jpx | 0029-8-pdfjs_test_pdfs_issue5475_pdf | 512 by 512 | 35.01 (30.92..48.65) | 28.41 (24.46..39.00) | 5 | 4 |
| Jpx | 0018-244-govdocs_000208_pdf | 653 by 384 | 24.97 (19.46..26.30) | 18.16 (17.11..20.53) | 7 | 7 |
| Jpx | 0018-717-govdocs_000208_pdf | 301 by 826 | 12.15 (9.40..15.20) | 11.76 (11.51..25.43) | 7 | 7 |
| Jpx | 0018-432-govdocs_000208_pdf | 301 by 826 | 12.26 (10.63..17.79) | 11.14 (10.02..11.73) | 7 | 7 |
| Jpx | 0018-107-govdocs_000208_pdf | 301 by 826 | 16.87 (12.07..20.38) | 12.84 (11.23..15.44) | 7 | 7 |
| Jpx | 0018-412-govdocs_000208_pdf | 301 by 826 | 11.85 (11.40..13.57) | 11.49 (8.22..15.85) | 7 | 7 |
| Jpx | 0018-443-govdocs_000208_pdf | 301 by 826 | 12.07 (8.95..16.21) | 11.57 (8.49..15.55) | 7 | 7 |
| Jpx | 0018-362-govdocs_000208_pdf | 301 by 826 | 11.52 (11.38..12.59) | 10.14 (9.08..15.46) | 7 | 7 |
| Jpx | 0018-334-govdocs_000208_pdf | 301 by 826 | 12.46 (11.56..15.55) | 11.43 (9.21..11.61) | 7 | 7 |
| Jpx | 0018-386-govdocs_000208_pdf | 301 by 826 | 11.39 (8.79..20.30) | 11.24 (10.68..20.81) | 7 | 7 |
| Jpx | 0018-455-govdocs_000208_pdf | 301 by 826 | 13.95 (10.86..17.84) | 15.14 (13.06..20.96) | 7 | 7 |
| Jpx | 0018-239-govdocs_000208_pdf | 701 by 316 | 26.78 (22.70..30.97) | 20.70 (19.70..28.18) | 6 | 7 |
| Jbig2 | 0030-611-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 7.41 (5.60..11.74) | 7.46 (6.70..10.87) | 4 | 11 |
| Jbig2 | 0030-172-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 9.90 (8.80..10.68) | 9.43 (8.96..13.33) | 4 | 11 |
| Jbig2 | 0030-263-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 9.01 (8.35..13.00) | 8.46 (7.33..12.08) | 4 | 11 |
| Jbig2 | 0030-323-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 6.84 (5.28..7.59) | 6.72 (5.95..9.15) | 4 | 11 |
| Jbig2 | 0030-394-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 9.22 (8.31..14.01) | 9.12 (8.70..12.49) | 4 | 11 |
| Jbig2 | 0030-298-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 8.62 (7.79..9.77) | 10.50 (6.54..12.05) | 4 | 11 |
| Jbig2 | 0030-209-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 10.05 (8.50..10.64) | 12.93 (9.45..15.73) | 4 | 11 |
| Jbig2 | 0030-103-pdfjs_test_pdfs_issue12963_pdf | 2480 by 3506 | 10.92 (7.37..16.37) | 14.21 (8.22..24.46) | 4 | 11 |
| Jbig2 | 0037-2-pdfjs_test_pdfs_perf_codecs_jbig2_pdf | 2550 by 3300 | 10.63 (9.74..14.26) | 10.62 (9.55..14.18) | 4 | 11 |
| Jbig2 | 0063-5-trailing_7fff_stripped_harder_refine_pdf | 399 by 400 | 4.67 (4.45..8.48) | 3.60 (3.54..4.34) | 2 | 2 |
| Jbig2 | 0062-5-_symbol_symhuffcustom_texthuffcustom_pdf | 399 by 400 | 0.35 (0.32..0.40) | 0.36 (0.31..0.40) | 2 | 2 |
| Jbig2 | 0058-5-tmap_symbol_texthuffrefinecustomdims_pdf | 399 by 400 | 0.35 (0.35..0.40) | 0.33 (0.31..0.35) | 2 | 2 |
| Jbig2 | 0059-5-map_symbol_symbolrefineone_template1_pdf | 399 by 400 | 0.47 (0.45..0.51) | 0.43 (0.41..0.46) | 2 | 2 |
| Jbig2 | 0058-5-tmap_symbol_textbottomrighttranspose_pdf | 399 by 400 | 0.31 (0.30..0.35) | 0.39 (0.34..0.42) | 2 | 2 |
| Jbig2 | 0058-5-tmap_symbol_texthuffrefinecustomsize_pdf | 399 by 400 | 0.36 (0.33..0.42) | 0.35 (0.33..0.36) | 2 | 2 |
| Jbig2 | 0060-5-ap_composite_or_xor_replace_halftone_pdf | 399 by 400 | 0.90 (0.87..0.97) | 0.72 (0.72..0.85) | 2 | 2 |
| Jbig2 | 0061-5-p_symbol_symhuffB5B3_texthuffB7B9B12_pdf | 399 by 400 | 0.31 (0.30..0.39) | 0.33 (0.30..0.36) | 2 | 2 |
| Jbig2 | 0061-5-p_symbol_texthuffrefinecustomposdims_pdf | 399 by 400 | 0.37 (0.34..0.39) | 0.34 (0.32..0.39) | 2 | 2 |
| Jbig2 | 0065-5-mbol_textrefine_negative_delta_width_pdf | 399 by 400 | 0.36 (0.34..0.38) | 0.39 (0.36..0.49) | 2 | 2 |
| Jbig2 | 0062-5-_symbol_symhuffuncompressed_texthuff_pdf | 399 by 400 | 0.24 (0.22..0.30) | 0.33 (0.31..0.38) | 2 | 2 |
| CcittFax | 0031-900-pdfjs_test_pdfs_freeculture_pdf | 9258 by 12259 | 0.56 (0.52..1.35) | 2.37 (1.37..9.13) | 5 | 22 |
| CcittFax | 0031-610-pdfjs_test_pdfs_freeculture_pdf | 8992 by 10384 | 1.28 (1.14..5.21) | 1.96 (1.76..7.85) | 4 | 19 |
| CcittFax | 0018-3-govdocs_000571_pdf | 5639 by 9038 | 0.99 (0.91..1.03) | 2.22 (1.35..10.77) | 4 | 17 |
| CcittFax | 0018-19-govdocs_000761_pdf | 3900 by 5137 | 0.60 (0.60..0.66) | 0.84 (0.66..3.73) | 3 | 10 |
| CcittFax | 0018-23-govdocs_000761_pdf | 3576 by 5078 | 0.89 (0.73..0.96) | 1.95 (0.79..4.19) | 3 | 10 |
| CcittFax | 0018-7-govdocs_000761_pdf | 3906 by 4528 | 0.57 (0.53..0.66) | 1.91 (1.13..3.33) | 3 | 9 |
| CcittFax | 0018-44-govdocs_000147_pdf | 2612 by 3510 | 0.44 (0.39..0.48) | 1.36 (1.16..2.69) | 3 | 8 |
| CcittFax | 0018-12-govdocs_000147_pdf | 2594 by 3525 | 0.48 (0.47..0.50) | 1.25 (1.03..2.94) | 3 | 8 |
| CcittFax | 0018-4-govdocs_000147_pdf | 2588 by 3520 | 0.50 (0.45..0.51) | 1.27 (0.95..5.41) | 3 | 8 |
| CcittFax | 0018-8-govdocs_000147_pdf | 2550 by 3423 | 0.68 (0.57..0.73) | 1.28 (1.14..3.25) | 3 | 8 |
| CcittFax | 0018-88-govdocs_000444_pdf | 2592 by 3324 | 4.56 (4.43..5.52) | 4.11 (3.97..7.50) | 3 | 10 |
| CcittFax | 0018-120-govdocs_000444_pdf | 2592 by 3314 | 4.22 (4.03..5.12) | 3.87 (3.61..6.29) | 3 | 10 |
| CcittFax | 0018-104-govdocs_000444_pdf | 2591 by 3313 | 3.27 (3.16..7.46) | 3.20 (2.78..5.56) | 3 | 10 |
| CcittFax | 0018-128-govdocs_000444_pdf | 2576 by 3307 | 4.30 (4.20..8.18) | 4.23 (3.78..9.83) | 3 | 10 |
| CcittFax | 0018-80-govdocs_000444_pdf | 2561 by 3312 | 5.24 (5.06..6.35) | 4.78 (4.44..6.93) | 3 | 10 |
| CcittFax | 0018-72-govdocs_000444_pdf | 2560 by 3295 | 4.01 (3.92..5.27) | 3.53 (3.18..6.11) | 3 | 10 |
| CcittFax | 0018-48-govdocs_000444_pdf | 2560 by 3295 | 5.16 (5.11..6.34) | 5.18 (4.17..6.88) | 3 | 10 |
| CcittFax | 0018-64-govdocs_000444_pdf | 2560 by 3295 | 4.75 (4.65..5.75) | 4.67 (3.78..10.90) | 3 | 10 |
| CcittFax | 0018-56-govdocs_000444_pdf | 2560 by 3295 | 4.88 (4.59..6.12) | 4.80 (3.92..6.96) | 3 | 10 |
| CcittFax | 0018-96-govdocs_000444_pdf | 2560 by 3295 | 3.11 (3.09..3.70) | 2.86 (2.56..5.52) | 3 | 10 |

An image's name is its file's in the corpus and its object's number; the
size is the one its dictionary states.

OpenJPEG 2.5.3 (Debian's `libopenjp2-7` and `libopenjp2-tools`
2.5.3-2.1~deb13u2, unpacked with `dpkg-deb -x` beside the run, never
installed): `opj_decompress -i <image> -o <image>.raw -quiet`, one process
an image, its start-up and the writing of the samples included. Its 20
largest JPX images took 12,661.9 ms against upstream hayro's 6,576.6 ms
(the same rounds of 2, scalar); hayro was faster on all 20, the closest
`issue5567`, 385 against 408 ms; OpenJPEG's peak on
`issue19517` was 3,326 MB against hayro's 7,525 MB.

## 4. The samples

Each implementation's samples written once, 8 bits a sample, interleaved
(a bilevel image as 0 for black and 255 for white):

- **atomos against upstream:** identical, byte for byte, on all 20 JPX, 20
  JBIG2 and 20 CCITT images. The adoption changed no decoded sample of the
  corpus; the departures its ATTRIBUTION files list (the damaged rows of
  ISO 32000-2 Table 11 in CCITT, among them) are reached by none of these
  images.
- **atomos against OpenJPEG:** OpenJPEG's planes scaled to 8 bits as atomos
  scales them. Seven images of RGB or grey: within 1 of every sample
  (`perf_codecs_jpx`, `issue5481` twice, `issue5549`, `issue5567`, one of
  `govdocs_000208`, `issue5475`). Eleven images with a palette of CMYK
  colours and one CMYK image: OpenJPEG writes them converted to RGB (its
  `color_cmyk_to_rgb`), atomos keeps CMYK and describes it; atomos's CMYK
  put through that function lies within 1 of OpenJPEG's RGB on the eleven,
  and within 2 on the CMYK image `govdocs_000142`, 61 of 1,642,659 samples
  by 2 (`results/palette.txt`; OpenJPEG's three planes against atomos's
  four channels, so `results/jpxdiff.txt`'s first comparison, by length,
  says nothing of them). `issue19517`, 847,560,192
  samples, was not compared: the lab's comparison reads samples one by one.

## The commands

The lab lived outside the tree, a Cargo workspace of its own
(`scratch-pdfcodecs`, its raw logs under `results/`): `extract/` writes
the corpus's image streams and their index; `zunebench/`,
`upstream/upbench/` and `atombench/` decode one image each and print its
time and `VmHWM`. Its scripts, as they ran with a licence line added and
the lab's root, which six of them change into, made
`${TMPDIR:-/tmp}/scratch-pdfcodecs`, its logs and its four bench programs
lie in
[0360-the-pdf-image-codecs-simd-time-memory-and-samples/](0360-the-pdf-image-codecs-simd-time-memory-and-samples/).
The programs lie there as text, the lab's as they ran, each file's name
with `.txt` added so that no rule of the workspace reads them as its code:
[extract/src/main.rs.txt](0360-the-pdf-image-codecs-simd-time-memory-and-samples/extract/src/main.rs.txt)
and
[extract/Cargo.toml.txt](0360-the-pdf-image-codecs-simd-time-memory-and-samples/extract/Cargo.toml.txt),
and the same two files under
[zunebench/](0360-the-pdf-image-codecs-simd-time-memory-and-samples/zunebench/),
[upstream/upbench/](0360-the-pdf-image-codecs-simd-time-memory-and-samples/upstream/upbench/)
and
[atombench/](0360-the-pdf-image-codecs-simd-time-memory-and-samples/atombench/);
to build one, drop the `.txt`. Their manifests take their edition, version
and dependencies from the lab's workspace (`workspace = true`), whose two
manifests -- the lab's root `Cargo.toml`, of `extract/`, `zunebench/`,
`atombench/` and the atomos crates, and `upstream/Cargo.toml`, of
`upbench/` and the hayro crates -- are not in the repository. They name by
path the lab's copies of crates, which stay outside with the corpus: of
atomos's crates at the record's commit (`atomos-budget`,
`atomos-pdf-syntax`, `atomos-ccitt`, `atomos-jbig2` and `atomos-jpeg2000`,
under `crates/`) and of hayro's `hayro-ccitt`, `hayro-jbig2` and
`hayro-jpeg2000` as published at abc33a272 (under `upstream/`). The two
logs of 1 are not in the repository (`zune-run1-build10.log`, 670,361
bytes, SHA-256
`996c4fd5e293f9d933a94d8aef853b2102c880224654ad5efe944dcfe2631b20`, and
`zune-run2-build19.log`, 774,278 bytes, SHA-256
`54c6930b06197c0344b0a419585d9a5206cd2579a937b5f1124be2afd3488c27`). The
scripts ran from the lab's root on a build VM, the last on atomos-build14:

    bash zunebench/run.sh     # 1, orders AB and BA
    bash upstream/run.sh      # 2, scalar and simd, 5 rounds
    bash openjpeg/run.sh      # 3, OpenJPEG, 5 rounds
    bash compare/run.sh       # 3 and 4, atomos and upstream
    python3 -I compare/palette.py target/diff target/largest-Jpx.tsv

## What would change the answer

- A JPEG decoder of the workspace's own with SIMD of its own, or zune-jpeg
  dropping its SIMD paths: 1 again.
- An image of hundreds of megapixels a person needs at full resolution
  (printing, export): hayro's SIMD, 2, matters then, and so does the 13 %
  of 3.
- The budget's accounting optimised: 3 again.
