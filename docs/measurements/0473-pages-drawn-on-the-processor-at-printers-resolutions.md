# 0473 -- Pages drawn on the processor at printers' resolutions

**Date:** 2026-12-27 (the timed runs 21:33-22:42 CET; study printdrawing)
**Question:** Decision
[0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md)
point 6 (the owner, D-20261227-2100) sends every printer raster, never PDF,
drawn by the print service on the processor. Is one processor core, or
several, fast enough to draw and encode pages at 600 and 1200 dpi, in grey
and in colour, against an office printer's 20 to 65 pages a minute (3.0 to
0.92 s a sheet)? What memory does a page need, what does PWG Raster's
encoding cost, and how do Ghostscript and MuPDF, the engines CUPS prints
with, fare on the same pages?
**Answer:** **Yes, for office documents on one core.** At 600 dpi a
GovDocs page is drawn and encoded in 43 ms (colour) and 54 ms (grey) at the
median, 273 and 282 ms at p99, at most 382 ms: one core sustains 976 to
1,165 pages a minute, 15 to 33 times an office laser of 35 to 65. At 1200
dpi: 142 and 181 ms at the median, 500 and 535 ms at p99, one page 1.33 s.
On pdf.js's stress corpus at 1200 dpi in colour, 2.15 % of pages took over
1 s and 0.72 % over 3 s on one thread; with each page's fastest of one
thread, eight threads and eight bands (bands tried on the 20 heaviest
pages), 3 of 1,117 took over 2 s, one of them a page that failed. PWG Raster's encoding takes at most
0.31 s on every page. Memory is the page's RGBA target and more: 514 MiB
(539 MB) for Letter at 1200 dpi, with single pages up to 8,510 MiB (8.3 GiB; a tiling
pattern at 600 dpi; transparency pages up to 6,762 MiB, 6.6 GiB) and one past 24 GiB. **The drawing figures are a stand-in's:** hayro's
interpreter drawing through vello_cpu 0.5.0 timed whole pages, since
atomos-tile-raster was not yet built. The stand-in's slow tail is hayro's
soft masks, groups and shadings drawn page-sized on one thread, as
MuPDF's banded times on the same pages show (18 of the 20 heaviest pages
in at most 1.1 s at 1200 dpi). **Correctness was not compared:** no page was
judged against a reference picture.

---

## Input and hardware

- **Machine:** atomos-build2, an Azure Spot VM of 64 vCPU (AMD EPYC 9V45,
  Zen 5, 32 cores of two threads, 128 MiB of L3 in four parts), 251 GiB,
  Debian 13 (its kernel and storage were not recorded), Rust 1.101.0;
  close to idle in every timed run (0 to 23.4 % busy by `/proc/stat` in
  15-s samples, load 0.00 to 0.17 per vCPU, no
  steal), but for the last 15 s of the pdf.js 1200-dpi reference run, when
  other work came onto it (79-80 % busy). Against measurement
  [0472](0472-where-the-pdf-engine-spends-the-processor-s-time-per-page.md)'s
  machine the same 200 GovDocs pages took 0.955 of the time at the median
  (p10 0.875, p90 1.048). A first run (A1) was lost when Azure evicted the
  machine at 20:25:26Z; none of its figures are used.
- **The stand-in:** 0472's engine -- hayro at git
  e189820e21fb499d20fd61977a6ed9099263a3cf and vello_cpu 0.5.0 copied with
  timers, which here are inert -- in the harness `pdbench`; built with
  `cargo build --release` in the harness's own profile (opt-level 3, no
  target processor; vello chooses its SIMD level at run time), and with
  `--features mt --target-dir target/mt` for vello_cpu's `multithreading`
  (rayon 1.12.0 and eight more packages added to the harness's lock by that
  build). Not atomos's release profile: the engine is a foreign one that
  0423 removes.
- **What the stand-in over- and understates.** It overstates the heavy
  pages: hayro draws every soft mask and transparency group as a separate
  page-sized offscreen render on one thread and then converts the mask per
  pixel, samples non-axial shadings per texel, and decodes and resamples
  whole images. It understates what it does not draw: colour management
  (sRGB in and out, no ICC transform, no CMYK through a profile), overprint
  and separations, and whatever hayro skips or draws wrongly.
- **Corpora,** the lists of 0472 (pdf.js at mozilla/pdf.js
  94483ba72639bf578df3d76622cb664e035483d8; GovDocs1 thread `000.zip`, its
  first 200 PDFs), the **first page of every file**: 1,117 pdf.js pages (17
  files do not open, one has no page) and 200 GovDocs pages.
- **The page:** drawn at 600 or 1200 dpi; a page larger than A4 and Letter
  together (612 by 842 points, either way round) scaled down to fit, as a
  print service fits it to the paper (10 GovDocs and 47 pdf.js pages); a
  white opaque background. A4 at 1200 dpi is 9,921 by 14,031 pixels (139
  megapixels), Letter 10,200 by 13,200 (135).
- **The references:** Ghostscript 10.05.1, the VM's own Debian package
  (`10.05.1~dfsg-1+deb13u3`, nothing installed), and MuPDF 1.28.7 built in
  the run's block from its release tarball (SHA-256
  4052527c5064dc15033f8c2d842665afd409be520c9f52945ef703e5dec9d3ea,
  `make build=release HAVE_X11=no HAVE_GLUT=no`). Poppler was not built.

## Method

- **Times per page:** one fresh process per page and resolution; repetition
  0 cold, then three warm, the warm median kept; each repetition parses the
  file again with empty caches, and the parse (median 0.1 ms) is outside
  the times.
  - *draw:* from the context's creation through interpretation, strips and
    fine to the finished RGBA8 pixmap; the thread's processor time equals
    its wall time (median ratio 1.000);
  - *grey:* RGBA8 to 8-bit grey by Rec. 709's weights on the encoded values,
    `(54 R + 183 G + 19 B + 128) >> 8`, one thread;
  - *PWG grey, PWG sRGB:* PWG 5102.4-2012 §4.4's page bitmap (a line's
    repeat octet, then runs of 1 to 128 repeated or literal pixels), sGray
    8 from the grey buffer and sRGB 24 from the RGBA8 with alpha dropped,
    one thread each; the bytes include the 1,796-octet page header. The
    encoder reproduces the standard's 8x8 sRGB sample octet for octet (87
    octets) and its grey sample (21 octets), 200 random images read back
    equal through a decoder, and all 200 GovDocs pages at 600 dpi decode
    back to their source in both encodings.
  - Apple Raster was not encoded: its lines are of the same run-length
    family, so its cost is inferred to be of the same order, not measured.
- **Peak memory:** the process's `VmHWM` after the pixmap and at the end,
  the file and the binary included, the largest of four repetitions; each
  process under `prlimit --as` of 24 GiB and a 60-s watchdog per
  repetition.
- **Threads,** two ways:
  1. vello_cpu's own multithreaded dispatcher
     (`RenderSettings { num_threads: N }`): strips and fine in parallel,
     hayro's interpretation, image decoding, masks and offscreen renders
     on the calling thread; whole corpora with 8 workers, the 20 heaviest
     pages with 1, 2, 4, 8 and 16;
  2. bands (`--bands K`): K threads, each parsing the file and interpreting
     the whole page again into a target one band high; timed from a
     barrier after the parses to the last band; K of 4 and 8 on the 20
     heaviest pages.
- **Judgement:** colour = draw + PWG sRGB; grey = draw + grey + PWG grey; a
  page that failed counts as slower than every bound.

**Commands** (abridged to their main steps; the verbatim scripts are the
runs' command files named below; from the coordination host in the
harness's repository, each run a user unit of its own):

```
VM_HOST=atomos-build2 VM_RUN_TIMEOUT=5400 vm-run.sh <harness> -- bash -c '<runA.cmd>'
  python3 -I lab/prun.py target/release/pdbench target/files-<corpus>.txt target/runA/st-<corpus> --dpi 600,1200 --reps 4 --jobs 4
  python3 -I lab/prun.py target/mt/release/pdbench ... --reps 3 --jobs 2 --threads 8 --no-post
  ... --threads {0,1,2,4,8,16} --reps 4 --jobs 1 --no-post      (scaling, the 20 heaviest pages)
  ... --bands {4,8} --reps 3 --jobs 1                          (bands)
gs -q -dNOPAUSE -dBATCH -dSAFER -dUseCropBox -sDEVICE=pwgraster -r<dpi> -dcupsColorSpace=18|19 \
   -dcupsBitsPerColor=8 -dFirstPage=<n> -dLastPage=<n> -sOutputFile=/dev/null <file>
mutool draw -q -r <dpi> -c gray|rgb -F pgm|ppm -o /dev/null <file> <n>
  eight threads: gs -dNumRenderingThreads=8 -dMaxBitmap=0; mutool -T 8 -B 256
```

Ghostscript's `pwgraster` device is the one cups-filters' `gstoraster`
drives: drawing and PWG encoding (a probe read the header back: sGray 8
and sRGB 24 as asked). `mutool draw` writes PNM, having no PWG encoder. The
references were run at pdbench's effective resolution (dpi times the fit),
each page in a fresh process, under `timeout -s KILL 60` and the same cap;
their times include the process's start and the parse, so pdbench's
comparison figure is its cold repetition.

## Results

### Outcomes

| Corpus | dpi | Drawn | Fitted | Do not open | Timed out (60 s) | Panicked | Killed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GovDocs | 600 | 200 | 10 | 0 | 0 | 0 | 0 |
| GovDocs | 1200 | 200 | 10 | 0 | 0 | 0 | 0 |
| pdf.js | 600 | 1,117 | 47 | 17 | 0 | 0 | 0 |
| pdf.js | 1200 | 1,116 | 47 | 17 | 0 | 0 | 1 |

`tiling-pattern-box.pdf` at 1200 dpi aborted at the 24 GiB cap on one and on
eight threads; at 600 dpi it drew in 1.66 s with a peak of 8,510 MiB (8.3 GiB).

### One thread: drawing (ms)

| Corpus | dpi | Pages | Median megapixels | Median | p90 | p99 | Max | Cold median | Cold p90 | Cold p99 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| GovDocs | 600 | 200 | 33.7 | 30.0 | 50.9 | 250 | 344 | 33.5 | 56.4 | 277 |
| GovDocs | 1200 | 200 | 135 | 88.3 | 152 | 435 | 1,252 | 95.7 | 163 | 461 |
| pdf.js | 600 | 1,117 | 27.7 | 14.7 | 50.6 | 544 | 4,168 | 15.5 | 56.2 | 555 |
| pdf.js | 1200 | 1,116 | 111 | 56.4 | 147 | 1,569 | 15,082 | 57.2 | 155 | 1,628 |

### Grey conversion and PWG Raster (one thread; ms; MB with the header; % of the raw bitmap)

| Corpus | dpi | Grey median | PWG grey median / p90 / max | Grey MB median / p90 | % raw | PWG sRGB median / p90 / max | sRGB MB median / p90 | % raw |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| GovDocs | 600 | 15.2 | 9.3 / 15.0 / 30.5 | 1.38 / 3.45 | 4.1 | 14.0 / 21.0 / 38.2 | 2.91 / 7.34 | 2.9 |
| GovDocs | 1200 | 57.6 | 31.7 / 48.4 / 78.5 | 3.12 / 6.51 | 2.3 | 49.3 / 69.1 / 102 | 6.58 / 14.44 | 1.6 |
| pdf.js | 600 | 11.3 | 1.0 / 8.4 / 93.3 | 0.03 / 1.35 | 0.6 | 3.8 / 12.8 / 105 | 0.05 / 3.04 | 0.4 |
| pdf.js | 1200 | 48.1 | 4.0 / 27.3 / 257 | 0.06 / 2.75 | 0.3 | 17.2 / 45.0 / 308 | 0.13 / 6.13 | 0.2 |

Grey conversion costs about 0.43 ns a pixel; the encoders depend on the
data (white runs are cheap). A GovDocs page at 1200 dpi in sRGB is 6.6 MB
at the median and 14 MB at p90 on the wire, where raw it would be 405 MB.

### Peak memory (MiB)

| Corpus | dpi | One thread median / p99 / max | Eight threads (vello) median / p99 / max |
| --- | --- | --- | --- |
| GovDocs | 600 | 180 / 272 / 294 | 148 / 253 / 300 |
| GovDocs | 1200 | 673 / 808 / 1,091 | 541 / 693 / 1,089 |
| pdf.js | 600 | 148 / 423 / 8,510 | 125 / 410 / 8,510 |
| pdf.js | 1200 | 549 / 1,433 / 6,757 | 456 / 1,437 / 6,762 |

The floor is the RGBA8 target, 4 bytes a pixel: 514 MiB (539 MB) for Letter
at 1200 dpi, 531 MiB for A4. The maxima are hayro's
page-sized offscreen pixmaps: `perf_transparency_soft_masks` 6,757 MiB (6.6
GiB), `perf_transparency_group_stacks` 6,355 MiB (6.2 GiB), `issue19517`
5,934 MiB (5.8 GiB; one 212-megapixel image), `issue18032` 3,992 MiB (3.9
GiB) at 1200 dpi on one thread.

### Eight threads by vello's dispatcher, whole corpora (ms)

| Corpus | dpi | Median | p90 | p99 | Max | Process processor time, median | Speed-up over one thread, median / p10 / p90 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| GovDocs | 600 | 18.9 | 27.0 | 121 | 284 | 38.7 | 1.52 / 1.40 / 1.97 |
| GovDocs | 1200 | 50.0 | 66.5 | 168 | 1,042 | 112 | 1.74 / 1.57 / 2.38 |
| pdf.js | 600 | 9.9 | 27.2 | 460 | 2,477 | 19.9 | 1.43 / 0.35 / 2.40 |
| pdf.js | 1200 | 36.3 | 67.2 | 1,410 | 9,211 | 73.4 | 1.54 / 0.49 / 2.98 |

The pool's creation costs 0.35 to 0.37 ms a page, more than small pages
gain.

### The 20 heaviest pages: threads and bands (sum of warm medians, ms)

| dpi | One thread | vello 8 | vello 16 | 4 bands | 8 bands |
| --- | --- | --- | --- | --- | --- |
| 600 | 22,467 (19 pages: 19,960) | 17,373 (x1.29) | 17,375 | 6,355 (x3.14) | 3,547 (x5.63) |
| 1200 | 72,279 (19 pages: 69,444) | 53,632 (x1.35) | 50,244 (x1.44) | 19,611 (x3.54) | 11,293 (x6.15) |

The band columns are over the 19 pages that drew in bands: `issue19517`
aborted at the cap there, each band's thread decoding its image again. Of
the 20 pages under vello's dispatcher, those whose work is vello's own fill
and composite scale almost linearly (`axial_shading_many_inputs` 1,262 to
195 ms at 8 threads), and 14 not at all (0.96 to 1.06): their time is
hayro's serial masks and offscreen renders, per-texel shadings or image
decoding. With eight bands every one of the 19 drew in under 2.5 s at 1200
dpi and 0.75 s at 600 dpi (`perf_transparency_group_stacks` 14,890 to 2,409
ms; the shading pages gained least, 2.5 to 2.8 times, hayro sampling the
whole shading again per band). The bands' summed processor time (62 to 66 s
at 1200 dpi) was below one thread's (72 s): band-sized masks are cheaper
than page-sized ones. Bands hardly lowered the peak memory (median 1,126 to
1,162 MiB over 19 pages against 1,302 over 20): every band's thread held its own parse, images
and masks at once; a band-sequential form was not measured.

### Against office printers (share of pages, with their count)

| Corpus | dpi | Threads | Output | > 1 s | > 2 s | > 3 s | Median ms | p99 ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| GovDocs | 600 | 1 | colour | 0 | 0 | 0 | 43 | 273 |
| GovDocs | 600 | 1 | grey | 0 | 0 | 0 | 54 | 282 |
| GovDocs | 600 | 8 | colour | 0 | 0 | 0 | 33 | 153 |
| GovDocs | 600 | 8 | grey | 0 | 0 | 0 | 43 | 158 |
| GovDocs | 1200 | 1 | colour | 0.50 % (1) | 0 | 0 | 142 | 500 |
| GovDocs | 1200 | 1 | grey | 0.50 % (1) | 0 | 0 | 181 | 535 |
| GovDocs | 1200 | 8 | colour | 0.50 % (1) | 0 | 0 | 100 | 264 |
| GovDocs | 1200 | 8 | grey | 0.50 % (1) | 0 | 0 | 141 | 295 |
| pdf.js | 600 | 1 | colour | 0.63 % (7) | 0.36 % (4) | 0.18 % (2) | 18.5 | 549 |
| pdf.js | 600 | 1 | grey | 0.63 % (7) | 0.36 % (4) | 0.18 % (2) | 30.4 | 561 |
| pdf.js | 600 | 8 | colour | 0.63 % (7) | 0.27 % (3) | 0 | 13.9 | 465 |
| pdf.js | 600 | 8 | grey | 0.63 % (7) | 0.27 % (3) | 0 | 25.7 | 474 |
| pdf.js | 1200 | 1 | colour | 2.15 % (24) | 0.90 % (10) | 0.72 % (8) | 73.7 | 1,687 |
| pdf.js | 1200 | 1 | grey | 2.06 % (23) | 0.90 % (10) | 0.72 % (8) | 117 | 1,645 |
| pdf.js | 1200 | 8 | colour | 1.52 % (17) | 0.81 % (9) | 0.54 % (6) | 54.1 | 1,510 |
| pdf.js | 1200 | 8 | grey | 1.52 % (17) | 0.81 % (9) | 0.54 % (6) | 97.2 | 1,524 |

Sustained on one thread (60,000 ms over the mean page time of the corpus,
a job of these pages in a row): GovDocs 1,165 pages a minute (600 dpi
colour), 976 (600 grey), 370 (1200 colour), 298 (1200 grey); pdf.js 1,258,
1,110, 401 and 346. The pdf.js pages over 2 s at 1200 dpi on one thread are
stress files of transparency, shadings or huge images
(`perf_transparency_group_stacks` 15.1 s, `issue16263` 11.6 s,
`perf_transparency_soft_masks` 9.6 s, `issue18032` 6.4 s); the one GovDocs
page over 1 s is `000340` (1.25 s, soft masks).

**With bands as well** (per page the fastest of one thread, vello 8 and
eight bands, bands tried on the 20 heaviest pages alone; the output steps
on one thread; a failed page counts as slower):

| Corpus | dpi | Pages | > 0.92 s | > 1 s | > 1.71 s | > 2 s | > 3 s | Slowest |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| GovDocs | 600 | 200 | 0 | 0 | 0 | 0 | 0 | 185 / 194 ms (colour / grey) |
| GovDocs | 1200 | 200 | 0 | 0 | 0 | 0 | 0 | 281 / 319 ms |
| pdf.js | 600 | 1,117 | 0.18 % (2) | 0.18 % (2) | 0.09 % (1) | 0.09 % (1) | 0 | `issue19517` 2.5 s |
| pdf.js | 1200 | 1,117 | 0.72 % (8) | 0.63 % (7) | 0.27 % (3) | 0.27 % (3) | 0.09 % (1) | `tiling-pattern-box` (failed), `issue19517` 2.8 s, `perf_transparency_group_stacks` 2.5 s |

### Ghostscript and MuPDF on the same pages (wall ms, each page a process)

| Tool | Output | dpi | Corpus | Pages | Failed (killed at 60 s) | Median | p90 | p99 | Max | Peak MiB, median | pdbench cold median / p90 | Pages the tool drew faster |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| gs | grey | 600 | GovDocs | 200 | 0 | 97.5 | 214 | 915 | 2,000 | 34 | 58 / 84 | 1 |
| gs | sRGB | 600 | GovDocs | 200 | 0 | 97.6 | 196 | 778 | 2,160 | 34 | 47 / 76 | 0 |
| gs | grey | 1200 | GovDocs | 200 | 0 | 190 | 317 | 2,436 | 5,823 | 35 | 187 / 254 | 89 |
| gs | sRGB | 1200 | GovDocs | 200 | 0 | 204 | 354 | 2,538 | 6,070 | 36 | 148 / 217 | 7 |
| gs | grey | 600 | pdf.js | 1,117 | 6 (4) | 49.9 | 179 | 1,465 | 7,741 | 32 | 31 / 81 | 34 |
| gs | sRGB | 600 | pdf.js | 1,117 | 6 (4) | 51.1 | 203 | 1,592 | 9,579 | 33 | 19 / 72 | 27 |
| gs | grey | 1200 | pdf.js | 1,116 | 6 (4) | 62.5 | 386 | 3,789 | 44,615 | 33 | 117 / 244 | 509 |
| gs | sRGB | 1200 | pdf.js | 1,116 | 6 (4) | 77.8 | 449 | 5,151 | 52,143 | 34 | 74 / 209 | 251 |
| mutool | grey | 600 | GovDocs | 200 | 0 | 17.1 | 187 | 937 | 1,399 | 41 | 58 / 84 | 163 |
| mutool | rgb | 600 | GovDocs | 200 | 0 | 27.8 | 230 | 1,158 | 1,609 | 106 | 47 / 76 | 155 |
| mutool | grey | 1200 | GovDocs | 200 | 1 (0) | 39.8 | 360 | 3,354 | 3,488 | 138 | 187 / 254 | 175 |
| mutool | rgb | 1200 | GovDocs | 200 | 1 (0) | 65.2 | 618 | 3,829 | 4,161 | 395 | 148 / 216 | 170 |
| mutool | grey | 600 | pdf.js | 1,117 | 21 (2) | 10.8 | 109 | 796 | 9,375 | 40 | 31 / 81 | 540 |
| mutool | rgb | 600 | pdf.js | 1,117 | 21 (2) | 15.6 | 104 | 840 | 10,707 | 101 | 19 / 72 | 464 |
| mutool | grey | 1200 | pdf.js | 1,116 | 25 (3) | 23.1 | 300 | 2,100 | 32,494 | 136 | 117 / 244 | 609 |
| mutool | rgb | 1200 | pdf.js | 1,116 | 25 (3) | 41.1 | 289 | 2,614 | 40,688 | 361 | 74 / 209 | 521 |

Shares of pages over 1, 2 and 3 s at 1200 dpi on pdf.js, one thread:
Ghostscript grey 4.75 / 2.69 / 2.15 %, sRGB 5.47 / 3.32 / 2.51 %; MuPDF grey
5.02 / 3.41 / 2.96 %, rgb 5.65 / 3.85 / 2.96 %; pdbench 2.15 / 0.90 / 0.72 %.
Ghostscript was killed at 60 s on four pdf.js files at 600 dpi that pdbench
drew in 0 to 90 ms (`bug1978317`, `bomb_giant` and two
`tiling-pattern-tiny-steps`); MuPDF on two (the `tiling-pattern-tiny-steps`
files), and it exits 1 on 14 files with "encountered syntax errors; page
may not be correct" after drawing them. pdbench's near-zero times on such
pages prove nothing about their pixels.

**The heaviest pages at 1200 dpi** (wall s; pdbench draws only, warm):

| File | gs 8 threads grey | gs 8 threads sRGB | mutool -T 8 grey | mutool -T 8 rgb | pdbench 1 thread | pdbench vello 8 | pdbench 8 bands |
| --- | --- | --- | --- | --- | --- | --- | --- |
| perf_transparency_group_stacks | 8.71 | 11.37 | 0.78 | 1.07 | 15.08 | 9.21 | 2.41 |
| issue16263 | 2.16 | 2.19 | 0.15 | 0.12 | 11.62 | 2.98 | 1.17 |
| perf_transparency_soft_masks | 8.98 | 10.95 | 0.22 | 0.26 | 9.64 | 8.98 | 1.41 |
| issue18032 | 0.55 | 1.13 | 0.32 | 0.32 | 6.38 | 6.15 | 1.01 |
| bug1721218_reduced | 2.87 | 2.98 | 0.49 | 0.48 | 4.24 | 4.05 | 0.73 |
| issue19517 | 5.55 | 6.00 | killed | killed | 2.86 | 2.73 | aborted |
| personwithdog | 2.07 | 2.23 | 0.25 | 0.26 | 1.86 | 1.83 | 0.67 |
| 000340 (GovDocs) | 5.78 | 6.11 | 0.65 | 0.70 | 1.25 | 1.04 | 0.21 |
| axial_shading_many_inputs | 0.05 | 0.06 | 3.06 | 3.32 | 1.28 | 0.19 | 0.16 |

MuPDF in eight bands draws 18 of the 20 heaviest pages in at most 1.1 s at
1200 dpi where hayro needs 1 to 15 s on one thread: the stand-in's slow tail
is hayro's masks, groups and shadings, not the processor's limit.

## Noise

- Warm repetitions of pages over 100 ms differ ((max - min) / median) by
  2.2 % at the median, 6.7 % at p90, at most 14.8 %.
- The EPYC 9V45 core is faster per thread than many office print servers'
  and laptops' processors; a printer's own embedded processor would be
  several times slower. The figures are a modern x86 core's.

## Conclusion

- One processor core draws and encodes office pages faster, sustained,
  than every printer of the office class prints them, at 600 and at 1200
  dpi (one GovDocs page of 200 at 1200 dpi took 1.33 s, longer than a
  sheet at 65 pages a minute, and below it in bands): 0423 point 6 draws on
  the processor always, with no device in the print service.
- PWG Raster's encoding is no cost that matters (at most 0.31 s, a few
  percent of the raw bitmap on the wire).
- The heavy pages' time is the stand-in's page-sized, serial masks and
  groups; drawn in bands from one interpretation, tile by tile with masks
  clipped to the tile, as atomos-tile-raster is specified, they fall below
  a sheet's interval but for a handful of stress files. The bound is the
  print drawer's gate, measured on the real executor (07-printraster's
  claim on the test laptop).
- Memory must be held to bands: the whole-page target alone is 514 MiB
  for Letter at 1200 dpi, and hayro's page-sized masks reach gigabytes.
  The drawer's bound is a formula of tile, layers and threads
  (01-printdrawer).
- Nothing here says the pages were right: correctness is 0423 point 8's
  proof, against three engines and Ghostscript for print.

## Where the data is

Kept with the project's coordination records,
`~/tcc/offload-logs/printdrawing/`: `strand-measure.md` (this measurement's
full account), `measure/pages.tsv` (one row per page, resolution and thread
form, 1.1 MB), `measure/runA/` (one thread: `raw.tsv`, `events.tsv`, the
verification, the calibration, the processor's use, the lock),
`measure/runA2/` (eight threads and the scaling), `measure/runB/` and
`runB2/` (bands and the references), the tables `measure/tables-A-A2.md`
and `tables-B.md`, the command texts `measure/commands/run*.cmd`, and the
runs' logs `measure-run{A1,A,A2,B,B2}.log` (the lost run A1 among them),
whose `DUMP` lines `lab/undump.py` turns back into files. The harness is
its own repository, `atomos-printdrawing-bench` at 93d4dc6 (`pdbench`,
`src/bin/pdbench.rs`; `lab/prun.py`, `lab/ref.py`, `lab/heavy.py`,
`lab/busy.py`, `lab/panalyze.py`).
