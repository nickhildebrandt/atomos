# 0472 -- Where hayro, the PDF reader atomos adopts, spends the processor's time drawing a page through vello_cpu

**Date:** 2026-12-27 (the run 20:28-20:35 CET; study documentdrawing)
**Question:** Decision [0423](../decisions/0423-pdf-pages-and-the-desktop-drawn-by-the-graphics-card-printing-by-the-processor.md)
moves every value of a drawn pixel of a PDF page from the processor to the
graphics card, and keeps geometry -- flattening, strips, binning -- and
decoding on the processor. When hayro as published -- the reader decision
[0254](../decisions/0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
adopts, with its own render crate, which uses pic-scale and
ab_glyph_rasterizer where atomos's adoption does not -- draws a page
through vello_cpu 0.5 on one thread, standing in for atomos's interpreter,
which is not yet built, how does its processor time split between (a) interpreting
the content and decoding its images, (b) geometry and coverage, and (c)
the per-pixel phase that moves to the card? How much coverage data does a
page make, the volume a split design uploads, and what is the peak memory?
**Answer:** (c) grows with the pixel count: summed over the corpora it is
30 % (pdf.js) and 22 % (GovDocs) of the time at 72 dpi (scale 1), 42 % and
32 % at scale 2, 61 % and 55 % at scale 4; moving all of it to the card
divides the summed processor time by 1.4, 1.7 and 2.6 (pdf.js) or 1.3,
1.5 and 2.2 (GovDocs). Moving vello's own fine stage alone, and leaving
hayro's image resampling, shading sampling and soft-mask building on the
processor, divides it by only 1.1 to 1.3 at scales 1 and 2. (b) is cheap:
strips and binning 5 to 14 %, glyph coverage 2 to 11 %; binning alone 1 to
3 %. (a) does not depend on the scale, and image decoding is its largest
part on the pdf.js set (43 % of the summed time at scale 1). The coverage a
page makes is 5 to 19 KiB at the median (pdf.js) and 229 to 803 KiB
(GovDocs), at most 40 MiB, and grows with the scale, not with the area.
The median peak memory of a page's process is 9 to 43 MiB.

---

## Input and hardware

- **Machine:** atomos-build16, an Azure Spot VM of 64 vCPU (AMD EPYC 9V45,
  Zen 5, two threads a core), Debian 13 (its kernel, memory and storage
  were not recorded by the run); chosen as the least loaded of the
  build machines that are not QA's at 20:26-20:28 (no host was idle). The
  load per core in the run (one-minute average over 64): 0.60 at the start,
  0.77 before the timed part, 0.85 after pdf.js, 0.60 after GovDocs, 0.82
  at the end; the drawing thread's processor time was 98-100 % of its wall
  time.
- **The engine:** hayro at git e189820e21fb499d20fd61977a6ed9099263a3cf
  (2026-12-25; no release of hayro uses vello_cpu 0.5: 0.10.0 on crates.io
  asks for ^0.4), its render crate copied with timers added; vello_cpu
  0.5.0 from crates.io with hayro's features (`std`, `png`, `u8_pipeline`),
  without `multithreading`, copied with timers added and laid in by
  `[patch.crates-io]`; vello_common 0.5.0 unchanged; Cargo.lock from hayro's
  own (zune-jpeg 0.5.17). hayro's defaults: embedded fonts and CMaps,
  anti-aliasing, hinting and the glyph cache on, a white background, as
  `hayro::render` draws.
- **Build:** Rust 1.101.0, `cargo build --release` in the harness's own
  profile (opt-level 3, `debug = 1`, the default codegen units, no target
  processor; vello and pic-scale choose their SIMD level at run time) --
  not atomos's release profile, since the engine measured is a foreign one
  that 0423 removes.
- **Corpora,** fetched on the VM:
  - pdf.js's `test/pdfs` at mozilla/pdf.js
    94483ba72639bf578df3d76622cb664e035483d8 (2026-12-27): its 1,135
    `*.pdf` files (the 466 `.link` files not used); 17 do not open; 1,270
    pages a scale;
  - GovDocs1 thread `000.zip` (Digital Corpora, 486,762,106 bytes): the
    first 200 members by name whose bytes begin `%PDF`; 519 pages a scale.
- **Pages:** the first three of each file, at scale 1 (72 dpi, a point a
  pixel), 2 and 4.

## Method

Exclusive nested timers: a stack of buckets in which entering a bucket
charges the time elapsed to the bucket below it, so that every nanosecond of
a page lands in one bucket, the offscreen renders hayro starts in the middle
of interpretation (soft masks, tiling patterns) included.

| Bucket | Where | Phase |
| --- | --- | --- |
| interp | around `render_into`: content parsing and interpretation, font outlines and hinting, object loading | (a) |
| imgdecode | hayro's `draw_pdf_image` without the nested buckets: the image's codec | (a) |
| other | the harness between buckets (at most 0.2 %) | (a) |
| strips | vello's `fill_path`, `stroke_path`, `fill_rect_fast`, clip layers and paths: flattening and strip generation | (b) |
| coarse | vello's `CommandBucketer::bucket_commands`: binning | (b) |
| glyph | hayro's glyph cache rasterising coverage (glyphs of at most 128 px) | (b) |
| fine | vello's `render_with` without coarse: clearing, fine rasterisation, layers and blending, image sampling | (c) |
| imgprep | hayro's `draw_raster` and `draw_colored_alpha`: resampling, premultiplying, packing | (c) |
| shading | hayro's `shading_paint`: non-axial and non-radial shadings sampled per texel | (c) |
| mask | hayro's soft masks over a target-sized pixmap, and their transfer functions | (c) |

One fresh process per file, page and scale; repetition 0 cold, then three
warm, the warm one of median total kept whole so that its buckets add up;
each repetition parses the file again with empty caches, as a document is
first opened, and the parse is outside the page's time. A watchdog ends a
repetition after 10 s, and `timeout -s KILL 70` ends the process. Peak memory is
the process's `VmHWM` over its four repetitions. Two page processes ran at
once, each on one thread, under `nice -n 19`.

**Command** (abridged to its steps; the verbatim text, with the corpora's
fetch, is the first lines of the run's log; run from the coordination host
in the harness's repository):

```
VM_HOST=atomos-build16 VM_RUN_TIMEOUT=5400 vm-run.sh <harness> -- bash -c '...
  cargo build --release --locked;
  python3 -I lab/run.py target/release/ddbench target/files-pdfjs.txt target/out3/pdfjs --jobs 2 --pages 3;
  python3 -I lab/run.py target/release/ddbench target/files-govdocs.txt target/out3/govdocs --jobs 2 --pages 3;
  python3 -I lab/run.py target/release/ddbench target/files-pdfjs.txt target/out3/untimed --jobs 2 --pages 1 --no-timers;
  python3 -I lab/analyze.py ...'
```

## Results

### Time per page and its split (ms; "summed" = each phase's sum over all pages over the sum of the totals)

| Corpus | Scale | Pages | Median | p90 | p99 | Max | Cold median | Summed a / b / c % | Per-page median a / b / c % |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| pdf.js | 1 | 1,270 | 0.65 | 9.1 | 75 | 3,412 | 1.84 | 60 / 10 / 30 | 58 / 10 / 22 |
| pdf.js | 2 | 1,270 | 1.09 | 12.9 | 96 | 3,513 | 2.96 | 47 / 11 / 42 | 40 / 10 / 40 |
| pdf.js | 4 | 1,270 | 3.80 | 24.2 | 251 | 6,190 | 6.53 | 31 / 8 / 61 | 19 / 7 / 69 |
| GovDocs | 1 | 519 | 3.60 | 7.4 | 24 | 222 | 4.99 | 55 / 23 / 22 | 52 / 25 / 21 |
| GovDocs | 2 | 519 | 4.12 | 9.1 | 34 | 267 | 6.95 | 44 / 24 / 32 | 38 / 29 / 31 |
| GovDocs | 4 | 519 | 8.80 | 18.9 | 75 | 379 | 12.69 | 24 / 22 / 55 | 20 / 24 / 54 |

One page timed out at every scale: pdf.js `issue19517.pdf` page 0, 12,608 by
16,806 points holding one 212-megapixel image.

### Each bucket's share of the summed time (%)

| Corpus | Scale | interp | imgdecode | imgprep | shading | glyph | mask | strips | coarse | fine |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| pdf.js | 1 | 17.5 | 42.7 | 17.4 | 1.7 | 2.5 | 2.3 | 6.8 | 0.8 | 8.3 |
| pdf.js | 2 | 13.9 | 32.9 | 14.2 | 4.4 | 2.8 | 5.5 | 6.9 | 1.1 | 18.2 |
| pdf.js | 4 | 9.3 | 21.9 | 9.4 | 7.4 | 2.4 | 10.2 | 4.5 | 1.1 | 33.7 |
| GovDocs | 1 | 39.8 | 15.5 | 6.2 | 0.0 | 9.3 | 0.2 | 11.1 | 2.2 | 15.6 |
| GovDocs | 2 | 29.5 | 14.0 | 7.9 | 0.0 | 11.1 | 0.7 | 10.3 | 3.0 | 23.5 |
| GovDocs | 4 | 16.9 | 7.0 | 8.0 | 0.0 | 10.9 | 1.3 | 7.4 | 3.2 | 45.3 |

### Each phase per page (ms, median / p90 / p99)

| Corpus | Scale | (a) | (b) | (c) |
| --- | --- | --- | --- | --- |
| pdf.js | 1 | 0.30 / 4.9 / 36 | 0.05 / 1.1 / 13 | 0.13 / 1.9 / 17 |
| pdf.js | 2 | 0.32 / 4.4 / 47 | 0.07 / 1.6 / 17 | 0.50 / 4.2 / 49 |
| pdf.js | 4 | 0.36 / 4.3 / 70 | 0.14 / 2.8 / 25 | 3.11 / 12.6 / 178 |
| GovDocs | 1 | 1.75 / 4.5 / 19 | 0.80 / 1.5 / 3 | 0.90 / 1.6 / 5 |
| GovDocs | 2 | 1.59 / 4.2 / 21 | 1.07 / 2.0 / 5 | 1.28 / 3.2 / 15 |
| GovDocs | 4 | 1.77 / 3.9 / 21 | 2.02 / 3.3 / 7 | 4.66 / 8.5 / 55 |

### The processor's time left per page when the per-pixel phase moves

| Corpus | Scale | Today, median / p90 / p99 ms | Left with all of (c) moved | Today over left | Left with vello's fine alone moved | Today over left |
| --- | --- | --- | --- | --- | --- | --- |
| pdf.js | 1 | 0.65 / 9.1 / 75 | 0.38 / 6.8 / 53 | 1.42 | 0.49 / 7.3 / 69 | 1.09 |
| pdf.js | 2 | 1.09 / 12.9 / 96 | 0.43 / 7.0 / 69 | 1.73 | 0.49 / 8.7 / 92 | 1.22 |
| pdf.js | 4 | 3.80 / 24.2 / 251 | 0.58 / 8.1 / 90 | 2.55 | 0.64 / 11.0 / 206 | 1.51 |
| GovDocs | 1 | 3.60 / 7.4 / 24 | 2.58 / 6.1 / 21 | 1.28 | 2.71 / 6.2 / 23 | 1.19 |
| GovDocs | 2 | 4.12 / 9.1 / 34 | 2.70 / 5.9 / 23 | 1.47 | 2.84 / 7.1 / 31 | 1.31 |
| GovDocs | 4 | 8.80 / 18.9 / 75 | 3.86 / 7.6 / 29 | 2.20 | 3.99 / 9.5 / 45 | 1.83 |

### Coverage a page makes (the page's context: strips of 8 bytes and their alpha bytes)

| Corpus | Scale | Strips, median / p90 / max | KiB, median / p90 / p99 / max | Bytes per page pixel, median / p90 / max | The page in RGBA8, KiB (median) |
| --- | --- | --- | --- | --- | --- |
| pdf.js | 1 | 193 / 7,982 / 150,592 | 5 / 247 / 1,597 / 7,347 | 0.050 / 0.66 / 15.5 | 1,893 |
| pdf.js | 2 | 352 / 14,905 / 340,400 | 9 / 459 / 3,162 / 17,194 | 0.024 / 0.30 / 9.1 | 7,574 |
| pdf.js | 4 | 693 / 28,188 / 752,750 | 19 / 865 / 5,393 / 41,092 | 0.012 / 0.15 / 5.4 | 30,294 |
| GovDocs | 1 | 8,039 / 16,277 / 263,408 | 229 / 440 / 786 / 10,924 | 0.49 / 0.90 / 7.4 | 1,893 |
| GovDocs | 2 | 13,073 / 25,913 / 483,192 | 412 / 772 / 1,628 / 20,380 | 0.22 / 0.41 / 3.2 | 7,574 |
| GovDocs | 4 | 24,380 / 46,977 / 929,784 | 803 / 1,497 / 3,400 / 40,391 | 0.11 / 0.20 / 1.5 | 30,294 |

The p99 column is over every render context of a page, offscreen renders
included; the others are over the page's own context, which the total
hardly exceeds. The volume grows about linearly with the scale (1.8 times from scale 1 to 2,
3.5 times to 4), the pixels with its square: strips follow edges, not area.
Two earlier runs on another machine (below) gave the same volumes to the
byte.

### Peak memory of a page's process (MiB, median / p90 / p99 / max)

| Corpus | Scale 1 | Scale 2 | Scale 4 |
| --- | --- | --- | --- |
| pdf.js | 9 / 15 / 37 / 200 | 14 / 24 / 72 / 498 | 36 / 56 / 181 / 1,968 |
| GovDocs | 12 / 17 / 28 / 90 | 19 / 25 / 43 / 202 | 43 / 56 / 98 / 580 |

The largest: pdf.js `tiling-pattern-box` page 0 at scale 4 (1,968 MiB, 63
offscreen renders of a tiling pattern), GovDocs `000029` page 0 at scale 4
(580 MiB, a 10,368 by 12,096 pixel target and 39 MiB of strips).

### Pages by kind (scale 2)

| Corpus | Kind | Pages | Median ms | p90 ms | Summed a / b / c % | vello's fine % | Image decoding and preparation % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| pdf.js | none of those below | 758 | 0.55 | 2.5 | 48 / 18 / 34 | 34 | 0 |
| pdf.js | with images | 303 | 2.62 | 30.4 | 54 / 3 / 43 | 15 | 71 |
| pdf.js | at least 1,000 glyphs drawn | 120 | 8.72 | 23.0 | 35 / 23 / 42 | 30 | 7 |
| pdf.js | transparency groups of forms, or soft masks | 82 | 3.94 | 73.1 | 32 / 5 / 63 | 21 | 20 |
| pdf.js | with shadings | 77 | 4.74 | 59.7 | 14 / 3 / 82 | 22 | 5 |
| pdf.js | images of at least a megapixel | 55 | 21.6 | 76.8 | 62 / 3 / 36 | 14 | 70 |
| pdf.js | at least 2,000 paths not glyphs | 18 | 59.6 | 146.5 | 30 / 47 / 22 | 14 | 4 |
| GovDocs | at least 1,000 glyphs drawn | 389 | 4.44 | 8.4 | 43 / 27 / 30 | 24 | 17 |
| GovDocs | with images | 158 | 5.85 | 17.2 | 49 / 13 / 38 | 21 | 45 |
| GovDocs | none of those | 62 | 1.65 | 2.9 | 42 / 37 / 21 | 21 | 0 |
| GovDocs | images of at least a megapixel | 39 | 9.42 | 42.3 | 48 / 7 / 46 | 17 | 64 |
| GovDocs | at least 2,000 paths not glyphs | 4 | 122.8 | 267.2 | 30 / 38 / 32 | 11 | 31 |

hayro wraps every image in a transparency group, a layer in vello; the kind
"transparency groups of forms" counts groups beyond the images, or any soft
mask. The slowest pages at scale 2 are image decoding (`issue16263` 3.5 s,
57 % decoding), transparency (`perf_transparency_group_stacks` 245 ms, 48 %
fine; `issue18032` 156 ms, 75 % masks), dense vectors (`perf_paths_curves`
196 ms, 92 % strips) and shadings (`perf_shadings_mesh_patches` 114 ms, 97 %
shading).

## Noise and overhead

- The timers cost 6 to 9 % at the median (timed against `--no-timers` on
  page 0 of every pdf.js file: 1.06, 1.09 and 1.08 at scales 1, 2 and 4),
  most where calls are many and small (strips, glyphs).
- One page's time varies by 30 to 50 % (p10 to p90) between processes on
  the same machine; the medians and summed shares over hundreds of pages
  are what holds.
- Runs 1 and 2 ran on atomos-build7, a QA machine chosen automatically,
  at 2.4 to 4.1 load per core; their times are not used. They drew the same
  pages with the same counts and volumes, and shares close to these (pdf.js
  scale 2: 45 / 11 / 44 against 47 / 11 / 42), with totals 1.5 to 2 times
  run 3's.
- The cold repetition is 1.4 to 2.8 times the warm median.
- pdf.js's `test/pdfs` is a regression suite with more images, masks and
  shadings a page than everyday documents; GovDocs is one thread of 200
  government documents, mostly text. One processor type.

## Conclusion

- A card that takes only vello's fine stage gains little at the scales
  documents are read at (1.1 to 1.3); the gain needs image resampling,
  shading evaluation and soft masks on the card too. 0423 point 1 moves
  every value of a pixel, these included.
- Keeping flattening, strips and binning on the processor costs 5 to 14 %
  of the time; a glyph atlas kept across pages would remove most of the
  glyph share (inferred: every page here started with an empty cache).
- After the move, interpretation and image decoding are 53 to 86 % of what
  is left: the next levers are decoding at the size the request needs and
  decoded images kept across requests, not coverage.
- The upload is small: at the median at most an eighth of the page's
  RGBA8 frame (0.06 to 12 %), about a quarter at p90; a strip format of 8
  bytes and its alpha bytes serves as it is.
- hayro builds every soft mask over the whole target and samples shadings
  per texel on the processor; on the card masks and groups are drawn into
  textures at their bounds and shadings evaluated per fragment.

## Where the data is

The run's raw data -- one row per file, page and scale with every bucket
and counter (`pages.tsv`, 1.2 MB), each corpus's `raw.tsv` and `events.tsv`,
the summary with every table for every scale -- and the logs of runs 1 to 3
are kept with the project's coordination records,
`~/tcc/offload-logs/documentdrawing/run3/`, `run1/` and
`measure-run{1,2,3}.log`. The harness is its own repository,
`atomos-documentdrawing-bench` at b03b43a: `src/main.rs` (ddbench), the
timers (`labtime/`), the copies of vello_cpu 0.5.0 and hayro's render crate
with timers (`vendor/`), the driver `lab/run.py`, the tables
`lab/analyze.py` and the GovDocs extractor `lab/govdocs.py`. With the
corpora pinned above, the command above makes the run again.
