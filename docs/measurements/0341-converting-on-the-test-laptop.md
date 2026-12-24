# 0341 -- Converting on the test laptop: the card against the processor, the estimator, HDR, fluidity

**Date:** 2026-12-24 (the instrument; the laptop's run is QA's)
**Question:** On the test laptop, how do the graphics card's encoders
compare with the processor's -- quality at equal size, energy per converted
minute, time -- and how far and how fast does the size estimator land with
GStreamer's own elements; what do a phone's HDR videos cost to decode and to
make SDR, and does the card tone-map them; does the compositor drop a frame
while a 4K software encode runs? Row M22.224; convertdesign §10 item 6 and
§11; measurement 0211's conclusions (item 6) named these as not measured.
**Answer:** **Not yet measured on the laptop.** The instrument is built
and held by its tests on a build machine: the three claims of the hardware
harness's media program, `encoding`, `hdr` and `encode-fluidity` (decision
0263, amended 2026-12-24). The laptop is QA's since 2026-12-09, and no lane
starts anything there; the figures below are filled from QA's run of the
command lines under "What QA runs", and until then the catalogue's
(01-encoding) and the estimator's (03-conversionmodel) figures stay 0211's.

- **What a build machine already shows.** The program's XPSNR, written
  from the published papers alone (no line of FFmpeg's LGPL filter), gives
  FFmpeg 7.1.6's printed `xpsnr` figures to four places on six geometries:
  small, SD, down-sampled above HD, a last column of blocks two samples
  wide, both temporal orders and plain PSNR (the test
  `every_path_gives_the_reference_filter_s_figures`); where the figures
  depart from the paper, the module says so. The estimate's
  windows, its two estimators and the equal-size reading are held by unit
  and property tests; the claims run end to end on stand-in clips with
  GStreamer's software encoders.
- **A defect found on the way.** GStreamer 1.26's `svtav1enc` crashes
  (SIGSEGV) when a flushing seek reaches it before its first caps: its
  `flush` asks the SVT-AV1 library, not yet made, for a packet
  (`gstsvtav1enc.c`, the flush handler; the encoder is made in
  `set_format`). An estimate's window is a seek, so the program holds the
  encoder's input back until the seek is done and drops the seek's flush
  before it (`graph::gated`). The converting worker (M22.215) must do the
  same.
- **A second one.** `x264enc`, `x265enc` and the VA plugin's encoders
  ask GStreamer's encoder base class for a minimum timestamp
  (`gst_video_encoder_set_min_pts`, which their plugins import and
  `svtav1enc`'s does not -- read from the plugins of Debian 13), so the
  timestamps they hand on are shifted by an offset only their segment
  carries. A window counted by its packets' raw timestamps counts nothing
  of theirs; the program counts by stream time through the pad's segment
  (`graph::stream_time`), and so must the estimator (M22.215).
- **A third.** A window's seek into a source whose groups of pictures
  are open -- x265's default, each group opened by a clean random access
  picture -- makes `avdec_h265` hand out frames whose timestamps run ahead
  of them (read frame by frame from its output: two frames stamped
  11.25 s, then 11.333 s skipped, and so on), so the window reaches its
  stop 0.5 to 0.9 s of frames early and counts a third too few bytes; a
  decode from the clip's first keyframe, as the truth's, is untouched.
  Each window's encoded frames are therefore checked against the frames
  the source presents in it, and a window that differs is said, never
  taken as an estimate (`claims::Error::WindowFrames`). The converting
  worker's estimator (M22.215) needs the same check, or a seek that lands
  on a closed group's keyframe.

---

## Input and hardware

- **Machine:** the test laptop, an HP EliteBook 650 15.6 inch G10, as in
  [measurement 0184](0184-the-test-laptop-s-hardware-claims.md): Intel Core
  i5-1345U (2 performance and 8 efficient cores, 12 threads), 31 GiB, Intel
  Iris Xe (device a7a1, i915), the panel 1920x1080 at 60 Hz. The card and
  the processor share one package, so RAPL's package counter weighs both
  sides by one meter.
- **Image:** the atomos Desktop of QA's day, with the project's
  `proprietary: true` media stack (GStreamer 1.26 of Debian 13: base,
  good, bad, ugly, libav; the VA plugin of bad).
- **The program:** `atomos-media-harness`, a release build on a build
  machine, copied by `cargo xtask hardware run` to
  `/run/atomos-hardware-harness/atomos-media-harness` and started there as
  a transient unit of root's.

### The corpus

Never committed; placed on the laptop by whoever runs the claims, under
one directory with two subdirectories:

- `sdr/`: measurement 0211's nine clips are its three Blender Foundation
  films (CC-BY, H.264 masters, 24 fps), cut by stream copy -- video only,
  180 s each -- at 0211's starts: Tears of Steel 1920x800 at 60, 260 and
  460 s; Big Buck Bunny 1920x1080 at 40, 220 and 400 s; Sintel 1920x818 at
  60, 240 and 420 s. The claim takes the first three in file-name order
  unless `--samples` says more, so `sdr/` names one clip of each film
  first (`1-tos-60.mkv`, `2-bbb-40.mkv`, `3-sintel-60.mkv`, then the
  rest). Cut on the development machine into Matroska, for example
  `ffmpeg -ss 60 -i tears_of_steel_1080p.mov -t 180 -map 0:v:0 -c copy
  1-tos-60.mkv`; the cut starts at the keyframe before the start. Not into
  MP4: a stream copy into MP4 writes an edit list, whose hidden leading
  packets the program would count in the source while the decoder drops
  their frames from the truth -- a bias of up to a group of pictures in
  the estimate.
  Unlike 0211, nothing is scaled: Tears of Steel and Sintel are measured
  at their own 800 and 818 lines.
- `hdr/`: a phone's HEVC Main 10 videos in PQ or HLG, as the phone wrote
  them. A person's own videos are personal data: they stay on the laptop
  and are taken away after the run; the record names a clip by its number
  alone, and a path or file name an element's message quotes is replaced
  by that number before it is written.

### The encoders

The catalogue's (convertdesign §8.2), each built in the program by its
factory name:

| Codec | Card (VA) | Processor | Processor's constant quality | Rate for equal size |
| --- | --- | --- | --- | --- |
| H.264 | `vah264enc`, else `vah264lpenc` | `x264enc` | `speed-preset=medium`, `pass=qual`, `quantizer=23` | the card's `vbr` at 0.8 and 1.25 times x264's kbit/s |
| HEVC | `vah265enc`, else `vah265lpenc` | `x265enc` | `speed-preset=medium`, `option-string=crf=28` | the same against x265 |
| AV1 | `vaav1enc`, else `vaav1lpenc` | `svtav1enc` | `preset=8`, `crf=35` | the same against SVT-AV1 |

The card's constant quality is the driver's own mode where it offers one,
`icq` else `cqp`: for H.264 and HEVC at 26 for every kind of frame, the VA
encoders' own default; for AV1 at the quantizer index 140, the index
SVT-AV1's CRF 35 stands for. The card decodes with `vah264dec`, `vah265dec`
and `vaav1dec` and scales with `vapostproc`; the processor with
`avdec_h264`, `avdec_h265`, AV1 by `dav1ddec` where it is built, else
`av1dec` (Debian 13's GStreamer has no `dav1ddec`, and FFmpeg's AV1
decoder needs a card), and `videoconvertscale`. The
Iris Xe of a Raptor Lake-U has no AV1 encoder: the card's AV1 row is
expected to say so.

## Method

Each claim is one record of the harness's format, its measures named as
below and its evidence saying what was not measured and why; the record is
also the journal line `MESSAGE_ID=7d7c86db3e4546c5a5ce95cbb7efa89f`, read
back by the controller.

- **`encoding`**, per clip and encoder:
  - the truth: the whole clip encoded at the constant quality, its stream's
    bytes counted at the output parser, timed by the wall clock and by the
    program's processor time (the scheduler's count), RAPL's package
    energy around it; per minute of the clip
    (`<codec>-<side>-<clip>-bytes`, `-realtime`, `-processor-time`,
    `-energy-per-minute`);
  - its quality: XPSNR of the luma against the source, both decoded on the
    processor (`-xpsnr-y`, in millidecibels);
  - the estimates of 0211's method, with GStreamer's graph: twelve windows of
    2 s, each the middle of one of twelve equal strata, encoded from 2 s
    before it and its packets counted by their timestamps, by the plain
    mean; and four such windows by the ratio estimator, the source's own
    packet bytes in each window against the whole clip as the auxiliary
    variable. Each window is a graph of its own, seeked, as the estimator
    will run it; the error against the truth in per mille and the time of
    all windows together (`-estimate-12-error`, `-estimate-12-time`,
    `-estimate-4-…`);
  - the card at equal size: where both sides encode a codec, the card
    again at a variable bit rate of 0.8 and 1.25 times the processor's,
    its XPSNR read at the processor's size by interpolation in the
    logarithm of the size (`-xpsnr-y-at-processor-size`);
  - summaries per codec and side: medians over the clips, the estimate's
    error median, p90, maximum and bias, the slowest estimate, and the
    card's XPSNR at equal size less the processor's
    (`<codec>-xpsnr-y-delta-at-equal-size`).
- **`hdr`**, per clip and side: the decoding alone, then the SDR encode
  that "Send" and "Plays everywhere" make -- 8-bit H.264 of at most 1080
  lines, the shape kept -- each timed with its energy; on the card,
  `vapostproc`'s `hdr-tone-mapping` set where the driver offers it, and
  the caps it hands the encoder said; `tone-mapped` counts 1 only where
  the switch was set and the encoder was handed neither PQ nor HLG, since
  a converter may map one kind of HDR and pass another on. The
  processor has no tone mapping in GStreamer; `atomostonemap` (M22.220) is
  measured elsewhere, so the processor's SDR figure here lacks the
  mapping's own cost.
- **`encode-fluidity`**: the first program's `overview` claim, run in the
  media program, at rest and then under each software encoder (x264,
  x265, SVT-AV1) encoding the first `sdr/` clip scaled to 3840x2160 for as
  long as the overview's runs take; a load that ended or failed before
  the overview did makes a run that held invalid. The load runs in the harness's unit
  at the session's own processor weight -- harder than the converting
  worker's lower weight (convertdesign §8.5).

- **Order.** The card and the processor of a codec run one after the
  other, so the package one warmed slows the next; every other clip runs
  the encoders the other way round, so that neither side is always the
  second.
- **A figure not read is absent.** Where the program's processor clock
  or RAPL's package counter cannot be read, the record leaves that
  measure out and its evidence says why -- never a 0 in its place.
- **What is not pinned.** Neither side's keyframe interval nor its
  B-frames are set: each encoder's own defaults stand, as the catalogue
  will ship them, and the quality at equal size includes that choice.
- **One stream format counted.** The truth's bytes and the windows' are
  counted at the parser, which hands on one format in both graphs
  (`Codec::stream`): H.264 and HEVC with length prefixes and their
  parameter sets out of band, as Matroska takes them, AV1 as OBUs a
  temporal unit at a time. A whole clip encoded into Matroska and into
  nothing counts the same bytes (a test holds it), so the estimate's error
  carries no bias of the setup.

### Budgets, as gates with a noise model (R22.7)

- `encoding` holds where the four-window figure takes at most 2 s and the
  twelve-window range at most 10 s (convertdesign §11) for 1080p H.264 on
  the default encoder -- the card where it encodes H.264 -- asked of the
  clips of 1080 lines alone: Tears of Steel's 800 and Sintel's 818 lines
  encode faster and would hold the budgets more easily. Each such clip is
  one draw of the estimate's time; the budget holds only where the slowest
  of the `n` clips is within it. Under exchangeable draws a further clip
  exceeds the slowest of `n` with a chance of `1 / (n + 1)`: a half with
  the default three clips (one of Big Buck Bunny), a quarter with
  `--samples 9` (three). A bound is set from the nine-clip run, and a
  firmer one needs more 1080-line clips in `sdr/`.
- `encode-fluidity` holds where no loaded run dropped a frame (R22.12,
  FL-3); a frame the run at rest drops too is the shell's and said apart.
- `hdr` is recorded: no bound is set before its figures exist.

The estimator's displayed range (0211's ±12 % for H.264 and ±32 % for
AV1) is recalibrated from `encoding`'s error maxima once
QA's run with `--samples 9` is in: the half-width is the maximum over the
nine clips, per codec family.

## What QA runs

From the coordinator's machine, the program built on a build machine
(`cargo build --release -p atomos-media-harness`), the corpus at
`/srv/work/corpus` on the laptop:

```
cargo xtask hardware run --machine root@192.168.1.171 --program <atomos-media-harness> encoding --corpus /srv/work/corpus --samples 9 --within 28800
cargo xtask hardware run --machine root@192.168.1.171 --program <atomos-media-harness> hdr --corpus /srv/work/corpus
cargo xtask hardware run --machine root@192.168.1.171 --program <atomos-media-harness> encode-fluidity --corpus /srv/work/corpus --samples 10
```

The budgets ask the three Big Buck Bunny clips of the nine.
`encode-fluidity` needs the person's session on the screen, as the
`overview` claim does (measurement 0184); `encoding` with nine clips
encodes 27 minutes of 1080p up to six times whole and in windows, which
the processor's x265 at `medium` dominates.

## Results

Pending QA's run. The tables' rows are fixed now, each a measure of the
claims' records by its name, so that the catalogue (01-encoding) and the
estimator (03-conversionmodel) cite a row that stays; QA's run fills the
cells and nothing else. `—` is a figure not yet measured; `n/a` one the
hardware cannot have.

### Encoding: medians over the nine clips (`encoding --samples 9`)

| Row (measure `<codec>-<side>-…`) | H.264 card | H.264 processor | HEVC card | HEVC processor | AV1 card | AV1 processor |
| --- | --- | --- | --- | --- | --- | --- |
| E1 speed, ‰ of real time (`realtime`) | — | — | — | — | n/a | — |
| E2 energy per converted minute, mJ (`energy-per-minute`) | — | — | — | — | n/a | — |
| E3 processor time per minute, ms (`processor-time-per-minute`) | — | — | — | — | n/a | — |
| E4 XPSNR-Y at constant quality, mdB (`xpsnr-y`) | — | — | — | — | n/a | — |
| E5 card less processor, XPSNR-Y at equal size, mdB (`xpsnr-y-delta-at-equal-size`) | — | n/a | — | n/a | n/a | n/a |
| E6 twelve windows' error, max ‰ (`estimate-12-error-max`) | — | — | — | — | n/a | — |
| E7 twelve windows' bias, ‰ (`estimate-12-error-bias`) | — | — | — | — | n/a | — |
| E8 four windows' error, max ‰ (`estimate-4-error-max`) | — | — | — | — | n/a | — |
| E9 twelve windows' slowest time, ns (`estimate-12-time-max`) | — | — | — | — | n/a | — |
| E10 four windows' slowest time, ns (`estimate-4-time-max`) | — | — | — | — | n/a | — |

### The estimator's range per family

| Row (measure) | Twelve windows | Four windows | 0211's |
| --- | --- | --- | --- |
| R1 H.264 and HEVC, half-width ‰ (`h264-like-estimate-<k>-error-max`) | — | — | ±113 (H.264 alone, through FFmpeg) |
| R2 AV1, half-width ‰ (`av1-estimate-<k>-error-max`) | — | — | ±314 |
| R3 §11's budgets on the 1080-line clips (`estimate-12-time-max`, `estimate-4-time-max`, the record's verdict) | — | — | not timed |

### HDR (`hdr`): per clip, by its number

| Row (measure `<clip>-<side>-…`) | Card | Processor |
| --- | --- | --- |
| H1 decoding, ‰ of real time (`decode-realtime`) | — | — |
| H2 SDR H.264, ‰ of real time (`sdr-realtime`) | — | — |
| H3 SDR energy per minute, mJ (`sdr-energy-per-minute`) | — | — |
| H4 tone-mapped, 1 or 0 (`tone-mapped`) | — | 0 (no mapping in GStreamer) |
| H5 the slowest clip's SDR, ‰ of real time (`sdr-<side>-realtime-min`) | — | — |

### Fluidity (`encode-fluidity --samples 10`)

| Row (measure) | At rest | Under x264 | Under x265 | Under SVT-AV1 |
| --- | --- | --- | --- | --- |
| F1 dropped frames (`baseline-dropped`, `dropped`) | — | — | — | — |
| F2 the load's frames, ‰ a second (`<factory>-load-frames-per-second`) | n/a | — | — | — |
| F3 the package's power, mW (`<factory>-package-power`) | n/a | — | — | — |

## Conclusions

Pending QA's run. What follows from them: the catalogue's default per
purpose where the card's quality at equal size is within a decibel of the
processor's at less energy (convertdesign §8.2); the estimator's range per
codec family; whether the four-window figure is affordable on the card;
whether HDR's SDR path needs the processor's tone mapping on this
hardware; and whether the converting worker's lower weight is needed at
all for R22.12.
