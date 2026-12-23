# 0173 -- The decode helper's first frame

**Date:** 2026-12-21
**Question:** How much processor time does the decode helper
(`atomos-picture-loader`, decision 0247) take from its start to the first
frame of a 24-megapixel JPEG for a screen of 2560 by 1600 -- started,
confined, the file read, its metadata read, decoded, resized and the frame
handed over in sealed memory -- against the image editor research's budget
of 100 ms? Does `zune-jpeg`'s decode at a reduced size of its inverse DCT
make that first frame faster, as libjpeg-turbo's does?
**Answer:** **82 ms** at the median, built as an image ships it, decoding
the photo whole and resizing it: within the budget. `zune-jpeg` 0.5.17's
decode at half the size is **slower** than its whole decode -- 66 ms
against 50 -- and the helper's first frame by it took 91 ms; the helper
decodes whole. A test build takes 118 ms for the same work, which the
helper's tests hold to 140 ms. **Amended 2026-12-22:** with the resize
moved into premultiplied linear light (decision 0247 §8), the first frame
takes about **185 ms** as shipped -- **over the budget**; the addendum
below has the numbers and where the time goes. **Amended again
2026-12-22:** decoded at a half of its inverse DCT, resized by the
helper's own resampler on eight threads and its metadata read beside the
decode, the first frame takes **88 to 93 ms** as shipped and 100 to 111 in
a test build, on two VMs at a load of 0.25 to 0.29 per processor: **within
the budget** (the second addendum).

---

## Input and hardware

- **Hardware:** the Azure build VM `atomos-build8`, Standard_D64ads_v7:
  AMD EPYC 9V45, 64 vCPUs (32 cores, 2 threads each), Linux
  6.12.122+deb13-cloud-amd64, Debian 13. The VM is shared by the build
  lanes; its load per core is logged with each run (`vm: atomos-build8
  (load/core 0.08, warm)` for the release run below).
- **Toolchain:** rustc 1.100.1 (the repository's `rust-toolchain.toml`);
  the release profile (fat LTO, one codegen unit, `x86-64-v3`) for the
  shipped numbers, the test profile -- the decoders, the resize and the
  helper optimised at level 3 without link-time optimisation, everything
  else unoptimised -- for the test build's.
- **Input:** a synthetic photograph of 6000 by 4000 pixels
  (`tests/common/images.rs`, `photo_jpeg`): gradients of a sky and a
  ground, broad waves, and noise of up to twelve 8-bit steps on every
  channel, so that every block of eight carries coefficients as a
  camera's do; encoded by the test's own baseline encoder at quality 90,
  4:2:0, 10,399,822 bytes. Made the same on every machine; nothing is
  read from the network.
- **The frame:** the photo fitted into 2560 by 1600, 2400 by 1600 pixels
  of RGB, eight bits a sample, its colours sRGB (no profile).
- **Method** (`tests/confined.rs`):
  - *The helper's processor time*: the helper started as the confined
    test's probe in its `helper` layer -- the program's own descriptors
    taken, its limits, `no_new_privs`, Landlock and the seccomp list laid
    -- then asked for the frame; its processor time read from
    `/proc/<pid>/schedstat` (the scheduler's count in nanoseconds) once
    the frame's header has arrived. 31 runs, each on a file opened afresh;
    the median, the 95th percentile and the largest.
  - *The work's parts*, in the test's own process, the median of fifteen
    each: `zune-jpeg`'s decode at half (`JpegScale::Half`,
    `decode_scaled_into`) and whole; each resized to the frame by
    `fast_image_resize`'s Lanczos3; the one metadata reader's `read`; the
    whole `answer`; the frame's memory written and sealed.
  - One test at a time (`test_threads = 1`), so that no test of the same
    binary runs beside the measurement.

## Command

```
timeout 5400 ~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- \
  --release -p atomos-picture-loader --test confined -- \
  --exact the_first_frame_measured --ignored --nocapture
```

and the same without `--release` for the test build. `vm-qemu.sh` copies
the worktree to a free build VM and runs `cargo test` there with these
arguments; on any machine with the repository, the same `cargo test` line
measures it locally.

## Raw numbers

The runs of 2026-12-21, between 22:30 and 23:20 CET.

The shipped build, decoding whole (the helper as decision 0247 has it):

```
first frame for 2560x1600: processor p50 82443351 p95 84189406 max 84622126 ns; to its header p50 83994845 p95 85659778 ns
decode at half: 65841050 ns; whole: 49711591 ns; half and resized: 80210592 ns; whole and resized: 65697663 ns
metadata read: 2298563 ns; answer: 68841845 ns; memory written and sealed: 6352248 ns
```

The shipped build, the helper decoding at half (the first version, before
this measurement):

```
first frame for 2560x1600: processor p50 90794319 p95 94877133 max 96225636 ns; to its header p50 92322504 p95 96558752 ns
decode at half: 66981783 ns; whole: 49457822 ns; half and resized: 81032523 ns; whole and resized: 65669761 ns
```

The test build, decoding whole:

```
first frame for 2560x1600: processor p50 118549586 p95 119742996 max 119962028 ns; to its header p50 120220509 p95 121566109 ns
decode at half: 77821727 ns; whole: 60525224 ns; half and resized: 97667851 ns; whole and resized: 89294353 ns
metadata read: 13760784 ns; answer: 103001537 ns; memory written and sealed: 6415815 ns
```

| Part | shipped | test build |
|---|---|---|
| the helper, start to frame (p50) | **82.4 ms** | 118.5 ms |
| decode whole | 49.7 ms | 60.5 ms |
| decode at half | 65.8 ms | 77.8 ms |
| decode whole and resize | 65.7 ms | 89.3 ms |
| decode at half and resize | 80.2 ms | 97.7 ms |
| metadata read (the one reader) | 2.3 ms | 13.8 ms |
| the whole answer | 68.8 ms | 103.0 ms |
| the frame's memory written and sealed (11.5 MB) | 6.4 ms | 6.4 ms |

## Conclusions

1. **The first frame is within the budget, as shipped**: 82 ms of the
   helper's processor time against the research's 100 ms; the wall time
   to the frame's header is 84 ms. The research expected 70 ms with
   libjpeg-turbo's half-size decode (its §7.2); the 12 ms between are the
   whole decode of zune-jpeg.
2. **zune-jpeg's reduced decode does not pay.** At half the size it takes
   16 ms more than whole, and decode and resize together 15 ms more; the
   helper's first frame by it took 91 ms against 82 whole. libjpeg-turbo's
   reduced inverse DCT skips work (the research measured its half decode
   at 46 ms against 56 whole); zune-jpeg 0.5.17's does not. The helper
   decodes whole. What the reduced decode would save is memory -- 18 MB of
   pixels against 72 -- which the helper, alone in its process and ended
   with its picture, has within its limits.
3. **The decode is three fifths of the work** (50 ms), the resize a
   fifth (16 ms), the frame's sealed memory 6 ms, and the rest -- the
   helper's start, its confinement, reading 10 MB and the metadata --
   about 10 ms.
4. **A test build is 44 per cent slower**: its metadata reader is
   unoptimised (14 ms against 2) and its decoders have no link-time
   optimisation (89 ms against 66 for decode and resize). The helper's
   tests hold it to 140 ms, the shipped build to 100 ms.
5. **Processor time is not the machine's alone.** The same test build
   took 199 ms at the median on another build VM of the same type
   (`atomos-build3`), whose load was 3.4 per processor minutes later:
   on an oversubscribed machine every process runs slower, two threads
   sharing a core and its caches. So the test judges two numbers (its
   noise model until M22.121's): in every run, the helper's time as a
   share of the same decode and resize in the test's own process beside
   it -- 1.25 times shipped, 1.33 in a test build, held to 1.6 -- which a
   busy machine slows alike; and where the machine is quiet, at most 0.5
   per processor, the absolute budget.
6. **What would make it faster**, for a later row: libjpeg-turbo (the
   owner's grant of a sixth `unsafe` exception, against decision 0235's
   rule), or a reduced decode in zune-jpeg that skips the coefficients a
   smaller block does not need -- the helper's protocol and client stay
   as they are either way.

## Addendum 2026-12-22: the resize in linear light

Decision 0247 §8 now resizes in premultiplied linear light: the frame's
samples taken out of sRGB's transfer into sixteen bits by
`fast_image_resize`'s sRGB mapper, resized as `U16x3`, and put back.
Measured by the same trial, extended by the resize alone (in linear
light, and over the stored samples as before), its three parts, the same
resize over 32-bit floats, and the whole answer asked in Display P3,
whose conversion now precedes the resize. Same input, same command.

No build VM was quiet that morning: every VM free to the lane was shared
by other lanes' builds. The numbers below are the least loaded run, on
`atomos-build13`, in the shipped build; that VM's whole decode took 62
to 64 ms against the 49.7 ms of the quiet run above, so its times are
about 1.25 to 1.29 of a quiet machine's. The ratios within a run hold
on any load.

```
first frame for 2560x1600: processor p50 231139367 p95 238186723 max 255210217 ns; to its header p50 234581913 p95 249201415 ns
decode at half: 89286519 ns; whole: 62143184 ns; half and resized: 156082761 ns; whole and resized: 218476634 ns
metadata read: 5040006 ns; answer: 214848732 ns; memory written and sealed: 7455197 ns
resize in linear light: 148271179 ns; of the stored samples: 23191291 ns; answer in Display P3: 260197662 ns
```

The second run on the same VM, with the parts:

```
first frame for 2560x1600: processor p50 241445379 p95 304115411 max 329155762 ns; to its header p50 248876575 p95 312039237 ns
decode at half: 86609200 ns; whole: 64061872 ns; half and resized: 170731528 ns; whole and resized: 278353604 ns
metadata read: 3665309 ns; answer: 266573748 ns; memory written and sealed: 7818120 ns
resize in linear light: 169949429 ns; of the stored samples: 24994824 ns; answer in Display P3: 345877973 ns
into linear sixteen bits: 47524841 ns; their resize: 132261791 ns; back: 3043915 ns; into linear floats: 98149322 ns; their resize: 75423975 ns
```

On `atomos-build12`, at a load of 3.3 per processor, the shipped build's
first frame took 461 ms and the test build's 525 ms; the test said
`absolute budget not judged at load 3.31 per processor`, and its overhead
over the decode and resize beside it was 1.15, within 1.6.

| Part (atomos-build13, shipped) | stored samples | linear light | quiet, estimated |
|---|---|---|---|
| the helper, start to frame (p50) | 82.4 ms (quiet) | 231 to 241 ms | **about 185 ms** |
| the resize alone | 23 to 25 ms | 148 to 170 ms | about 120 ms |
| -- samples into sixteen-bit linear light | | 48 ms | |
| -- Lanczos3 over `U16x3` | | 132 ms | |
| -- the frame back into the transfer | | 3 ms | |
| Lanczos3 over `F32x3`, for comparison | | 75 ms (plus 98 ms into floats) | |
| the whole answer, in Display P3 | | 260 to 346 ms | |

### Conclusions of the addendum

7. **Linear light misses the budget, by about 85 ms.** The resize grows
   from a fifth of the work to well over half: about 120 ms on a quiet
   machine against 16, so the first frame takes about 185 ms against the
   research's 100.
8. **No part of it fits the headroom.** The stored resize left 18 ms of
   the budget; taking the photo's 72 million samples into linear light
   alone takes 48 ms here (about 37 quiet), before a single sample is
   filtered. `fast_image_resize`'s sixteen-bit convolution accumulates in
   64-bit lanes, four to a 256-bit register against the eight-bit path's
   sixteen, and takes five to six times as long; its float path is
   faster to filter but needs four bytes a sample, 288 MB for this photo
   and four times the largest frame's pixels for the largest picture.
9. **What would bring it within the budget** -- each a decision beyond
   this row: the resize on several threads (the helper's list refuses
   `clone`; the rows divide among threads, unmeasured here), a resampler of its own
   that takes the samples into linear light as it filters a row, so that
   no linear copy of the picture is made, or a budget for the editor's
   proxy apart from the viewer's first frame.
10. **A picture whose colours are converted** now converts every pixel
   before the resize rather than the frame's after it: the whole answer
   in Display P3 took 260 to 346 ms on the same VM.

## Addendum 2026-12-22, second: the budget met by design

The coordinator's ruling of 2026-12-22: keep linear light and the budget,
and meet it in this order, measuring after each step -- (1) decode at the
smallest scale of the inverse DCT that still holds the frame, (2) if
still over, a resampler of the helper's own that takes a row into linear
light as it filters it, (3) only if still over, threads in the helper,
`clone` on its list (decision 0247, §6, §8, §9). Same input, same
command; the trial now also reports the processor time of all the
helper's threads (`/proc/<pid>/stat`, to the nearest 10 ms) beside its
first thread's, and the colour difference of the frame from a whole
decode resized in linear light (CIEDE2000, `tests/common/difference.rs`,
held to three of Sharma, Wu and Dalal's published pairs).

The VMs were shared all morning, their load moving between 0.3 and 2.5
per processor within minutes. The final runs were made by the test binary
itself, started on `atomos-build` only once the last minute's load was
under 0.35 per processor, nothing else of this lane's running there.

### The steps

| Step (shipped build) | VM, load per processor | first frame p50 | p95 |
|---|---|---|---|
| before: whole decode, `fast_image_resize` in linear light | `atomos-build13`, ~1 | 231 to 241 ms | 238 to 304 ms |
| 1: decode at a half, `fast_image_resize` in linear light | `atomos-build12`, 0.42 | 178 ms | 220 ms |
| 2: the helper's own resampler, one thread | `atomos-build13`, 0.82 | 228 ms | 246 ms |
| 3: its frame in eight bands on eight threads | `atomos-build`, 0.27 to 0.31 | 90.6 to 95.5 ms (the budget's median of nine, four runs) | -- |
| 3, and the metadata read beside the decode | `atomos-build`, 0.25 to 0.29 | **89.7 to 90.3 ms** | **93.1 to 94.1 ms** |
| the same | `atomos-build8`, 0.27 | **87.3 ms** | **90.1 ms** |

Step 1 took the resize from 114 ms to 54 (`fast_image_resize`, from the
whole decode and from the half, `atomos-build12`), but the decode at a
half took 74 ms against the whole decode's 56: still well over. Step 2's
resampler took the half's resize to 46 ms on one thread, about 114 ms
for the frame on a quiet machine: still over. Step 3 made it 9 to 11 ms.
The last row's runs, the shipped build's:

```
absolute budget judged at load 0.29 per processor: the first frame took 93039809 ns, within 100000000 ns; its overhead, 114 hundredths, within 160
absolute budget judged at load 0.27 per processor: the first frame took 89893038 ns, within 100000000 ns; its overhead, 117 hundredths, within 160
first frame for 2560x1600: processor p50 90251447 p95 94076928 max 94117666 ns; to its header p50 92806815 p95 96114133 ns; all its threads p50 140000000 p95 150000000 ns; load 0.27 per processor
decode at a half: 65710967 ns; whole: 49749150 ns; linear resize from the half: 9434040 ns; from the whole: 24393294 ns
metadata read: 2445245 ns; answer: 81860829 ns; answer in Display P3: 84882399 ns; memory written and sealed: 6246238 ns
absolute budget judged at load 0.25 per processor: the first frame took 90214094 ns, within 100000000 ns; its overhead, 116 hundredths, within 160
first frame for 2560x1600: processor p50 89700686 p95 93108977 max 104488249 ns; to its header p50 91916069 p95 95339947 ns; all its threads p50 140000000 p95 150000000 ns; load 0.24 per processor
decode at a half: 72554597 ns; whole: 54493459 ns; linear resize from the half: 9499393 ns; from the whole: 25620827 ns
metadata read: 2512484 ns; answer: 88268713 ns; answer in Display P3: 92624537 ns; memory written and sealed: 7540012 ns
```

and the test build's, alternated with them:

```
absolute budget judged at load 0.29 per processor: the first frame took 102309259 ns, within 140000000 ns; its overhead, 114 hundredths, within 160
first frame for 2560x1600: processor p50 99538387 p95 102624572 max 103385271 ns; to its header p50 102582700 p95 105007363 ns; all its threads p50 160000000 p95 170000000 ns; load 0.29 per processor
absolute budget judged at load 0.26 per processor: the first frame took 99771556 ns, within 140000000 ns; its overhead, 114 hundredths, within 160
absolute budget judged at load 0.27 per processor: the first frame took 110147440 ns, within 140000000 ns; its overhead, 114 hundredths, within 160
```

Again on a second VM, `atomos-build8`, at a load of 0.25 to 0.28 by
`vm-qemu.sh`'s command above, the shipped build's and then the test
build's:

```
absolute budget judged at load 0.28 per processor: the first frame took 88545307 ns, within 100000000 ns; its overhead, 115 hundredths, within 160
first frame for 2560x1600: processor p50 87326263 p95 90082433 max 90771880 ns; to its header p50 89688710 p95 94455048 ns; all its threads p50 130000000 p95 140000000 ns; load 0.27 per processor
decode at a half: 66092913 ns; whole: 49955419 ns; linear resize from the half: 7776683 ns; from the whole: 21303201 ns
metadata read: 2363977 ns; answer: 76786983 ns; answer in Display P3: 80830210 ns; memory written and sealed: 6460794 ns
absolute budget judged at load 0.25 per processor: the first frame took 110477130 ns, within 140000000 ns; its overhead, 117 hundredths, within 160
first frame for 2560x1600: processor p50 110343317 p95 127090650 max 129645342 ns; to its header p50 112608180 p95 129116469 ns; all its threads p50 180000000 p95 200000000 ns; load 0.26 per processor
```

### The time the budget reads

The budget's test reads `/proc/<pid>/schedstat`, the helper's first
thread's processor time. With threads, that is not all the processor
time the frame takes, and the test is kept as it was: the first thread
decodes, reads nothing else meanwhile, and filters the first of eight
even bands while the other seven run, so its time is the critical path
-- on an idle machine, the time from the request to the frame. The runs
above bear it out: the first thread's 90 ms against 92 to 93 ms to the
frame's header on the wall clock. All the helper's threads together take
140 to 150 ms (the decode 66 to 74, the resize's eight bands about 8 ms
each, the metadata 2.5 on its own thread). The reference beside it, by
which the overhead is judged, is the test thread's alike: the same
decode, then the first band of the same resize.

### The decode at a half

`zune-jpeg` 0.5.17's decode at a half is still slower than its whole
decode -- 66 to 76 ms against 50 to 61 in these runs -- for its reduced
output leaves the decoder's fast loop over a row's blocks (`mcu.rs`:
the flat loop runs only where `context.scaled` is `None`) for the
general one, and writes each block through a copy of its coefficients.
Measured against the whole decode resized on the same eight threads,
alternated on the same VM at a load of 0.27 to 0.31, the two frames take
the same time -- 90.6, 91.1, 92.0, 95.5 and 108 ms from the half; 89.2,
91.4, 91.9, 92.0 and 116 from the whole, each a median of nine -- but
the half takes about 150 ms of processor time in all against 230 to 270,
four times fewer samples taken into linear light and filtered. It is
kept, as ruled. A reduced decode in `zune-jpeg` on its fast loop would
take about 20 ms off the frame.

### What the DCT scale does to accuracy

The reduced inverse DCT keeps each block's lowest frequencies of the
samples as they are stored: a low-pass of the code values, an averaging
in gamma space over the scale's two, four or eight pixels, which the
linear resize after it cannot undo. The scale is the smallest that holds
the frame, so the resize still reduces, by up to two, in linear light.
Against the whole decode resized in linear light alone:

```
the photo, 2400 by 1600: CIEDE2000 from the whole decode resized in linear light, mean 0.345, largest 3.850
the columns, 2400 by 1600: CIEDE2000 from the whole decode resized in linear light, mean 18.718, largest 22.256
```

- **The photo** (the synthetic 24-megapixel one, its noise up to twelve
  8-bit steps a channel): a mean of 0.35 and at most 3.9 -- the mean a
  third of a just-noticeable difference (about 1), the largest in its
  finest noise.
- **Columns of black and white, one pixel wide**, 4800 by 3200 decoded
  at a half for the same frame: a mean of 18.7, at most 22.3 -- gamma
  averaging's worst case, a pattern at the scale's own frequency: the
  half averages each pair of columns as stored, to 128 of 255, where
  their light is 188. A photo has little energy there; a scan of fine
  print, a halftone or a screenshot of one-pixel lines has, and shows it
  darker.
- The pictures' test of a 1600-by-1200 photo fitted into 700 by 700 (from
  the half): a mean of 0.40, at most 5.6, held under 1 and 10.

### Conclusions of the second addendum

11. **The budget is met by the three steps together**: 88.5 to 93 ms as
    shipped, 100 to 111 in a test build, on two VMs at a load of 0.25
    to 0.29 per processor. Each step alone left the frame over it; the
    threads made the resize a tenth of the frame.
12. **The decode is now the frame**: 66 to 74 of its 90 ms, on one
    thread, and `zune-jpeg`'s reduced decode is slower than its whole
    one. The margin, 7 to 10 ms, is the next thing to grow; the decoder's
    reduced output on its fast loop is where.
13. **Display P3 after the resize** costs 3 to 4 ms at the frame's size
    (85 to 93 ms the whole answer, against 82 to 88), where converting
    the whole picture before its resize took 260 to 346 ms on the busier
    VM of the first addendum.
14. **The editor's proxy keeps this budget.** Its frame is this frame:
    the screen's size, asked by the same request, read by the same
    helper; the editor's edits run on it after it is shown. Its needs
    would differ only for a proxy larger than the screen, which the
    research does not ask for.

## Addendum 2026-12-23: the frame's memory made by the program (M0.278)

The part above called "the frame's memory written and sealed" is now "the
frame written into its memory": decision 0247's §3, as amended that day,
moved the memory's making and its seals to the program, and the helper
writes the frame into the memory its request brought by `pwrite(2)`. The
figures above include the helper's `memfd_create` and seals; the program
now makes those calls instead -- a `memfd_create(2)` before the request,
and an `fcntl(2)` for the seals and an `fstat(2)` for the length once the
header has come -- none of which was measured apart.
