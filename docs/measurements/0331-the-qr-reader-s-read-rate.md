# 0331 -- The QR reader's read rate and time per frame

**Date:** 2026-12-24
**Question:** How many symbols does `atomos-qr` read of a seeded corpus of
degraded symbols and of real photographs, how long does a frame take, and
which of the changes weighed for block qrsound (archreview-r24 R24-4,
archreview-r31, archreview-r42) raise it -- without one wrong payload?
**Answer:** With the changes taken, the reader reads **296 of the 340
degraded symbols** (from 213 with the grouping and threshold it was adopted
with; libzbar 0.23 reads 301, the light-on-dark ones not at all) and
**184 of the 236 judged readings of real photographs** (from 155; libzbar
160), and **reads no symbol as another payload** in either. Its threshold
is ZXing's block threshold, and where that reads no symbol, the midpoint
of the same blocks' darkest and lightest pixel: the two in turn read 27
more symbols than the block threshold alone, under strong noise, in
perspective, at 2.3 and 4.6 pixels a module and turned. Finder patterns
with rounded corners read 16 of 20 at a radius of one module and none at
two. A version-7 code in a 4K frame reads in 32 to 46 ms, the frame
halved to 1920 by 1080 in 9 to 11 ms (on a quiet VM); reduced to 1280 by
720, a 1080p frame loses three of twenty codes of three pixels a module,
so the Camera reads frames of at most 1920 pixels a side. A 1920 by 1080
frame of nothing takes 32 to 55 ms, read four times; the 4K frame of 32
finder patterns that took 222 ms takes 374 to 490 ms (738 on a busy VM),
bounded by one search budget a reading, and drawn at half the size in
1920 by 1080, 186 to 213 ms (361).

Measured on the Azure build VMs (atomos-build5, -8, -10, -11, -12, -15,
-19; 64 vCPU, shared with other runs; `cargo test --release`, one thread a
test) through `vm-run.sh`, block qrsound's tree of 2026-12-24 between
03:40 and 05:20, the thresholds, quirc's grouping and libzbar between
10:25 and 10:50 (the counts the same in debug builds, the corpus being
deterministic). The corpora and their tests are the measurement's
instruments: `crates/atomos-qr/tests/corpus.rs` (seeded, every condition's
symbols written by the crate's encoder, decision 0333) and
`crates/atomos-qr/tests/photographs.rs` (ZXing's black-box sets qrcode-2
and qrcode-5 and rqrr's own pictures, each read upright and turned by 90,
180 and 270 degrees, their provenance in
`tests/fixtures/photographs/manifest.tsv`). Each variant below was the tree
with one change undone or made, run once; the corpus is deterministic, so
one run is the measurement.

## The seeded corpus

Twenty symbols -- versions 1, 2, 5, 7 and 10 at each level, filled with
text -- drawn at three pixels a module, each pixel the mean of sixteen
samples, in seventeen conditions and three of rounded finder patterns.
Read, of 20; no condition read a wrong payload in any variant.

| Condition | Row threshold, one grouping pass | Two passes, no estimate | Two passes, estimate kept | Block threshold | The search bounded, a group read, three alignment candidates, a third pass |
| --- | --- | --- | --- | --- | --- |
| clean | 20 | 20 | 20 | 20 | 20 |
| turned 7 degrees | 9 | 13 | 13 | 14 | 14 |
| turned 30 degrees | 14 | 16 | 16 | 17 | 17 |
| turned 45 degrees | 7 | 9 | 9 | 7 | 8 |
| perspective 0.1 | 8 | 8 | 8 | 8 | 8 |
| perspective 0.2 | 0 | 4 | 4 | 5 | 5 |
| blur 0.5 px | 15 | 20 | 20 | 20 | 20 |
| blur 1 px | 6 | 9 | 9 | 19 | 20 |
| noise 30 | 5 | 10 | 11 | 20 | 20 |
| noise 60 | 0 | 4 | 4 | 11 | 12 |
| salt 2 % | 14 | 14 | 14 | 14 | 14 |
| scale 2.3 px | 17 | 18 | 18 | 13 | 15 |
| scale 4.6 px | 19 | 20 | 20 | 17 | 17 |
| inverted | 20 | 20 | 20 | 20 | 20 |
| mirrored | 20 | 20 | 20 | 20 | 20 |
| quiet zone 1 | 20 | 20 | 20 | 20 | 20 |
| quiet zone 0, clutter beyond | 19 | 15 | 19 | 19 | 19 |
| **all, of 340** | **213** | **240** | **245** | **264** | **269** |
| rounded finders, radius 1 module | | | | | 16 |
| rounded finders, radius 2 modules | | | | | 0 |
| rounded finders, circles (3.5) | | | | | 0 |

The first column already holds the reader's other changes of the block
(Reed-Solomon to the standard's bound, the light-on-dark pass, groups
taken by their format); "inverted" reads 20 only by that pass -- the
adopted reader found no finder pattern in a negative. The last column is
the grouping taken; the threshold taken with it follows below (296).

- **The second grouping pass** (rqrr's pull request 58: patterns no group
  took, grouped again with their distances within three quarters of each
  other rather than a quarter) reads 27 more (213 to 240).
  archreview-r24 found the cause on an instrumented copy: a finder
  pattern's corner one pixel off, extrapolated through its homography
  thirty modules out, makes a true pair lopsided by 0.39.
- **The alignment pattern's estimate kept** where the search finds none,
  as quirc keeps it (archreview-r42 B), reads 5 more (240 to 245), in the
  cluttered quiet zone (15 to 19) and noise; it costs nothing elsewhere.
- **A group taken only where both copies of its format information read
  alike**, rather than one: 245 against 246 -- the same within one symbol
  (turned 30 degrees 16 against 18, blur 1 px 9 against 8). One copy
  holds "a format" for 56 per cent of random 15-bit words (32 codewords,
  576 words within three bits of each); two that agree, for about 1 per
  cent. Two are taken: a false group in a sheet of codes takes no pattern
  from a true one by chance (archreview-r42 A: a 3 by 3 sheet of version-1
  codes read 0 of 9 before, 8 of 9 now, the bound of 8 symbols).
- **The block threshold** (ZXing's `HybridBinarizer`: blocks of eight
  pixels, a block's black point its mean where its spread exceeds 24, a
  pixel held to the mean of the 5 by 5 blocks around it) in place of the
  moving average along each row (quirc's, rqrr's): 264 against 245, much
  better under blur and noise, worse at 2.3 and 4.6 pixels a module and
  turned 45 degrees. With blocks of four pixels: 263 (scale 2.3 px 10). A
  margin of 13 grey levels below the row's average in place of 5 per cent:
  248. A pixel black at its block's threshold too (ZXing's `<=`): 263.
- **The search bounded a frame, a group taken where it reads, and the
  alignment pattern's candidates** (the last column; archreview-r31 F and
  the block's own review). In each reading of a frame -- one threshold,
  one reflectance, at most four -- the alignment spirals and the timing
  lines each take at most the frame's pixels, and at most 32 homographies
  are refined, each place of a group's alignment pattern refined only
  where the places before it gave no grid the pass takes: the bound lifted
  to 100 000, the corpus reads the same, so no symbol of it is lost to it.
  One budget for all four readings would starve the later ones, which
  read what the first did not. In the first two passes a group is taken
  only where its symbol reads -- its codewords corrected, its data
  decoded --, not only where its two format copies agree: `decode_qr_symbol`
  found a version-30 symbol at two pixels a module whose data held a
  finder-like shape twenty pixels from its top right pattern, and the
  pair with that shape, as even as the true one and nearer, held two
  agreeing copies by chance and took the true symbol's patterns. A third
  pass takes, for the patterns left, a grid whose format reads in one
  copy, so that a symbol past its correction, or with one copy covered, is
  found and said. A group is located once and its grids kept for the
  later passes; each grid is set on one of up to three regions of a
  module's size the alignment search finds, nearest the estimate first,
  and then on the estimate itself -- at two or three pixels a module the
  nearest region is often a dark module of the data. The corpus reads 264
  with one region and the estimate, 268 with two, **269 with three**
  (taken). The adopted reader had found the second region only by
  accident: a group refused in one pass was located again in the next,
  its first region taken by itself. A pixel of two blocks is dark where
  either finds it so, as ZXing sets it. Two variants weighed and **not
  taken**: giving back the region a refused group took (turned 45 degrees
  7, scale 2.3 px 12, scale 4.6 px 16), and one grid a group, judged again
  in later passes (264).
- **Rounded finder patterns** (some phones' Wi-Fi sharing codes; rqrr's
  issue 45): the ring and the stone drawn with corners rounded by the
  radius. A radius of one module reads 16 of 20; two modules and circles
  read none -- the finder's corners, taken as the ring's outermost pixels
  (quirc's), are not the square's where the corners are round. Recorded
  as found; reading them needs corners fitted to the ring's edges rather
  than taken from its extremes, a change of its own.
- **quirc's best-pair grouping** (0de34fb, 2020): each pattern grouped
  only with its one most even pair of neighbours, `|1 - h / v|` at most
  2.5, and the grid taken where its format reads, in place of the passes
  above (on the block threshold): 267 against 269 (turned 7 degrees 13,
  perspective 0.2 4), and of the photographs 174 against 184 (rqrr's
  `full` set 2 of 12 against 11, qrcode-5 one fewer). Not taken.
- **The version from the finder patterns' distance** (quirc's 064ebd5)
  in place of counting the timing pattern's transitions: 208 with quirc's
  corner distances, and fewer still with the centres through each
  pattern's homography (16 of 20 clean, 0 of 20 blurred by 1 px), against
  245 -- not taken; the timing count stays.

## The threshold, and libzbar

archreview-r31 C asked for the threshold anchored to the local midpoint
(rqrr's issue 57: quirc's "a pixel 5 per cent below the moving mean"
falls below the midpoint where the window reaches into a dark
surround). The block threshold has the same mean at its heart, so two
midpoints were measured on it, alone and as the fallback where the block
threshold reads no symbol in a reading, each on the grouping taken above:

- **block midrange**: a block's black point the midpoint of its darkest
  and lightest pixel in place of its mean, a pixel held to the mean of the
  5 by 5 blocks' points as before;
- **midpoint**: a pixel held to the midpoint of the darkest and the
  lightest pixel of the 5 by 5 blocks around its own, where their spread
  exceeds 24, and to the block threshold where it does not.

libzbar is Debian's 0.23.93 (`libzbar0t64`), an independent reader, given
the same 8-bit images (through `ctypes`, QR codes alone enabled); it turns
no image light on dark.

| Condition | Block threshold | Block midrange | Midpoint | Block, then block midrange | **Taken: block, then midpoint** | libzbar |
| --- | --- | --- | --- | --- | --- | --- |
| clean | 20 | 20 | 20 | 20 | 20 | 20 |
| turned 7 degrees | 14 | 16 | 16 | 16 | 16 | 20 |
| turned 30 degrees | 17 | 18 | 18 | 18 | 18 | 20 |
| turned 45 degrees | 8 | 8 | 8 | 8 | 8 | 16 |
| perspective 0.1 | 8 | 12 | 12 | 12 | 12 | 20 |
| perspective 0.2 | 5 | 8 | 8 | 9 | 9 | 15 |
| blur 0.5 px | 20 | 20 | 20 | 20 | 20 | 20 |
| blur 1 px | 20 | 12 | 15 | 20 | 20 | 20 |
| noise 30 | 20 | 20 | 20 | 20 | 20 | 20 |
| noise 60 | 12 | 19 | 20 | 19 | 20 | 11 |
| salt 2 % | 14 | 14 | 14 | 14 | 14 | 19 |
| scale 2.3 px | 15 | 14 | 20 | 15 | 20 | 20 |
| scale 4.6 px | 17 | 19 | 20 | 20 | 20 | 20 |
| inverted | 20 | 20 | 20 | 20 | 20 | 0 |
| mirrored | 20 | 20 | 20 | 20 | 20 | 20 |
| quiet zone 1 | 20 | 20 | 20 | 20 | 20 | 20 |
| quiet zone 0, clutter beyond | 19 | 19 | 19 | 19 | 19 | 20 |
| **all, of 340** | **269** | **279** | **290** | **290** | **296** | **301** |
| rounded finders, radius 1 module | 16 | 16 | 16 | 16 | 16 | 20 |
| rounded finders, radius 2 modules | 0 | 0 | 0 | 0 | 0 | 20 |
| rounded finders, circles (3.5) | 0 | 0 | 0 | 0 | 0 | 20 |
| photographs, of 236 judged (below) | 184 | 187 | 181 | 187 | 184 | 160 |
| **all, of 576** | **453** | **466** | **471** | **477** | **480** | **461** |

No variant read a wrong payload, nor did libzbar. The midpoint alone
reads more than the block threshold turned by 7 and 30 degrees, in
perspective, under strong noise and at both scales, as many turned 45
degrees, but loses five symbols blurred by a pixel and four readings of
qrcode-2; the block
threshold with the midpoint as its fallback reads, condition by
condition, what either reads alone, and **is taken: 296 of 340, 480 of
the 576 together**, the most. Of the photographs it reads what the block
threshold reads; it misses one reading the midpoint alone makes, rqrr's
`gogh.jpg` turned 270 degrees, where the block threshold reads two of
its three codes, so the fallback is not tried. Its cost is
time where nothing reads: the frame is read four times rather than two
(below). libzbar reads more at 45 degrees, in strong perspective, under
salt and every rounded finder pattern, fewer under strong noise, and no
negative.

## The photographs

ZXing's own floors for these sets are, upright and turned: qrcode-2 32,
30, 31, 31 of 35; qrcode-5 19, 19, 19, 19 of 19 (its
`QRCodeBlackBox2TestCase` and `QRCodeBlackBox5TestCase`, commit
5c99cfa). Read, upright / 90 / 180 / 270 degrees:

| Set | Row threshold | Block threshold | The search bounded, a group read, a third pass | Block midrange | Midpoint | Block, then block midrange | **Taken: block, then midpoint** | libzbar |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| rqrr `full` (3 codes in 3 pictures, judged as rqrr's tests do) | 3 3 3 3 | 3 3 3 2 | 3 3 3 2 | 3 3 3 3 | 3 3 3 3 | 3 3 3 2 | 3 3 3 2 | 3 3 3 3 |
| rqrr `errors` (2 must read nothing; 3 only without a panic, not counted) | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 | 2 2 2 2 |
| ZXing qrcode-2 (35) | 20 21 19 21 | 23 21 23 22 | 25 23 25 24 | 25 24 25 25 | 24 22 24 23 | 26 24 25 25 | 25 23 25 24 | 20 20 20 20 |
| ZXing qrcode-5 (19) | 13 11 16 14 | 16 16 18 17 | 16 16 19 17 | 16 16 19 17 | 16 16 19 17 | 16 16 19 17 | 16 16 19 17 | 15 15 15 15 |
| **all, of 236 judged** | **155** | **175** | **184** | **187** | **181** | **187** | **184** | **160** |
| time to read a set (ms), qrcode-2 / qrcode-5, upright | 144 / 159 | 62 / 62 (131 / 118 on a busier VM) | 67 / 118 | 76 / 132 | 85 / 119 | 95 / 261 | 101 / 207 | |

No picture read as another payload. libzbar converts each text itself;
ten of qrcode-2's, at every turn, came out unlike ZXing's -- Shift JIS
taken for another character set, a half-width katakana run widened --,
counted neither read nor wrong. Five of qrcode-2 hold full Shift JIS
text, which the test cannot judge without a character table (counted
apart); `33.png` uses the GB 2312 Hanzi mode (indicator 1101), which the
reader refuses as an unknown mode; `34.png` and `35.png` (99 pixels a
side), which neither threshold read with the grouping of the first
columns, read with the grouping taken (the manifest's margins). The block
threshold loses `gogh.jpg` turned 270 degrees, two of its three codes
read, and is taken for the 20 it gains.

## Symbols whose rows run in one colour

The encoder made to take each mask over data of nought -- versions 2, 7,
10, 20, 24, 31 and 40, each level, each mask, at two and three pixels a
module: 448 symbols, whose masks 1, 5 and 6 leave whole rows dark. With the
threshold along rows: 352 read clean, 58 read only by correcting codewords
(up to 484 in a version-40 symbol), 38 not at all -- a row of one colour
is its own average. With the block threshold: 448 clean. An encoder's
choice by the penalty rules avoids such rows, so real symbols seldom hold
them; `decode_qr_symbol` makes them, and found it.

## Time per frame

| Frame | Row threshold | Block threshold | The search bounded, a group read, a third pass | Midpoint | **Taken: block, then midpoint** |
| --- | --- | --- | --- | --- | --- |
| 3840 by 2160, a version-7 code at 9 pixels a module | 75 ms | 65-73 ms | 34-44 ms | 34-40 ms | 32-46 ms (64 busy) |
| the same, reduced three times a side to 1280 by 720 | 10.5 ms | 8-12.5 ms | | | |
| the same, halved to 1920 by 1080 | | | 9-11.5 ms | 9-10 ms | 9-11 ms (17 busy) |
| 3840 by 2160 of nothing (all readings) | 143 ms | 90-129 ms | 59-70 ms | 61-63 ms | 114-166 ms (223 busy) |
| 1920 by 1080 of nothing (all readings) | | | | | 32-55 ms |
| archreview-r31's 4K frame of 32 finder patterns on a checkerboard of two-pixel cells | 222 ms (its run, loaded VM) | | 199-240 ms; no payload, 3 groups said past correction | 202-267 ms | 374-490 ms (738 busy); no payload, 3 groups said |
| the same at half the size in 1920 by 1080, cells of one pixel | | | | | 186-213 ms (361 busy) |

A frame where no symbol reads is read four times -- by the block
threshold and the midpoint, dark on light and then light on dark --
also where a reading found groups it could not read, so that a refusal
of three finder-like shapes does not hide a negative code or one the
midpoint reads. The column of the search bounded is three runs on
atomos-build5 at 06:13, the midpoint and the taken columns three and four
on atomos-build19 between 10:30 and 10:50 ("busy": two later runs there
while other lanes' work ran, twice as slow), one thread a test; the frames
are the corpus test's own (`tests/corpus.rs`). The Camera reads at most
1920 pixels a side at five readings a second, 200 ms each: a frame of
nothing takes a sixth to a quarter of that, the lattice of finder
patterns, made to cost the most, about all of it -- on a busy machine
more, and the Camera then reads fewer frames a second, none of them
wrong. Groups whose format reads only in one copy are said with their
reason: the lattice frame's three are refusals, not payloads. Before both
reflectances were read there, the lattice frame took 122 to 146 ms.

## The side the Camera reads

The corpus's twenty symbols at the sizes a 1080p camera sees a code held
up at, each in a frame of 1920 by 1080, read whole and reduced to 1280 by
720 by the mean of each area (three halves a side):

| Pixels a module at 1080p | Read at 1920 by 1080 | Read at 1280 by 720, block threshold | Read at 1280 by 720, taken |
| --- | --- | --- | --- |
| 3 | 20 | 15 | 17 |
| 3.5 | 20 | 15 | 19 |
| 4.5 | 20 | 20 | 20 |

A 1080p frame is read whole: the Camera's bound is 1920 pixels a side,
a 4K frame halved to it (11 ms), at its five readings a second. The
midpoint keeps most of what the reduction loses, not all.

## Reed-Solomon

Not a rate but a bound, held by property tests over every block shape of
the standard (`reed_solomon` tests, REQ-QR-1): every word within t of a
codeword corrected to it; every word from t + 1 to d - t - 1 refused; every
correction accepted within t of the word received. archreview-r24 measured
a random 1-L block "corrected" at 4.1e-6 by the adopted decoder (82 in 20
million, at distances 3 and 4 where t is 2) and archreview-r31 13 in 20
million 2-L blocks at distance 5 (t is 4); at the standard's bound both
fall to the rate of words within t of some codeword, about 3e-10 for 1-L.

## Amended 2026-12-26: a symbol's modules are its own

Block qrtwosymbols
([decision 0265](../decisions/0265-qr-codes-read-by-atomos-qr-adopted-from-rqrr.md),
amended 2026-12-26) changed the search described under "The search
bounded" above. Three finder patterns are a symbol only where the line
between them of the larger count changes at three quarters to four
thirds of the modules it crosses, as a timing pattern does, and the
first pass takes only groups both of whose lines do so; the third pass,
which took a grid whose format reads in one copy, now takes only the
grids that read; those said not read are taken after every pass, ranked
by how well the image holds their function patterns; a finder pattern on
the modules of a symbol found joins no group said not read. The corpus
and the photographs read as before, each floor and margin unchanged;
the two lattice frames, of which three groups were said not read, now
have none -- their lines cross the checkerboard's pixels, far more often
than modules.

The reader's speed before (the brief's base, eb4ab69122) and after, each
a release build of one test program that reads the same frames: the
instructions it executes (Cachegrind, `--cache-sim=no`, the frames'
making subtracted, one reading of each set) and the time (the least of
five readings, the least of five runs, the two builds in turn), both on
atomos-build14 about 12:20 UTC, its load from 9 to 25 of 64 cores:

| Frames | Instructions before | after | Ratio | Time before | after |
| --- | --- | --- | --- | --- | --- |
| 320 clean symbols, versions 1 to 40, three pixels a module | 21 645 M | 21 523 M | 0.994 | 1 320 ms | 1 275 ms |
| 100 frames of two symbols turned by any angle | 62 721 M | 55 289 M | 0.882 | 3 782 ms | 3 200 ms |
| 1920 by 1080, a version-10 and a version-25 code, one turned 30 degrees | 320 M | 319 M | 0.996 | 14.0 ms | 13.7 ms |
| 1920 by 1080 of nothing | 891 M | 887 M | 0.996 | 27.4 ms | 26.9 ms |
| the 4K frame of 32 finder patterns | 7 772 M | 4 719 M | 0.607 | 339 ms | 165 ms |
| the same in 1920 by 1080 | 3 365 M | 1 260 M | 0.374 | 181 ms | 47 ms |

The frame of nothing runs no code the block changed; its instructions
differ by the build alone. The lattice frames, made to cost the most,
cost less, no group of their patterns searched for its alignment
pattern: the 1920 by 1080 one, the most the Camera reads, a quarter of
the 200 ms of its five readings a second. Before the timing lines' band
had its upper bound, the first pass asking both lines made the 1080p
lattice cost 38 per cent more (4 639 M), every group of it placed
without a refinement
spent.

## Amended 2026-12-28: the threshold's work a frame cut, the same answer

Block qrspeed (the adoptedoptimise study's strand qr, its rows 1 and 7;
the owner's word of 2026-12-26 that adopted code is made fast, safe and
stable; archreview-r85 R85-14) changed how the threshold works, not what
it computes. The blocks' statistics -- each block's sum, pixel count,
darkest and lightest luminance -- are taken once a frame, each pixel read
once from its row, and read by all four readings, light on dark by the
statistics reversed exactly (the sum 255 times the count less the sum, the
darkest 255 less the lightest, the lightest 255 less the darkest). Each
row of blocks lays its row of levels once, each block's neighbourhood of
five by five taken down each column once and across five of those rather
than block by block (25 blocks read for each, now 10). A pixel is held to
the level of the block its column and row, divided by eight, fall in: the
last block along a side, shifted inward over the one before it, has that
one's neighbourhood and so its level, so that a pixel of both is dark
where either finds it so, as before. Each row of the raster is judged in
one pass against its row of levels and written as its labels; the frame
of marks between threshold and raster and the reading of each pixel by
its column and row are gone. The finder's scan
and the flood fill, the most of what is left, are block 06-qrfinder's (the
coordinator's ruling ao-1 of 2026-12-26: ZXing's finder studied first).

The reader before (the block's base, 8e9f68344f) and after, both in one
release program -- the workspace's release profile: level 3, fat LTO, one
codegen unit, `panic = "abort"`, overflow checks on, x86-64-v3 -- reading
the same frames in turn, the first of each round alternating, on one
pinned core (`taskset`), 41 rounds; the instructions by Cachegrind
(`--cache-sim=no`, two reads, the frames' making subtracted), which no
load changes; allocations by a counting allocator. The frames are the
study's: flat (all 200), a textured scene of no code (four octaves of
value noise, sensor noise, 400 dark strokes), the scene with a version-4-M
code of 58 bytes at four and at three pixels a module (blurred by a 3 by 3
box), each at 1280 by 720 and 1920 by 1080, and archreview-r31's lattice in
1920 by 1080. The instructions are atomos-build14's, 2026-12-28 09:02
UTC, the ratio of the unrounded counts; the times are atomos-build13's
second run, 09:09:46 UTC, its load from 76 to 106 of 64 cores, median
[least, 10th to 90th percentile, most], and the ratios of the medians in
four runs -- two on atomos-build14 (load 73 to 86) and two on
atomos-build13 -- in that order. The harness is a scratch program, never
committed, its source kept with the block's report:

| Frame | Instructions before | after | Ratio | Time before, ms | after, ms | Ratio (four runs) |
| --- | --- | --- | --- | --- | --- | --- |
| flat, 1280 by 720 | 418 M | 186 M | 0.444 | 14.10 [13.74, 13.91-14.95, 16.35] | 5.78 [5.54, 5.65-6.39, 7.00] | 0.42, 0.46, 0.53, 0.41 |
| scene of no code, 1280 by 720 | 536 M | 289 M | 0.539 | 36.06 [34.89, 35.34-36.44, 39.92] | 19.43 [18.79, 18.93-19.96, 20.51] | 0.57, 0.52, 0.58, 0.54 |
| a code at 4 px, 1280 by 720 | 123 M | 77 M | 0.628 | 7.25 [7.06, 7.14-7.38, 7.45] | 4.36 [4.25, 4.28-4.47, 4.58] | 0.65, 0.60, 0.64, 0.60 |
| a code at 3 px, 1280 by 720 | 123 M | 77 M | 0.627 | 7.27 [7.17, 7.22-7.35, 7.42] | 4.39 [4.30, 4.34-4.45, 4.50] | 0.64, 0.59, 0.59, 0.60 |
| flat, 1920 by 1080 | 933 M | 417 M | 0.448 | 32.19 [31.38, 31.90-33.01, 34.97] | 13.03 [12.69, 12.85-13.69, 14.56] | 0.41, 0.44, 0.40, 0.41 |
| **scene of no code, 1920 by 1080** | **1 206 M** | **660 M** | **0.547** | 104.23 [96.56, 100.96-107.72, 129.70] | 53.51 [51.65, 52.18-55.99, 62.55] | **0.52, 0.55, 0.54, 0.51** |
| **a code at 4 px, 1920 by 1080** | **273 M** | **171 M** | **0.626** | 19.47 [18.47, 19.10-20.26, 20.62] | 10.98 [10.55, 10.83-11.26, 11.72] | **0.55, 0.63, 0.56, 0.56** |
| a code at 3 px, 1920 by 1080 | 273 M | 171 M | 0.625 | 19.89 [19.12, 19.29-20.29, 20.57] | 11.20 [10.71, 10.78-11.38, 11.52] | 0.56, 0.62, 0.57, 0.56 |
| the lattice, 1920 by 1080 | 1 325 M | 779 M | 0.588 | 55.10 [53.61, 54.33-55.95, 57.16] | 34.07 [33.03, 33.32-34.42, 35.05] | 0.60, 0.61, 0.62, 0.62 |

The brief's bars hold by both measures: the scene of no code in 1920 by
1080 at most 0.60 of the base (0.547 of its instructions, 0.51 to 0.55
of its time), a frame with a code at most 0.65 (0.626, 0.55 to 0.63),
the lattice no slower (0.588, 0.60 to 0.62). The load of the build VMs,
more than one process a core, makes the times about 1.2 times the
study's quiet figures (85 ms for the scene of no code on atomos-build20)
and their ratios vary by some 0.05 from run to run; the instructions do
not vary. Allocations a frame fall for every frame: the scene of no code
in 1920 by 1080 13 000 allocations of 36.5 MB, from 13 003 of 45.4 MB,
its peak 8.8 MB from 10.8. Every frame reads the same, compared by
`Debug`, in every run, and so do the 62 photographs in their four turns,
248 of 248 readings (all of them in 1 583 ms from 1 897). Before the
threshold of two passes was removed, a property test held the raster of
100 000 images of up to 64 by 64 pixels, at any stride and in all four
readings, to its raster; its rasters of two frames of a symbol, dark on
light and light on dark, are the test's goldens
(`tests/golden/threshold/`). A property holds each block's level, taken
down and across, to the level by its definition, every block of the
neighbourhood read one by one.

The instructions left in a reading of the 1920 by 1080 scene of no code,
about 660 M, are about 29 M the threshold's own lines (the judging of
each pixel, inlined into the raster's, besides); the most of the rest is
the finder's scan over the raster's labels and the flood fill of each
region it meets (06-qrfinder).

The fuzzing (brief item 7, R85-14). The study measured the fuzz targets'
replay at the dev profile's level 0; the fuzz workspace's dev profile has
been at level 1 since measurement 0249 (commit 7d4ef3b9815, 2026-12-26),
and `cargo afl` (0.18.2) gives every crate `-C opt-level=3` in its
`RUSTFLAGS`, after the profile's own, so that rustc reads level 3 last
(atomos-qr's command line in the build's log: `opt-level=1`, then
`opt-level=3`). QA's continuous fuzzing builds the dev profile (`cargo afl
build --locked`, `fuzz/target-afl/debug`). AFL campaigns of 300 s, each
target from its seeds, eight side by side on atomos-build8 (load 25 to 50
of 64 cores), 2026-12-28 07:08 UTC -- executions a second, 0 crashes and
0 hangs in each:

| Profile | `read_qr_code` | `decode_qr_symbol` |
| --- | --- | --- |
| dev (what QA runs) | 48.00 | 21.49 |
| dev, atomos-qr at level 3 | 26.21 | 20.71 |
| release | 48.18 | 20.85 |
| release, atomos-qr at level 3 | 48.73 | 20.21 |

The one outlier was the load's: `read_qr_code` again in the dev profile,
the two side by side on atomos-build21 (load near 120 of 64), ran 14.28
and 14.41 a second. The override changes no campaign, and was not added;
it shortens only a replay outside AFL -- the seeds, five rounds on one
pinned core of atomos-build21, `read_qr_code` 0.102 s a round with it
from 0.118 without, `decode_qr_symbol` 0.256 from 0.315.

## The corpus's noise drawn from the one seeded stream (2026-12-29)

Block codeonce (roadmap M0.517, M3.248) draws the corpus's noise and salt
from `atomos_syscall_process::random::Seeded`, the workspace's one seeded
stream (CONTRIBUTING §5d rule 28), where `tests/corpus.rs` stepped a
congruential generator of its own (the C standard's example, its high
bits). The symbols, the conditions and the reader are unchanged; only
the pixels noise and salt touch are drawn anew, from the same seed. One
run on atomos-build8 at the block's tree: every condition reads as
before but salt 2 %, which reads 11 of the 20 symbols where it read 14
-- symbols 1, 5, 13, 14 and 16 to 20 not read, symbols 6 and 15 read
where they were not -- and the codewords noise 30, noise 60 and salt
correct move both ways (`fixtures/corpus/margins.tsv`, recorded anew).
The salt's floor is set to what this draw reads, 11: the reader did not
change, the grains did, and a floor is what was measured when it was
set. No condition read a wrong payload.
