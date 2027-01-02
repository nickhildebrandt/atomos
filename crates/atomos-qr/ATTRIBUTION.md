# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rqrr | crates.io | 0.11.0 | 0.11.0 | (MIT OR Apache-2.0) AND ISC |
| quirc | git+https://github.com/dlbeer/quirc | v1.0 | v1.0 | ISC |
| qrcodegen | crates.io | 1.8.0 | 1.8.0 | MIT |

This crate, the reader of QR codes the Camera reads its viewfinder with, is
adopted code: **rqrr** 0.11.0 (repository <https://github.com/WanzenBug/rqrr>,
crates.io's `rqrr-0.11.0.crate`, SHA-256
`8d084c50c5cfa397a081850da329566c8667b0b6c4e81da16abff1fef27de93b`, packaged
from commit a62fda575254a1de532c8eaf5785c3d74f4eeb1a), taken in, restructured
and held to atomos's rules, as decision 0265 records. rqrr is itself made "on
the base of" **quirc** by Daniel Beer (<https://github.com/dlbeer/quirc>),
whose algorithm -- the finder patterns and their grouping, the timing scan,
the alignment search, the refinement of the homography, the decoding -- this
crate keeps. rqrr and quirc are named here as the origin only; the code is
atomos's own, held to atomos's whole standard, and compatible with nothing
upstream.

quirc is the algorithm's own upstream, and the second origin declared: rqrr
is a port that lags it. The code keeps quirc **v1.0**'s algorithm and follows
the files of its `lib/` at that release, all but its threshold, which the
crate replaces (`## What atomos changed`).

The crate's writer of QR codes, the module `encode`, is adopted code too:
**qrcodegen** 1.8.0 by Project Nayuki (repository
<https://github.com/nayuki/QR-Code-generator>, crates.io's
`qrcodegen-1.8.0.crate`, SHA-256
`4339fc7a1021c9c1621d87f5e3505f2805c8c105420ba2f2a4df86814590c142`), taken
in, restructured and held to atomos's rules, as decision 0333 records. It
writes with the reader's own tables -- the versions, the format and version
codewords and where they lie, the order codewords are placed in, the masks,
the field --, so one definition of the format serves both.

Upstream is watched: the CI driver (`cargo xtask __adopted`) fails the `deps`
stage where an advisory names a version followed, and a newer release of an
upstream that changes a file named under `## Files` is a work item. The
crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are hashed
in `ci/adopted/rqrr.sha256`, `ci/adopted/quirc.sha256` and
`ci/adopted/qrcodegen.sha256`, and stage 1's conformance rule C-ORIGIN-1
holds them equal.

## Licence

rqrr is licensed "(MIT OR Apache-2.0) AND ISC": its own code at the
recipient's choice of the MIT licence or the Apache License, Version 2.0,
and the parts that follow quirc under quirc's ISC licence. atomos takes
rqrr's own code under the **Apache License, Version 2.0** alone, atomos's own
licence, whose text is in `LICENSES/Apache-2.0.txt`. rqrr's `LICENSE-APACHE`
in that release is that text, with no copyright line of its own, and rqrr
ships no NOTICE file. Its MIT notice, word for word from `LICENSE-MIT` in
that release, travels with the crate too (decision 0265):

    Copyright 2019 Moritz Wanzenböck <moritz@wanzenbug.xyz>

    Permission is hereby granted, free of charge, to any person obtaining
    a copy of this software and associated documentation files (the
    "Software"), to deal in the Software without restriction, including
    without limitation the rights to use, copy, modify, merge, publish,
    distribute, sublicense, and/or sell copies of the Software, and to
    permit persons to whom the Software is furnished to do so, subject
    to the following conditions:

    The above copyright notice and this permission notice shall be included
    in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
    OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.

Its author, as its manifest names him: WanzenBug, Moritz Wanzenböck, with
the rqrr contributors.

quirc's notice must travel with every copy and substantial portion of the
parts that follow it, and is this, word for word from `LICENSE-ISC` in
rqrr's release (quirc's own `LICENSE` at v1.0 is the same text without the
heading "ISC License"):

    quirc -- QR-code recognition library
    Copyright (C) 2010-2012 Daniel Beer <dlbeer@gmail.com>

    ISC License
    ===========

    Permission to use, copy, modify, and/or distribute this software for
    any purpose with or without fee is hereby granted, provided that the
    above copyright notice and this permission notice appear in all
    copies.

    THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
    WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
    WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
    DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
    PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER
    TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR
    PERFORMANCE OF THIS SOFTWARE.

qrcodegen is licensed MIT. atomos takes it under the Apache License, Version
2.0, atomos's own licence; MIT permits that. Its notice must travel with
every copy and substantial portion, and is this, word for word from the
header of `src/lib.rs` in that release, which ships no licence file of its
own:

    QR Code generator library (Rust)

    Copyright (c) Project Nayuki. (MIT License)
    https://www.nayuki.io/page/qr-code-generator-library

    Permission is hereby granted, free of charge, to any person obtaining a copy of
    this software and associated documentation files (the "Software"), to deal in
    the Software without restriction, including without limitation the rights to
    use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
    the Software, and to permit persons to whom the Software is furnished to do so,
    subject to the following conditions:
    - The above copyright notice and this permission notice shall be included in
      all copies or substantial portions of the Software.
    - The Software is provided "as is", without warranty of any kind, express or
      implied, including but not limited to the warranties of merchantability,
      fitness for a particular purpose and noninfringement. In no event shall the
      authors or copyright holders be liable for any claim, damages or other
      liability, whether in an action of contract, tort or otherwise, arising from,
      out of or in connection with the Software or the use or other dealings in the
      Software.

Its author, as its manifest names him: Project Nayuki. atomos's changes to
all three are licensed Apache-2.0; ISC and MIT permit that.

The pictures the tests read, `tests/fixtures/photographs` (each file's
source, commit and SHA-256 in its `manifest.tsv`), come from two projects:
from **rqrr** (<https://github.com/WanzenBug/rqrr>), licensed "MIT OR
Apache-2.0" and taken under the Apache License, Version 2.0
(`LICENSES/Apache-2.0.txt`), copyright Moritz Wanzenböck and the rqrr
contributors; and from **ZXing** (<https://github.com/zxing/zxing>, commit
5c99cfafcd2969632355731fc1c29e9de383b862), the black-box sets
`core/src/test/resources/blackbox/qrcode-2` and `qrcode-5`, 54 images with
their expected texts, under the Apache License, Version 2.0
(`LICENSES/Apache-2.0.txt`), copyright the ZXing authors. ZXing's NOTICE
file names Barcode4J and JCommander only, neither of which these files nor
the threshold's design (`## What atomos changed`) come from, so no NOTICE
text applies.

## What atomos changed

The crate reads every symbol of a frame through one function, `read`, and
writes one through `encode`; beyond and instead of its upstreams, it
guarantees what follows.

### The reader, from rqrr and quirc

- **Dependencies dropped.** `g2p`, a procedural macro that generated the
  fields GF(16) and GF(256), is replaced by `gf256`, tables of powers and
  logarithms over x^8 + x^4 + x^3 + x^2 + 1 made by `const fn`, its axioms
  held by property tests. GF(16) is gone with the Berlekamp-Massey
  correction of the format information it served: both BCH codes of a
  symbol, the format's (15, 5) and the version's (18, 6), are read as the
  codeword of the standard's tables nearest the bits read, within the three
  errors both correct (annexes C and D). `lru`, a cache of the 251 regions a
  byte of colour could number, recycled least recently used, is replaced by
  nothing: a pixel's label is 32 bits, so every region is numbered for good
  and no region is painted back to black and counted again. The optional
  `image` feature and the debugging pictures it wrote are dropped.
- **The image borrowed.** `grey`, an 8-bit luminance image with a stride,
  every place in it checked, stands in place of rqrr's `ImageBuffer` and
  the closure `PreparedImage::prepare_from_greyscale` read an image through.
- **No panic on any input.** Every assertion and `expect` that input
  reaches is a refusal, and every product of coordinates is in 64 bits;
  decision 0265 lists each, with what found it.
- **Bounds quirc keeps and rqrr dropped.** At most 32 finder patterns and 8
  symbols an image, a timing line ending outside the image refused, and the
  alignment search held to the image's size (quirc's CVE-2026-110596 is an
  alignment search without that bound).
- **Version information read** where the data of a symbol of version 7 or
  more does not read: the reason said is then that its grid measured
  another version than the symbol says.
- **Version 21's last alignment centre** is 94, as the standard's annex E
  has it; rqrr 0.11.0's and quirc v1.0's tables have 92, which reads modules
  of the alignment patterns as data and data as the patterns -- errors a
  symbol's correction then spends itself on before any damage.
- **Reed-Solomon to the standard's bound**: at most (n - p) / 2 codewords
  corrected, p table 9's misdecode protection, and only where the
  locator's degree is within that and its roots as many as its degree --
  rqrr and quirc correct half the parity and check neither.
- **Payloads as runs** with the character set each ECI designates, an ECI
  read to its grammar, a structured append header read as a part, a
  symbol light on dark read by a second pass. FNC1, in either position, is
  an unknown mode (decision 0265).
- **Groups taken first only where their symbol reads**, a second pass
  for patterns left (rqrr pull request 58), a third taking a grid whose
  format reads in one copy, each group located on up to three alignment
  candidates and on the pattern's estimated place (as quirc keeps it),
  and one search budget a reading -- spiral places, timing-line pixels
  and refinements.
- **The threshold** is a block threshold after ZXing's `HybridBinarizer`
  (the ZXing authors, <https://github.com/zxing/zxing>,
  `core/src/main/java/com/google/zxing/common/HybridBinarizer.java` at
  commit 5c99cfafcd2969632355731fc1c29e9de383b862, Apache License, Version
  2.0): its blocks of eight pixels, the black point of a block of one colour
  taken from its neighbours, and the threshold over five by five blocks.
  No line of ZXing's Java is taken; the design is written anew in Rust. It
  replaces the threshold of quirc v1.0 and rqrr 0.11.0, a moving average
  over an eighth of a row and a margin of 5 per cent, which measurement 0331
  found reads fewer symbols of real photographs and of the seeded corpus.
  The midpoint the reader falls back to is atomos's own, after the
  diagnosis of rqrr issue 57; no code of it is taken.
- **The threshold's work a frame cut, its raster the same.** The blocks'
  statistics -- each block's sum, pixel count, darkest and lightest
  luminance -- are taken once a frame, each pixel read once from its row,
  and read by each of the four readings, light on dark by the statistics
  reversed, exactly: the sum 255 times the count less the sum, the darkest
  255 less the lightest, the lightest 255 less the darkest. Each row of
  blocks lays its row of levels once, each block's five by five
  neighbourhood taken down each column once and across five of those
  rather than block by block. A pixel is held to the level of the block
  its column and row, divided by eight, fall in: the last block along a
  side, shifted inward over the one before it, has that one's
  neighbourhood and so its level, so that a pixel of both is dark where
  either finds it so, as before. Each row of the raster is judged in one
  pass against its row of levels and written as its labels, with no frame
  of marks between (measurement 0331).

### The writer, from qrcodegen

- **The level kept.** qrcodegen raises the error correction level where
  the data still fits the version (`boostecl`); the writer keeps the level
  asked for, so a caller's choice is what is written.
- **No panic on any input.** A version beyond 1 to 40, a mask beyond 7,
  codewords of the wrong number and a character outside a numeric or
  alphanumeric segment's set are refusals (`Unencodable`), where qrcodegen
  asserted or panicked.
- **Structured append** headers are written (section 8), and an ECI
  designator is taken from a `CharacterSet` the reader knows, not any
  number; no kanji segment is written, and no minimum or maximum version
  is asked for.
- **One table for each fact.** qrcodegen's own tables of blocks and error
  correction codewords, its alignment positions computed by formula, its
  format and version BCH remainders and its Russian-peasant field
  multiplication give way to the reader's, so the writer and the reader
  cannot disagree on any of them.
- **The penalty's finder-like rule** cuts each line into runs and looks
  at seven at a time, with the light quiet zone counted at both ends, as
  qrcodegen's history of seven runs does.

### quirc after v1.0

quirc's commits after v1.0 are read up to commit 92ebeb5. Its hardening --
the spiral search bounded (081d754), the stack and the out-of-bounds reads
of the C buffers (516d91a, 963d6ed, 84eccbf), the overflow of `quirc_resize`
(bdb3b35, f1dd37f), the last alignment centre of version 21 (8e0a95e) -- is
held here otherwise or cannot happen. Its threshold by Otsu's method, which
replaces v1.0's moving average there, is not taken: the crate's block
threshold replaces both. Its two changes of robustness, the best pair of
finder patterns by distance (0de34fb) and the grid's size estimated from the
finder patterns' distance (064ebd5), are not taken over, and until they are,
v1.0 is what the code follows.

### rqrr's default branch after 0.11.0

rqrr has released nothing after 0.11.0; its default branch is read up to
commit 496e730c15edfc1ea0b594eeebc19d4097b25e3b. What its commits change in
the files followed, and what the crate does:

- 9c50c00 and e6c196a (rqrr pull requests 53 and 67) make rqrr build
  without `std`, rounding by casts in place of `f64::round`; 7083508 (rqrr
  pull request 60) rounds `Perspective::map` by integer casts for speed,
  and 0c4bdeb and c73f15c join the two roundings. Not taken: the crate is
  built for atomos's
  targets, all with `std`, and `Homography::image_of` rounds by `f64::round`
  to the same values for every coordinate that fits.
- 92201c4 (rqrr pull request 58) retries the finder patterns no group
  claimed with pairs within three quarters of evenness: taken
  (`## Changes taken`); c4055ee adds its regression picture, carried
  (`## Upstream tests`).
- 20071db decodes FNC1 in the first and the second position (GS1 QR
  codes). Not taken: FNC1 is an unknown mode while decision 0265 stands; its
  two pictures are carried, expected refused (`## Upstream tests`).
- a9ca8ad (rqrr pull request 63) corrects version 21's last alignment
  centre to 94, which the crate holds already.
- 4610f9e (rqrr pull request 62) refuses points a degenerate perspective
  cannot map, and a capstone whose rotation makes no perspective, where
  rqrr 0.11.0 panics; the crate refuses both already (`Homography::image_of`,
  `rotated`).
- 496e730 (rqrr pull request 68) moves the grid's initial transform out by
  half a pixel, since corners found are pixel centres, so that a symbol of
  one pixel a module reads. Not taken: the crate sets the homography on the
  finder patterns' corners as found and refines it against every pattern
  of the version; whether the half pixel reads more of its corpus is to be
  measured before it is taken.
- d760365 (rqrr pull request 65) mends lints and documentation only; a8b91b0
  changes benchmarks and 725d27d tests, no file followed; 725d27d's picture
  is carried (`## Upstream tests`).

## Changes taken

- `rqrr` issue 45 -> `tests/corpus.rs` -- the Wi-Fi sharing codes Pixel phones draw, whose finder patterns have rounded corners and which rqrr does not locate; the seeded corpus draws finder patterns of rounded corners as one of its conditions (the issue is open upstream; no change of rqrr's is taken)
- `rqrr` issue 57 -> `src/threshold.rs` -- a light-grey card on a dark page, anti-aliased, read as `DataEcc` since the adaptive threshold falls far below the true midpoint; the crate's second threshold, the midpoint of a neighbourhood's darkest and lightest pixel (`Threshold::Midpoint`), is its own answer to that diagnosis, no code taken (the issue is open upstream)
- `rqrr` pull request 58, commit `92201c41f43ae3a9d4c7b01287f33a648801994e` -> `src/grouping.rs` -- a later pass over the finder patterns no group took, a pair's distances within three quarters of each other (`LOPSIDED`) where the first pass holds them within a quarter (`EVEN`)

## Upstream tests

### rqrr

rqrr 0.11.0's tests, at the commit its release was packaged from
(a62fda575254a1de532c8eaf5785c3d74f4eeb1a), one by one: the 14 of its three
test files, the 38 unit tests of its source files, its two documentation
examples, and every picture they read. The pictures of `tests/data` are in
the crate's corpus, `tests/fixtures/photographs/rqrr/`, its `manifest.tsv`
naming each one's source, SHA-256 and the payload expected; a GIF is decoded
once to a PNG pixel for pixel, since atomos decodes no GIF, the conversion
recorded there. The four pictures rqrr's default branch adds after the
release (at commit 496e730) are carried the same way, with the payloads its
tests assert. `tests/photographs.rs` reads them all as the corpus test reads
every picture: each set's pictures read with the payloads expected, at least
as many as its floor, none read wrong, none read with a panic.

- `rqrr:tests/test_full.rs` `test_full_time` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/full/gogh.jpg`, its three payloads as a set
- `rqrr:tests/test_full.rs` `test_full_large_version` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/full/superlong.png`, from the GIF; the payload asserted, the version (14) not
- `rqrr:tests/test_full.rs` `test_full_multi` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/full/multiple.png`, its three payloads as a set, their versions not asserted
- `rqrr:tests/test_full.rs` `test_full_multi_rotated` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/full/multiple_rotated.png`, as `test_full_multi`; every picture is read turned by quarters besides
- `rqrr:tests/test_full.rs` `test_mirrored` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/mirrored.png`, from the GIF, its payload; the level and mask rqrr asserts are not, and `tests/symbols.rs` `a_symbol_seen_from_behind_reads_and_says_so` holds that a mirror image reads and says so
- `rqrr:tests/test_errors.rs` `test_io_error` -- not ported: it tests `DeQRError::IoError` from a writer that fails, and `read` writes to no writer, so the crate has no such error (the `## Files` line of `src/error.rs`); its picture, `rqrr/errors/io_error.png`, is read without a panic
- `rqrr:tests/test_errors.rs` `test_invalid_version` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_errors_set_give_no_payload` -- `rqrr/errors/invalid_version.png`, from the GIF, no payload read
- `rqrr:tests/test_errors.rs` `test_format_ecc` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_errors_set_give_no_payload` -- `rqrr/errors/format_ecc.png`, no payload read; the reason, `Error::Format`, not asserted
- `rqrr:tests/test_errors.rs` `test_data_ecc` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_errors_set_give_no_payload` -- `rqrr/errors/data_ecc.png`, no payload read; the reason, `Error::Uncorrectable`, not asserted
- `rqrr:tests/test_errors.rs` `test_should_not_panic` -> `tests/photographs.rs` `every_picture_of_the_corpus_reads_without_a_panic_at_every_turn` -- `rqrr/errors/should-not-panic-1.jpg` and `-2.jpg`, at every quarter turn
- `rqrr:tests/test_load.rs` `test_small_rqrr` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/rqrr.png`, from the GIF, read with the payload `src/lib.rs` `test_rqrr` asserts of the same grid; rqrr compares the grid sampled module by module, which the crate keeps crate-private (`Matrix`)
- `rqrr:tests/test_load.rs` `test_small_github` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/github.png`, from the GIF, read with the payload `src/lib.rs` `test_github` asserts of the same grid, as `test_small_rqrr`
- `rqrr:tests/test_load.rs` `test_small_number` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/number.png`, from the GIF, read with the payload `src/lib.rs` `test_number` asserts of the same grid, as `test_small_rqrr`
- `rqrr:tests/test_load.rs` `test_out_of_bound_grids` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `rqrr/rqrr_incomplete.png`, from the GIF, its payload; the level, mask and version rqrr asserts are not
- `rqrr:src/decode.rs` `test_mask_0` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 0's pattern as table 10 draws it
- `rqrr:src/decode.rs` `test_mask_1` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 1's pattern
- `rqrr:src/decode.rs` `test_mask_2` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 2's pattern
- `rqrr:src/decode.rs` `test_mask_3` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 3's pattern
- `rqrr:src/decode.rs` `test_mask_4` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 4's pattern
- `rqrr:src/decode.rs` `test_mask_5` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 5's pattern
- `rqrr:src/decode.rs` `test_mask_6` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 6's pattern
- `rqrr:src/decode.rs` `test_mask_7` -> `src/codewords.rs` `each_data_mask_inverts_the_modules_of_table_ten` -- mask 7's pattern
- `rqrr:src/decode.rs` `test_deinterleave_mixed_block_sizes` -> `src/codewords.rs` `interleaved_blocks_are_taken_apart_and_corrected` -- version 5-Q's two block sizes, its last long block corrected to its capacity and refused past it; `every_version_and_level_takes_apart_exactly_its_codewords` takes every version and level apart
- `rqrr:src/decode.rs` `test_truncated_count_indicator` -> `src/segments.rs` `every_mode_cut_off_by_the_data_s_end_is_truncated` -- each mode cut off by the data's end refused as `Error::SegmentTruncated`; of the four character counts cut short, the numeric one alone is a case
- `rqrr:src/decode.rs` `test_truncated_count_indicator_after_valid_segment` -- not ported: the crate's cases cut a segment off at the data's start only (`every_mode_cut_off_by_the_data_s_end_is_truncated`), and a cut after a whole segment is no case of its own yet
- `rqrr:src/decode.rs` `test_count_indicator_ends_stream` -- not ported: an empty segment ending exactly at the data's end is no case of the crate's yet; `the_end_of_the_data_or_a_short_remainder_ends_the_payload` holds the data's end and a short remainder
- `rqrr:src/detect.rs` `test_capstone_finder_small` -> `src/finder.rs` `a_row_crossing_one_to_one_to_three_to_one_to_one_is_said_at_its_end`
- `rqrr:src/detect.rs` `test_capstone_finder_start` -> `src/finder.rs` `a_crossing_at_the_row_s_start_and_two_in_a_row_are_said`
- `rqrr:src/detect.rs` `test_capstone_finder_multiple` -> `src/finder.rs` `a_crossing_at_the_row_s_start_and_two_in_a_row_are_said`
- `rqrr:src/detect.rs` `test_capstone_finder_variance` -> `src/finder.rs` `runs_within_three_quarters_of_a_module_still_cross`
- `rqrr:src/detect.rs` `test_one_corner_finder` -> `src/finder.rs` `the_farthest_and_the_extreme_pixels_of_a_cup_are_its_corners`
- `rqrr:src/detect.rs` `test_all_corner_finder` -> `src/finder.rs` `the_farthest_and_the_extreme_pixels_of_a_cup_are_its_corners`
- `rqrr:src/detect.rs` `test_minimal_capstone` -> `src/finder.rs` `a_drawn_finder_pattern_is_found_with_its_corners_and_centre`
- `rqrr:src/detect.rs` `test_cap` -> `src/finder.rs` `a_drawn_finder_pattern_is_found_with_its_corners_and_centre` -- a finder pattern drawn as text, where rqrr reads `src/test_data/cap.png`
- `rqrr:src/detect.rs` `test_cap_connected` -> `src/finder.rs` `a_stone_joined_to_its_ring_is_no_finder` -- drawn as text, where rqrr reads `src/test_data/cap_connect.png`
- `rqrr:src/detect.rs` `test_cap_disconnected` -> `src/finder.rs` `a_left_side_that_is_another_region_is_no_finder` -- a ring in two regions drawn as text, where rqrr reads `src/test_data/cap_disconnect.png`
- `rqrr:src/detect.rs` `test_cap_size` -> `src/finder.rs` `a_stone_out_of_proportion_to_its_ring_is_no_finder` -- drawn as text, where rqrr reads `src/test_data/cap_size.png`
- `rqrr:src/geometry.rs` `test_bresenham_straight` -> `src/geometry.rs` `a_straight_line_keeps_its_other_coordinate`
- `rqrr:src/geometry.rs` `test_bresenham_zero` -> `src/geometry.rs` `a_line_of_one_point_is_that_point`
- `rqrr:src/geometry.rs` `test_bresenham_major_x` -> `src/geometry.rs` `a_digital_line_follows_bresenham_along_x`
- `rqrr:src/geometry.rs` `test_bresenham_major_y` -> `src/geometry.rs` `a_digital_line_follows_bresenham_along_y_backwards`
- `rqrr:src/geometry.rs` `test_line_intersect_parallel` -> `src/geometry.rs` `parallel_lines_do_not_meet`
- `rqrr:src/geometry.rs` `test_line_intersect_values` -> `src/geometry.rs` `two_lines_meet_where_both_hold_in_any_order`
- `rqrr:src/lib.rs` `test_rqrr` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- the grid it decodes is the one `tests/test_load.rs` asserts `rqrr.gif` holds; the crate decodes no grid given from outside (`Matrix` is crate-private), so the picture, `rqrr/rqrr.png`, is read with this test's payload
- `rqrr:src/lib.rs` `test_github` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `github.gif`'s grid, read from `rqrr/github.png`, as `test_rqrr`
- `rqrr:src/lib.rs` `test_number` -> `tests/photographs.rs` `the_pictures_of_rqrr_s_full_set_read_at_least_their_floor_and_none_wrong` -- `number.gif`'s grid, read from `rqrr/number.png`, as `test_rqrr`
- `rqrr:src/prepare.rs` `test_flood_fill_full` -> `src/raster.rs` `a_fill_paints_the_whole_four_connected_area_and_no_more`
- `rqrr:src/prepare.rs` `test_flood_fill_single` -> `src/raster.rs` `a_white_pixel_or_one_painted_already_is_not_filled` -- diagonal pixels not connected
- `rqrr:src/prepare.rs` `test_flood_fill_ring` -> `src/raster.rs` `a_fill_reaches_around_a_hole_and_into_a_u`
- `rqrr:src/prepare.rs` `test_flood_fill_u` -> `src/raster.rs` `a_fill_reaches_around_a_hole_and_into_a_u`
- `rqrr:src/prepare.rs` `test_flood_fill_empty` -> `src/raster.rs` `a_white_pixel_or_one_painted_already_is_not_filled`
- `rqrr:src/prepare.rs` `test_get_region` -> `src/raster.rs` `a_region_is_numbered_and_counted_once_and_read_back_after` -- the cup of seven pixels, numbered and counted
- `rqrr:src/test_data/cap.png` -> `src/finder.rs` -- drawn as text in `a_drawn_finder_pattern_is_found_with_its_corners_and_centre`; the picture is not carried (`## Not taken`)
- `rqrr:src/test_data/cap_connect.png` -> `src/finder.rs` -- drawn as text in `a_stone_joined_to_its_ring_is_no_finder`
- `rqrr:src/test_data/cap_disconnect.png` -> `src/finder.rs` -- drawn as text in `a_left_side_that_is_another_region_is_no_finder`
- `rqrr:src/test_data/cap_size.png` -> `src/finder.rs` -- drawn as text in `a_stone_out_of_proportion_to_its_ring_is_no_finder`
- `rqrr:tests/data/full/gogh.jpg` -> `tests/fixtures/photographs/rqrr/full/gogh.jpg` -- unchanged
- `rqrr:tests/data/full/multiple.png` -> `tests/fixtures/photographs/rqrr/full/multiple.png` -- unchanged
- `rqrr:tests/data/full/multiple_rotated.png` -> `tests/fixtures/photographs/rqrr/full/multiple_rotated.png` -- unchanged
- `rqrr:tests/data/full/superlong.gif` -> `tests/fixtures/photographs/rqrr/full/superlong.png` -- decoded once to a PNG pixel for pixel (`manifest.tsv`)
- `rqrr:tests/data/full/asymmetric_capstones.png` -> `tests/fixtures/photographs/rqrr/full/asymmetric_capstones.png` -- from rqrr's default branch (commit 496e730), unchanged; its test there, `test_full_asymmetric_capstones`, reads version 2 and the payload `VlACKS54ZWneBua5wgAAAIQA`, which the corpus expects
- `rqrr:tests/data/errors/data_ecc.png` -> `tests/fixtures/photographs/rqrr/errors/data_ecc.png` -- unchanged
- `rqrr:tests/data/errors/format_ecc.png` -> `tests/fixtures/photographs/rqrr/errors/format_ecc.png` -- unchanged
- `rqrr:tests/data/errors/invalid_version.gif` -> `tests/fixtures/photographs/rqrr/errors/invalid_version.png` -- decoded once to a PNG pixel for pixel (`manifest.tsv`)
- `rqrr:tests/data/errors/io_error.png` -> `tests/fixtures/photographs/rqrr/errors/io_error.png` -- unchanged
- `rqrr:tests/data/errors/should-not-panic-1.jpg` -> `tests/fixtures/photographs/rqrr/errors/should-not-panic-1.jpg` -- unchanged
- `rqrr:tests/data/errors/should-not-panic-2.jpg` -> `tests/fixtures/photographs/rqrr/errors/should-not-panic-2.jpg` -- unchanged
- `rqrr:tests/data/errors/should_detect_grid.png` -> `tests/fixtures/photographs/rqrr/errors/should_detect_grid.png` -- from rqrr's default branch (commit 496e730), unchanged; its test there, `test_should_detect_grid`, asserts a grid found and no payload, so the corpus only reads it without a panic, having no form for "found, not read"
- `rqrr:tests/data/github.gif` -> `tests/fixtures/photographs/rqrr/github.png` -- decoded once to a PNG pixel for pixel (`manifest.tsv`)
- `rqrr:tests/data/mirrored.gif` -> `tests/fixtures/photographs/rqrr/mirrored.png` -- decoded once to a PNG pixel for pixel (`manifest.tsv`)
- `rqrr:tests/data/number.gif` -> `tests/fixtures/photographs/rqrr/number.png` -- decoded once to a PNG pixel for pixel (`manifest.tsv`)
- `rqrr:tests/data/rqrr.gif` -> `tests/fixtures/photographs/rqrr/rqrr.png` -- decoded once to a PNG pixel for pixel (`manifest.tsv`)
- `rqrr:tests/data/rqrr_incomplete.gif` -> `tests/fixtures/photographs/rqrr/rqrr_incomplete.png` -- decoded once to a PNG pixel for pixel (`manifest.tsv`)
- `rqrr:tests/data/gs1.png` -> `tests/fixtures/photographs/rqrr/gs1.png` -- from rqrr's default branch (commit 496e730), unchanged; its test there, `test_gs1`, reads a GS1 code (FNC1 in the first position), which the corpus expects refused as an unknown mode while decision 0265 stands
- `rqrr:tests/data/gs1_percent.png` -> `tests/fixtures/photographs/rqrr/gs1_percent.png` -- as `gs1.png`, a literal `%` in its data
- `rqrr:benches/bench_cap_find.rs` -- not ported: a benchmark of finding capstones in `benches/data/art.png` and `art_small.png` that asserts nothing; the crate's frame times are measured by measurement 0331 over its corpus and photographs
- `rqrr` documentation examples: 2 -- neither ported as a doc test, since the crate takes no `image` and no grid from outside: the crate example (`src/lib.rs`, `github.gif` read, its level and payload asserted) is the picture `rqrr/github.png` read by `tests/photographs.rs` with that payload, and `SimpleGrid`'s (the grid of `rqrr.gif` decoded to "rqrr") the picture `rqrr/rqrr.png` alike; its `README.md` repeats the crate example; the crate's own example in `src/lib.rs` reads a frame by `read`

### quirc

quirc v1.0 asserts nothing in tests: its `tests/` holds two programs and
their helpers, which read pictures and print what they find.

- `quirc:tests/qrtest.c` -- not ported: a program that reads every JPEG and PNG of a directory and prints counts and times, asserting nothing; `tests/photographs.rs` reads a fixed corpus and holds its floors instead, and measurement 0331 its times
- `quirc:tests/inspect.c` -- not ported: an SDL viewer of the decoder's state for one picture, a debugging aid that asserts nothing
- `quirc:tests/dbgutil.c` -- not ported: the two programs' loading of JPEG and PNG by libjpeg and libpng and their dumps; `tests/photographs.rs` decodes with `zune-jpeg` and `png`
- `quirc:tests/dbgutil.h` -- not ported: the interface of `tests/dbgutil.c`
- `quirc` documentation examples: 5 -- not ported: the five C snippets of its `README`'s "Library use" show the C interface (`#include <quirc.h>`, `quirc_new` and `quirc_destroy`, `quirc_resize`, `quirc_begin` and `quirc_end`, `quirc_count`, `quirc_extract` and `quirc_decode`), which the crate does not keep (`## Not taken`: `quirc:lib/quirc.h`); its use is `read`, whose example in `src/lib.rs` reads a frame

### qrcodegen

qrcodegen 1.8.0 has no test of its Rust code: its crate holds none, and its
repository at tag v1.8.0 tests only its C version (`c/qrcodegen-test.c`),
whose code this crate does not follow; its Rust demo
(`rust/examples/qrcodegen-demo.rs`) prints symbols and asserts nothing. The
writer is held by `tests/round_trip.rs` -- every payload written reads back,
and a symbol written is qrencode's where both choose alike -- and by the
tests of `src/encode/`.

- `qrcodegen` documentation examples: 3 -- not ported: the first imports the crate's types only, the second calls `to_svg_string`, which is the demo's and not the crate's, and the third holds a placeholder, `(... paint qr.get_module(x, y) ...)`, so neither of those two compiles as written (its `Readme.markdown` repeats the three in one block); what they show, text encoded at a level and numeric segments at a fixed version and mask, `tests/round_trip.rs` holds

## Names

- `rqrr:src/decode.rs` `MetaData` -> `src/code.rs` `Code`
- `rqrr:src/decode.rs` `MetaData::ecc_level` -> `src/code.rs` `Code::level`
- `rqrr:src/decode.rs` `read_data` -> `src/codewords.rs` `read`
- `rqrr:src/decode.rs` `reserved_cell` -> `src/codewords.rs` `is_function_module`
- `rqrr:src/decode.rs` `mask_bit` -> `src/codewords.rs` `is_masked`
- `rqrr:src/decode.rs` `codestream_ecc` -> `src/codewords.rs` `data`
- `rqrr:src/decode.rs` `decode` -> `src/decode.rs` `decoded`
- `rqrr:src/decode.rs` `read_format` -> `src/format.rs` `formats`
- `rqrr:src/decode.rs` `correct_format` -> `src/format.rs` `corrected_format`
- `rqrr:src/decode.rs` `correct_block` -> `src/reed_solomon.rs` `corrected`
- `rqrr:src/decode.rs` `block_syndromes` -> `src/reed_solomon.rs` `syndromes`
- `rqrr:src/decode.rs` `poly_eval` -> `src/reed_solomon.rs` `evaluated`
- `rqrr:src/decode.rs` `eloc_poly` -> `src/reed_solomon.rs` `evaluator`
- `rqrr:src/decode.rs` `poly_add` -> `src/reed_solomon.rs` `added`
- `rqrr:src/decode.rs` `decode_payload` -> `src/segments.rs` `decoded`
- `rqrr:src/decode.rs` `decode_numeric` -> `src/segments.rs` `numeric`
- `rqrr:src/decode.rs` `decode_alpha` -> `src/segments.rs` `alphanumeric`
- `rqrr:src/decode.rs` `decode_byte` -> `src/segments.rs` `byte`
- `rqrr:src/decode.rs` `decode_kanji` -> `src/segments.rs` `kanji`
- `rqrr:src/decode.rs` `decode_eci` -> `src/segments.rs` `eci`
- `rqrr:src/decode.rs` `CorrectedDataStream` -> `src/segments.rs` `Bits`
- `rqrr:src/decode.rs` `CorrectedDataStream::take_bits` -> `src/segments.rs` `Bits::take`
- `rqrr:src/decode.rs` `CorrectedDataStream::bits_remaining` -> `src/segments.rs` `Bits::remaining`
- `rqrr:src/detect.rs` `CapStone` -> `src/finder.rs` `FinderPattern` -- the standard's word
- `rqrr:src/detect.rs` `CapStone::center` -> `src/finder.rs` `FinderPattern::centre`
- `rqrr:src/detect.rs` `CapStone::c` -> `src/finder.rs` `FinderPattern::homography`
- `rqrr:src/detect.rs` `capstones_from_image` -> `src/finder.rs` `located`
- `rqrr:src/detect.rs` `LineScanner` -> `src/finder.rs` `RunScanner`
- `rqrr:src/detect.rs` `LineScanner::test_for_capstone` -> `src/finder.rs` `RunScanner::completes_ratio`
- `rqrr:src/detect.rs` `LinePosition` -> `src/finder.rs` `Crossing`
- `rqrr:src/detect.rs` `is_capstone` -> `src/finder.rs` `is_finder`
- `rqrr:src/detect.rs` `create_capstone` -> `src/finder.rs` `ringed`
- `rqrr:src/detect.rs` `FirstCornerFinder` -> `src/finder.rs` `Farthest`
- `rqrr:src/detect.rs` `AllCornerFinder` -> `src/finder.rs` `Extremes`
- `rqrr:src/geometry.rs` `Perspective` -> `src/geometry.rs` `Homography`
- `rqrr:src/geometry.rs` `Perspective::create` -> `src/geometry.rs` `Homography::fitted`
- `rqrr:src/geometry.rs` `Perspective::map` -> `src/geometry.rs` `Homography::image_of`
- `rqrr:src/geometry.rs` `Perspective::unmap` -> `src/geometry.rs` `Homography::preimage_of`
- `rqrr:src/geometry.rs` `line_intersect` -> `src/geometry.rs` `intersection`
- `rqrr:src/geometry.rs` `BresenhamScan` -> `src/geometry.rs` `DigitalLine`
- `rqrr:src/identify/grid.rs` `SkewedGridLocation` -> `src/location.rs` `Location`
- `rqrr:src/identify/grid.rs` `SkewedGridLocation::from_group` -> `src/location.rs` `placed`
- `rqrr:src/identify/grid.rs` `SkewedGridLocation::into_grid_image` -> `src/location.rs` `Location::sampled`
- `rqrr:src/identify/grid.rs` `setup_perspective` -> `src/location.rs` `Placement::located`
- `rqrr:src/identify/grid.rs` `rotate_capstone` -> `src/location.rs` `rotated`
- `rqrr:src/identify/grid.rs` `measure_timing_pattern` -> `src/location.rs` `measured_version`
- `rqrr:src/identify/grid.rs` `find_alignment_pattern` -> `src/location.rs` `alignment_pattern`
- `rqrr:src/identify/grid.rs` `LeftMostFinder` -> `src/location.rs` `LeftMost`
- `rqrr:src/identify/grid.rs` `jiggle_perspective` -> `src/location.rs` `refined` -- named for what it does
- `rqrr:src/identify/grid.rs` `fitness_all` -> `src/location.rs` `agreement`
- `rqrr:src/identify/grid.rs` `fitness_cell` -> `src/location.rs` `cell`
- `rqrr:src/identify/match_capstones.rs` `Neighbor` -> `src/grouping.rs` `Neighbour`
- `rqrr:src/identify/match_capstones.rs` `find_and_rank_possible_neighbors` -> `src/grouping.rs` `ranked_pairs`
- `rqrr:src/identify/match_capstones.rs` `find_possible_neighbors` -> `src/grouping.rs` `neighbours`
- `rqrr:src/lib.rs` `DeQRError` -> `src/error.rs` `Error`
- `rqrr:src/lib.rs` `DeQRError::FormatEcc` -> `src/error.rs` `Error::Format`
- `rqrr:src/lib.rs` `DeQRError::DataEcc` -> `src/error.rs` `Error::Uncorrectable`
- `rqrr:src/lib.rs` `DeQRError::UnknownDataType` -> `src/error.rs` `Error::UnknownMode`
- `rqrr:src/lib.rs` `DeQRError::DataUnderflow` -> `src/error.rs` `Error::SegmentTruncated`
- `rqrr:src/lib.rs` `Grid::decode_to` -> `src/lib.rs` `read` -- with the detection, one function
- `rqrr:src/lib.rs` `SimpleGrid` -> `src/matrix.rs` `Matrix`
- `rqrr:src/lib.rs` `SimpleGrid::from_func` -> `src/matrix.rs` `Matrix::new`
- `rqrr:src/lib.rs` `SimpleGrid::size` -> `src/matrix.rs` `Matrix::side`
- `rqrr:src/lib.rs` `SimpleGrid::bit` -> `src/matrix.rs` `Matrix::is_dark`
- `rqrr:src/lib.rs` `MirroredGrid` -> `src/matrix.rs` `Matrix::transposed`
- `rqrr:src/prepare.rs` `PreparedImage::find_groupings` -> `src/grouping.rs` `symbols`
- `rqrr:src/prepare.rs` `PreparedImage::detect_grids` -> `src/lib.rs` `symbols` -- run once for each of `read`'s readings
- `rqrr:src/prepare.rs` `PreparedImage` -> `src/raster.rs` `Raster`
- `rqrr:src/prepare.rs` `PreparedImage::prepare_from_bitmap` -> `src/raster.rs` `Raster::new`
- `rqrr:src/prepare.rs` `PreparedImage::get_pixel_at` -> `src/raster.rs` `Raster::pixel`
- `rqrr:src/prepare.rs` `PreparedImage::get_region` -> `src/raster.rs` `Raster::region`
- `rqrr:src/prepare.rs` `PreparedImage::repaint_and_apply` -> `src/raster.rs` `Raster::repainted`
- `rqrr:src/prepare.rs` `PixelColor` -> `src/raster.rs` `Pixel`
- `rqrr:src/prepare.rs` `PixelColor::CapStone` -> `src/raster.rs` `Pixel::Finder`
- `rqrr:src/prepare.rs` `PixelColor::Tmp1` -> `src/raster.rs` `Pixel::Scratch`
- `rqrr:src/prepare.rs` `ColoredRegion` -> `src/raster.rs` `Region`
- `rqrr:src/prepare.rs` `Row` -> `src/raster.rs` `Span`
- `rqrr:src/prepare.rs` `AreaFiller` -> `src/raster.rs` `SpanVisitor`
- `rqrr:src/prepare.rs` `AreaCounter` -> `src/raster.rs` `PixelCount`
- `rqrr:src/version_db.rs` `VersionInfo` -> `src/versions.rs` `Version`
- `rqrr:src/version_db.rs` `VersionInfo::data_bytes` -> `src/versions.rs` `Version::codewords`
- `rqrr:src/version_db.rs` `VersionInfo::apat` -> `src/versions.rs` `Version::alignment`
- `rqrr:src/version_db.rs` `VersionInfo::ecc` -> `src/versions.rs` `Version::blocks`
- `rqrr:src/version_db.rs` `RSParameters` -> `src/versions.rs` `Blocks`
- `rqrr:src/version_db.rs` `RSParameters::bs` -> `src/versions.rs` `Blocks::codewords`
- `rqrr:src/version_db.rs` `RSParameters::dw` -> `src/versions.rs` `Blocks::data`
- `rqrr:src/version_db.rs` `RSParameters::ns` -> `src/versions.rs` `Blocks::short_count`
- `rqrr:src/version_db.rs` `VERSION_DATA_BASE` -> `src/versions.rs` `VERSIONS`
- `quirc:lib/decode.c` `read_data` -> `src/codewords.rs` `read`
- `quirc:lib/decode.c` `reserved_cell` -> `src/codewords.rs` `is_function_module`
- `quirc:lib/decode.c` `mask_bit` -> `src/codewords.rs` `is_masked`
- `quirc:lib/decode.c` `codestream_ecc` -> `src/codewords.rs` `data`
- `quirc:lib/decode.c` `quirc_decode` -> `src/decode.rs` `decoded`
- `quirc:lib/decode.c` `read_format` -> `src/format.rs` `formats`
- `quirc:lib/decode.c` `correct_format` -> `src/format.rs` `corrected_format`
- `quirc:lib/decode.c` `correct_block` -> `src/reed_solomon.rs` `corrected`
- `quirc:lib/decode.c` `block_syndromes` -> `src/reed_solomon.rs` `syndromes`
- `quirc:lib/decode.c` `eloc_poly` -> `src/reed_solomon.rs` `evaluator`
- `quirc:lib/decode.c` `poly_add` -> `src/reed_solomon.rs` `added`
- `quirc:lib/decode.c` `decode_payload` -> `src/segments.rs` `decoded`
- `quirc:lib/decode.c` `decode_numeric` -> `src/segments.rs` `numeric`
- `quirc:lib/decode.c` `decode_alpha` -> `src/segments.rs` `alphanumeric`
- `quirc:lib/decode.c` `decode_byte` -> `src/segments.rs` `byte`
- `quirc:lib/decode.c` `decode_kanji` -> `src/segments.rs` `kanji`
- `quirc:lib/decode.c` `decode_eci` -> `src/segments.rs` `eci`
- `quirc:lib/decode.c` `datastream` -> `src/segments.rs` `Bits`
- `quirc:lib/decode.c` `take_bits` -> `src/segments.rs` `Bits::take`
- `quirc:lib/decode.c` `bits_remaining` -> `src/segments.rs` `Bits::remaining`
- `quirc:lib/identify.c` `finder_scan` -> `src/finder.rs` `located` -- over every row
- `quirc:lib/identify.c` `test_capstone` -> `src/finder.rs` `is_finder`
- `quirc:lib/identify.c` `record_capstone` -> `src/finder.rs` `ringed`
- `quirc:lib/identify.c` `find_one_corner` -> `src/finder.rs` `Farthest`
- `quirc:lib/identify.c` `find_other_corners` -> `src/finder.rs` `Extremes`
- `quirc:lib/identify.c` `perspective_setup` -> `src/geometry.rs` `Homography::fitted`
- `quirc:lib/identify.c` `perspective_map` -> `src/geometry.rs` `Homography::image_of`
- `quirc:lib/identify.c` `perspective_unmap` -> `src/geometry.rs` `Homography::preimage_of`
- `quirc:lib/identify.c` `line_intersect` -> `src/geometry.rs` `intersection`
- `quirc:lib/identify.c` `neighbour` -> `src/grouping.rs` `Neighbour`
- `quirc:lib/identify.c` `test_grouping` -> `src/grouping.rs` `grouped`
- `quirc:lib/identify.c` `test_neighbours` -> `src/grouping.rs` `ranked_pairs` -- every pair ranked, where quirc takes the best
- `quirc:lib/identify.c` `record_qr_grid` -> `src/location.rs` `placed`
- `quirc:lib/identify.c` `setup_qr_perspective` -> `src/location.rs` `Placement::located`
- `quirc:lib/identify.c` `rotate_capstone` -> `src/location.rs` `rotated`
- `quirc:lib/identify.c` `measure_timing_pattern` -> `src/location.rs` `measured_version`
- `quirc:lib/identify.c` `find_alignment_pattern` -> `src/location.rs` `alignment_pattern`
- `quirc:lib/identify.c` `find_leftmost_to_line` -> `src/location.rs` `LeftMost`
- `quirc:lib/identify.c` `jiggle_perspective` -> `src/location.rs` `refined`
- `quirc:lib/identify.c` `fitness_all` -> `src/location.rs` `agreement`
- `quirc:lib/identify.c` `fitness_cell` -> `src/location.rs` `cell`
- `quirc:lib/identify.c` `flood_fill_seed` -> `src/raster.rs` `Raster::repainted`
- `quirc:lib/identify.c` `region_code` -> `src/raster.rs` `Raster::region`
- `quirc:lib/identify.c` `area_count` -> `src/raster.rs` `PixelCount`
- `quirc:lib/quirc_internal.h` `QUIRC_MAX_CAPSTONES` -> `src/finder.rs` `MOST`
- `quirc:lib/quirc_internal.h` `quirc_capstone` -> `src/finder.rs` `FinderPattern`
- `quirc:lib/quirc_internal.h` `QUIRC_MAX_GRIDS` -> `src/grouping.rs` `MOST`
- `qrcodegen:src/lib.rs` `QrCode` -> `src/encode/mod.rs` `Symbol`
- `qrcodegen:src/lib.rs` `QrCode::get_module` -> `src/encode/mod.rs` `Symbol::is_dark`
- `qrcodegen:src/lib.rs` `QrCode::size` -> `src/encode/mod.rs` `Symbol::side`
- `qrcodegen:src/lib.rs` `QrCode::encode_segments_advanced` -> `src/encode/mod.rs` `encode`
- `qrcodegen:src/lib.rs` `QrCode::encode_codewords` -> `src/encode/mod.rs` `placed`
- `qrcodegen:src/lib.rs` `QrCode::add_ecc_and_interleave` -> `src/encode/mod.rs` `codewords`
- `qrcodegen:src/lib.rs` `QrCode::draw_function_patterns` -> `src/encode/mod.rs` `Unmasked::new`
- `qrcodegen:src/lib.rs` `QrCode::draw_codewords` -> `src/encode/mod.rs` `Unmasked::new`
- `qrcodegen:src/lib.rs` `QrCode::apply_mask` -> `src/encode/mod.rs` `Unmasked::masked`
- `qrcodegen:src/lib.rs` `QrCode::set_function_module` -> `src/encode/mod.rs` `Canvas::set`
- `qrcodegen:src/lib.rs` `QrCode::reed_solomon_compute_remainder` -> `src/encode/mod.rs` `parity`
- `qrcodegen:src/lib.rs` `QrCode::get_num_data_codewords` -> `src/encode/mod.rs` `data_codewords`
- `qrcodegen:src/lib.rs` `DataTooLong` -> `src/encode/mod.rs` `Unencodable`
- `qrcodegen:src/lib.rs` `QrCode::get_penalty_score` -> `src/encode/penalty.rs` `penalty`
- `qrcodegen:src/lib.rs` `FinderPenalty` -> `src/encode/penalty.rs` `finder_like`
- `qrcodegen:src/lib.rs` `PENALTY_N1` -> `src/encode/penalty.rs` `RUN`
- `qrcodegen:src/lib.rs` `PENALTY_N2` -> `src/encode/penalty.rs` `BLOCK`
- `qrcodegen:src/lib.rs` `PENALTY_N3` -> `src/encode/penalty.rs` `FINDER_LIKE`
- `qrcodegen:src/lib.rs` `PENALTY_N4` -> `src/encode/penalty.rs` `BALANCE`
- `qrcodegen:src/lib.rs` `QrSegment` -> `src/encode/segment.rs` `Segment`
- `qrcodegen:src/lib.rs` `QrSegment::make_numeric` -> `src/encode/segment.rs` `Segment::numeric`
- `qrcodegen:src/lib.rs` `QrSegment::make_alphanumeric` -> `src/encode/segment.rs` `Segment::alphanumeric`
- `qrcodegen:src/lib.rs` `QrSegment::make_bytes` -> `src/encode/segment.rs` `Segment::bytes`
- `qrcodegen:src/lib.rs` `QrSegment::make_eci` -> `src/encode/segment.rs` `Segment::eci`
- `qrcodegen:src/lib.rs` `QrSegment::make_segments` -> `src/encode/segment.rs` `Segment::fitting` -- one segment of the densest mode
- `qrcodegen:src/lib.rs` `QrSegment::get_total_bits` -> `src/encode/segment.rs` `Segment::length` -- one segment's, summed by the caller
- `qrcodegen:src/lib.rs` `QrSegmentMode::num_char_count_bits` -> `src/encode/segment.rs` `Segment::count_length`
- `qrcodegen:src/lib.rs` `BitBuffer::append_bits` -> `src/encode/segment.rs` `pushed`

## Not taken

The units are those of `ci/adopted/rqrr.units`, `ci/adopted/quirc.units`
and `ci/adopted/qrcodegen.units`: rqrr's `src/`, the files of quirc's
`lib/`, and qrcodegen's `src/`.

- `quirc:lib/quirc.c` -- the C library's object: its image buffer, its allocation and resizing (`quirc_new`, `quirc_resize`, `quirc_begin`, `quirc_end`) and its error strings (`quirc_strerror`); the crate reads a borrowed image instead (`Grey`, `src/grey.rs`), allocates per reading, and its errors are typed (`Error`, `Refused`, `src/error.rs`)
- `quirc:lib/quirc.h` -- the C interface (`quirc_count`, `quirc_extract`, `struct quirc_data`); the crate's callers are Rust members, and its interface is `read` returning each symbol as a `Code` (`src/lib.rs`, `src/code.rs`), as rqrr's `lib.rs` gives it
- `rqrr:src/test_data/` -- the four pictures of finder patterns rqrr's `src/detect.rs` tests read, no code; `src/finder.rs`'s tests draw the same four cases as text (`## Upstream tests`), so no picture is needed

## Files

- `qrcodegen:src/lib.rs` -> `src/encode/mod.rs` -- `QrCode`'s way from segments to modules (`encode_segments_advanced`, `encode_codewords`, `add_ecc_and_interleave`, `draw_function_patterns`, `draw_codewords`, `apply_mask`, `reed_solomon_compute_divisor` and `reed_solomon_compute_remainder`) as `encode`, `codewords`, `placed`, `Unmasked` and `parity`, over the reader's tables (the versions and their blocks, the alignment centres, the format and version codewords and where they lie, the order codewords are placed in, the masks and the field, from `versions`, `format`, `codewords` and `gf256`) in place of qrcodegen's own tables, formulas and Russian-peasant multiplication, the level kept as asked rather than boosted (`boostecl`), no minimum or maximum version, and every assertion a refusal (`Unencodable`): one definition of the format serves the reader and the writer so that they cannot disagree, a caller's level is what is written, and no input panics
- `qrcodegen:src/lib.rs` -> `src/encode/penalty.rs` -- `get_penalty_score` and `FinderPenalty` as `penalty` and a function for each rule, each line cut into runs first and the finder-like rule read seven runs at a time with the light quiet zone counted at both ends, where qrcodegen keeps a history of seven runs while it scans; the four rules and their weights unchanged: each rule stands apart over the matrix the reader reads, and is tested apart
- `qrcodegen:src/lib.rs` -> `src/encode/segment.rs` -- `QrSegment`, `QrSegmentMode`'s bits and `BitBuffer` as `Segment` and `pushed`, a character outside a numeric or alphanumeric segment's set refused (`Unencodable::OutsideCharacterSet`) where qrcodegen panics, a structured append header written (`Segment::part`), the ECI designator taken from a `CharacterSet` the reader knows rather than any number, and no kanji segment: a segment written is one the reader reads back, and no input panics
- `quirc:lib/decode.c` -> `src/codewords.rs` -- `read_data`, `reserved_cell`, `mask_bit` and `codestream_ecc` as `read`, `is_function_module`, `is_masked` and `data`, over a `Matrix` sampled once and the version's own count of codewords rather than `struct quirc_code`'s cells and a buffer of the largest version, each block corrected within the standard's bound (`src/reed_solomon.rs`) and the count corrected returned: no buffer is longer than its version, and the count corrected is the symbol's margin
- `quirc:lib/decode.c` -> `src/decode.rs` -- `quirc_decode`'s steps (format, codewords, correction, segments) as `decoded`, each format a copy reads tried in turn, the mirror image tried after the symbol as rqrr adds it, and the version information asked where both fail: a symbol seen from behind reads, and one that does not says when its grid measured another version than it names
- `quirc:lib/decode.c` -> `src/format.rs` -- where the two copies of the format information lie kept (`read_format`), their correction by syndromes and Berlekamp-Massey over GF(16) (`correct_format`, `format_syndromes`) replaced by the nearest codeword of annex C within three bits, and the version information of annex D read alike, which quirc does not read: the nearest of 32 or 34 codewords is found exactly with no second field
- `quirc:lib/decode.c` -> `src/reed_solomon.rs` -- `correct_block`, `block_syndromes`, `berlekamp_massey`, `eloc_poly` and `poly_add` as `corrected` and its helpers over atomos's own field (`gf256`), correcting at most (n - p) / 2 codewords, p table 9's misdecode protection, and only where the locator's degree is within that and its roots as many as its degree, where quirc corrects half the parity and checks neither: a word past the standard's bound is refused rather than corrected to another codeword; not-forwarded: waits for the owner
- `quirc:lib/decode.c` -> `src/segments.rs` -- `decode_payload` and its readers (`decode_numeric`, `decode_alpha`, `decode_byte`, `decode_kanji`, `decode_eci`) as `decoded`, `numeric`, `alphanumeric`, `byte`, `kanji` and `eci` over `Bits`, the bytes kept in runs each with the character set its ECI designates, a structured append header read as the symbol's part, an ECI designator read to its three lengths and shortest form, and a value beyond its mode's grammar refused (`Error::Malformed`): a payload is bytes in the character set the symbol names, and nothing the standard does not define is taken
- `quirc:lib/identify.c` -> `src/finder.rs` -- `finder_scan`, `test_capstone`, `record_capstone`, `find_region_corners`, `find_one_corner` and `find_other_corners` as `located`, `RunScanner`, `is_finder`, `ringed`, `Farthest` and `Extremes` over the `Raster`, every product in 64 bits and corners whose centre falls outside the image refused (`FinderPattern::of_corners`): no arithmetic overflows, and a pattern found lies in the image
- `quirc:lib/identify.c` -> `src/geometry.rs` -- `perspective_setup`, `perspective_map`, `perspective_unmap` and `line_intersect` as `Homography::fitted`, `Homography::image_of`, `Homography::preimage_of` and `intersection`, a quadrilateral turning the other way or flat having no homography, a place mapped to infinity or past 32 bits having no image, and lines meeting beyond 32 bits meeting nowhere: a degenerate grouping is refused where quirc's conversion to `int` would overflow; not-forwarded: waits for the owner
- `quirc:lib/identify.c` -> `src/grouping.rs` -- `test_grouping`, `test_neighbours` and `struct neighbour` as `grouped`, `ranked_pairs` and `Neighbour`, every pair ranked rather than the best one alone taken, in three passes (groups whose symbol reads first, later ones within three quarters of evenness, a grid whose format reads in one copy last), each pattern in one symbol at most and each group placed once: a group across two symbols of a sheet, or of the finder-like shapes of a symbol's data, takes no pattern of a true symbol
- `quirc:lib/identify.c` -> `src/location.rs` -- `record_qr_grid`, `setup_qr_perspective`, `rotate_capstone`, `measure_timing_pattern`, `timing_scan`, `find_alignment_pattern`, `find_leftmost_to_line`, `jiggle_perspective`, `fitness_all` and `fitness_cell` as `placed`, `Placement::located`, `rotated`, `measured_version`, `alignment_pattern`, `LeftMost`, `refined`, `agreement` and `cell`, up to three alignment candidates and the pattern's estimated place tried, one search budget a reading for spiral places, timing-line pixels and refinements, and the corners at the symbol's edge: every reading's work is bounded by the image's size, and a symbol whose first alignment candidate is wrong is still located
- `quirc:lib/identify.c` -> `src/raster.rs` -- `flood_fill_seed`, `region_code` and `area_count` as `Raster::repainted`, `Raster::region` and `PixelCount`, the fill by a stack of seeds on the heap where quirc recurses to a depth of 4096, and labels of 32 bits numbering every region for good where quirc stops at 254 or 65 534: no area is too large to fill, and no region goes unnumbered
- `quirc:lib/quirc_internal.h` -> `src/finder.rs` -- `QUIRC_MAX_CAPSTONES`, 32 finder patterns an image, as `MOST`, the one fact of the header this file keeps: grouping the patterns costs the cube of their number at worst, and rqrr drops the bound
- `quirc:lib/quirc_internal.h` -> `src/grouping.rs` -- `QUIRC_MAX_GRIDS`, 8 symbols an image, as `MOST`, the one fact of the header this file keeps: a reading's answer stays bounded, and rqrr drops the bound
- `quirc:lib/version_db.c` -> `src/versions.rs` -- the forty versions' codewords, blocks and alignment centres as `VERSIONS`, the levels in the standard's order L, M, Q, H rather than the format bits' M, L, H, Q, the alignment centres without their padding, accessors in place of indexing, and version 21's last centre 94 where v1.0 has 92: the numbers are ISO/IEC 18004's tables 1 and 9 and annex E, held by tests to them, and 92 reads modules of an alignment pattern as data; not-needed: quirc commit 8e0a95e makes the same correction
- `rqrr:src/decode.rs` -> `src/code.rs` -- `MetaData` as `Code`, the level a type of its own (`ErrorCorrectionLevel`) rather than its two format bits, the payload, the structured append part, whether it was read mirrored or light on dark and the codewords corrected held beside the version and the mask, and the capacity (`capacity`) atomos's own: a symbol read is one value its caller acts on, its level said by name and its margin known
- `rqrr:src/decode.rs` -> `src/codewords.rs` -- `read_data`, `reserved_cell`, `mask_bit` and `codestream_ecc` as `read`, `is_function_module`, `is_masked` and `data`, over a `Matrix` sampled once rather than a `BitGrid` read through the homography at every module, and the version's own count of codewords rather than a `RawData` buffer of the largest version: no buffer is longer than its version, and the count corrected is the symbol's margin
- `rqrr:src/decode.rs` -> `src/decode.rs` -- `decode` and `get_raw` as `decoded`, the mirror image tried after the symbol as rqrr does and also where its segments do not read, each format a copy reads tried in turn, and the version information asked where both fail: a symbol seen from behind reads, and one that does not says when its grid measured another version than it names
- `rqrr:src/decode.rs` -> `src/format.rs` -- `read_format` and `correct_format` as `formats` and `corrected_format`, the correction by Berlekamp-Massey over GF(16) replaced by the nearest codeword of annex C within three bits, and the version information of annex D read, which rqrr does not read: the nearest of 32 or 34 codewords is found exactly with no second field, and the `g2p` macro that made GF(16) goes
- `rqrr:src/decode.rs` -> `src/reed_solomon.rs` -- `correct_block` and the polynomial arithmetic under it (`block_syndromes`, `poly_eval`, `eloc_poly`, `berlekamp_massey`, `poly_add`) as `corrected` and its helpers over atomos's own field (`gf256`) rather than `g2p`'s, correcting at most (n - p) / 2 codewords, p table 9's misdecode protection, and only where the locator's degree is within that and its roots as many as its degree, where rqrr corrects half the parity and checks neither: a word past the standard's bound is refused rather than corrected to another codeword; not-forwarded: waits for the owner
- `rqrr:src/decode.rs` -> `src/segments.rs` -- `decode_payload` and its readers (`decode_numeric`, `decode_alpha`, `decode_byte`, `decode_kanji`, `decode_eci`) as `decoded`, `numeric`, `alphanumeric`, `byte`, `kanji` and `eci` over `Bits` rather than `CorrectedDataStream`, the bytes kept in runs each with the character set its ECI designates rather than written to a writer as UTF-8, a structured append header read as the symbol's part, an ECI designator read whole to its grammar and kept, and a value beyond its mode's grammar refused (`Error::Malformed`): a payload is bytes in the character set the symbol names, and nothing the standard does not define is taken
- `rqrr:src/detect.rs` -> `src/finder.rs` -- `capstones_from_image`, `LineScanner`, `is_capstone`, `create_capstone`, `FirstCornerFinder` and `AllCornerFinder` as `located`, `RunScanner`, `is_finder`, `ringed`, `Farthest` and `Extremes`, `CapStone` named `FinderPattern` (the standard's word), at most 32 found as quirc bounds them, every product in 64 bits and a centre outside the image refused: the finder's work is bounded, and no arithmetic overflows or panics
- `rqrr:src/geometry.rs` -> `src/geometry.rs` -- `Perspective`, `line_intersect` and `BresenhamScan` as `Homography`, `intersection` and `DigitalLine`, a point that maps to no place in 32 bits refused rather than asserted (`Homography::image_of`), a flat or reversed quadrilateral having no homography, and the products widened to 64 bits: rqrr 0.11.0's assertion panics on a degenerate grouping; not-needed: rqrr's default branch refuses the same points since commit 4610f9e
- `rqrr:src/identify/grid.rs` -> `src/location.rs` -- `SkewedGridLocation`, its `from_group` and `into_grid_image`, `setup_perspective`, `rotate_capstone`, `measure_timing_pattern`, `timing_scan`, `find_alignment_pattern`, `LeftMostFinder`, `jiggle_perspective`, `fitness_all` and `fitness_cell` as `Location`, `placed`, `Location::sampled`, `Placement::located`, `rotated`, `measured_version`, `alignment_pattern`, `LeftMost`, `refined` (named for what it does rather than "jiggle"), `agreement` and `cell`; a timing point outside the image refused as quirc refuses it, no count of nought asserted, a rotation that makes no quadrilateral refused rather than expected, the alignment search bounded by the image and moving on from a pixel already claimed, and the corners at the symbol's edge rather than a module beyond it: every reading's work is bounded by the image's size, and no input panics; not-needed: rqrr's default branch refuses the failed rotation and the unmappable points too since commit 4610f9e
- `rqrr:src/identify/match_capstones.rs` -> `src/grouping.rs` -- `find_possible_neighbors`, `find_and_rank_possible_neighbors` and `Neighbor` as `neighbours`, `ranked_pairs` and `Neighbour`, the pairs ranked most even first by steps of a twentieth and the nearest first among pairs as even, within the pass's lopsidedness (a quarter first, three quarters after, as rqrr pull request 58 has it): the order is stable, and a true pair whose corner is a pixel off is still tried
- `rqrr:src/identify/mod.rs` -> `src/geometry.rs` -- `Point` kept, its pixel's place (`Point::of_pixel`, `Point::pixel`) and its coordinates widened to 64 bits (`Point::wide`) added: every product of coordinates is computed in 64 bits, and a place outside the image has no pixel
- `rqrr:src/lib.rs` -> `src/code.rs` -- what `Grid::decode` gives of a symbol, its metadata and its content, as one `Code` whose content is bytes in runs (`Payload`) rather than a `String`: a payload is bytes in the character set the symbol names, which a string of UTF-8 cannot hold unconverted
- `rqrr:src/lib.rs` -> `src/error.rs` -- `DeQRError` as `Error`, each variant saying which segment, which value or which version (`Error::SegmentTruncated`, `Error::Malformed`, `Error::VersionMismatch`), `Refused` added for an image refused before it is read, and no `IoError` or `EncodingError`: nothing is written to a writer or made a string, and a refusal says what to look at
- `rqrr:src/lib.rs` -> `src/lib.rs` -- `Grid`, `BitGrid` and `Grid::decode_to` with the detection as one function, `read`, which says every symbol found, each read or why not, reading the image by two thresholds, dark on light and light on dark, until a reading reads a symbol: a frame has one answer, and a symbol light on dark or in a dark surround reads
- `rqrr:src/lib.rs` -> `src/matrix.rs` -- `SimpleGrid` and `MirroredGrid` as `Matrix` and `Matrix::transposed`, the modules sampled once into a matrix rather than looked up through the homography at every read (`RefGridImage`): the format, the codewords and the mirror image read a symbol's modules many times over, from one sampling
- `rqrr:src/prepare.rs` -> `src/grouping.rs` -- `PreparedImage::find_groupings` as `symbols`, a group tested on the raster itself rather than a clone of the image, a pattern in one symbol at most, at most 8 symbols as quirc bounds them, and passes that take a group whose symbol reads before one whose grid only holds a format: no image is copied for a group, and a group across two symbols takes no pattern of a true one
- `rqrr:src/prepare.rs` -> `src/lib.rs` -- `PreparedImage::detect_grids` (the image prepared, its finder patterns found and grouped, each group's grid located) as `symbols`, run for each of `read`'s four readings in turn rather than once by one threshold: a frame no symbol of which reads by the block threshold is read again by the midpoint and reversed
- `rqrr:src/prepare.rs` -> `src/raster.rs` -- the pixels' colours (`PixelColor`), the regions (`ColoredRegion`, `get_region`) and the flood fill (`flood_fill`, `repaint_and_apply`) as `Pixel`, `Region`, `Raster::region` and `Raster::repainted`, labels of 32 bits numbering every region for good in place of 251 colours recycled through an `lru` cache, and the fill by a stack of seeds: no region is painted back and counted again, the `lru` dependency goes, and no area is too large to fill
- `rqrr:src/version_db.rs` -> `src/versions.rs` -- `VersionInfo`, `RSParameters` and `VERSION_DATA_BASE` as `Version`, `Blocks` and `VERSIONS`, the levels in the standard's order L, M, Q, H rather than the format bits' M, L, H, Q, the alignment centres without their padding, accessors in place of indexing, and version 21's last centre 94 where rqrr 0.11.0 has 92: the numbers are ISO/IEC 18004's, held by tests to its tables, and 92 reads modules of an alignment pattern as data; not-needed: rqrr pull request 63 (commit a9ca8ad) makes the same correction
- own -> `src/gf256.rs` -- the field GF(256) by tables made at compile time, in place of the one rqrr generates with the `g2p` procedural macro
- own -> `src/grey.rs` -- the borrowed 8-bit luminance image, in place of rqrr's `ImageBuffer` and the closures of `PreparedImage::prepare_from_greyscale`
- own -> `src/payload.rs` -- the runs, each with its character set, and the structured append header; rqrr returns the bytes and the first ECI designator
- own -> `src/threshold.rs` -- a block threshold written anew after the design of ZXing's `HybridBinarizer`, no line of it taken (`## What atomos changed`), in place of rqrr's `PreparedImage::prepare` and quirc's moving average; the midpoint it falls back to is atomos's own
