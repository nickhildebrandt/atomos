# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| rqrr | crates.io | 0.11.0 | 0.11.0 | (MIT OR Apache-2.0) AND ISC |
| quirc | git+https://github.com/dlbeer/quirc | v1.0 | v1.0 | ISC |

This crate, the reader of QR codes the Camera reads its viewfinder with, is
adopted code: **rqrr** 0.11.0 (repository <https://github.com/WanzenBug/rqrr>,
crates.io's `rqrr-0.11.0.crate`, SHA-256
`8d084c50c5cfa397a081850da329566c8667b0b6c4e81da16abff1fef27de93b`), taken
in, restructured and held to atomos's rules, as decision 0265 records. rqrr
is itself made "on the base of" **quirc** by Daniel Beer
(<https://github.com/dlbeer/quirc>), whose algorithm -- the threshold, the
finder patterns and their grouping, the timing scan, the alignment search,
the refinement of the homography, the decoding -- this crate keeps. rqrr and
quirc are named here as the origin only; the code is atomos's own, held to
atomos's whole standard, and compatible with nothing upstream. Upstream is
watched: the CI driver (`cargo xtask adopted`) fails the `deps` stage where
an advisory names the version followed, and a newer rqrr release that
changes a file named below is a dated work item. The crate's origin is
declared in its manifest's `[package.metadata.atomos.origin]`, the upstream
files it follows are hashed in `ci/adopted/rqrr.sha256`, and stage 1's
conformance rule C-ORIGIN-1 holds the three equal.

quirc is the algorithm's own upstream, and the second origin declared: rqrr
is a port that lags it. The code keeps quirc **v1.0**'s algorithm -- its
adaptive threshold, a moving average over an eighth of a row and a margin of
5 per cent, which quirc replaced by Otsu's method in 2019 -- and follows the
files of its `lib/` at that release, hashed in `ci/adopted/quirc.sha256`.
quirc's commits after v1.0 were read up to 92ebeb5 (2026-12-09) by
archreview-r24 (strand Q2): its hardening -- the spiral search bounded
(081d754), the stack and the out-of-bounds reads of the C buffers (516d91a,
963d6ed, 84eccbf), the overflow of `quirc_resize` (bdb3b35, f1dd37f), the
last alignment centre of version 21 (8e0a95e) -- is held here otherwise or
cannot happen; its two changes of robustness, the best pair of finder
patterns by distance (0de34fb, 2020) and the grid's size estimated from the
finder patterns' distance (064ebd5, 2021), are not taken over, and until
they are, v1.0 is what the code follows.

## Licence

rqrr is licensed "(MIT OR Apache-2.0) AND ISC": its own code at the
recipient's option, and the parts that follow quirc under quirc's ISC
licence. atomos takes rqrr's own code under the **Apache License, Version
2.0**, atomos's own licence (the text is in `LICENSES/Apache-2.0.txt`). Both
other notices must travel with every copy and substantial portion, and are
these, word for word from `LICENSE-MIT` and `LICENSE-ISC` in that release:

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

Its author, as its manifest names him: WanzenBug, Moritz Wanzenböck, with
the rqrr contributors; quirc's, Daniel Beer. atomos's changes are licensed
Apache-2.0; MIT and ISC permit that, and both notices above travel with the
crate in this file. Every source file says in its header which part of
rqrr and quirc it follows and what is atomos's own.

## What is atomos's own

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
  reaches is a refusal now, and every product of coordinates is in 64 bits;
  decision 0265 lists each, with what found it.
- **Bounds quirc keeps and rqrr dropped.** At most 32 finder patterns and 8
  symbols an image, a timing line ending outside the image refused, and the
  alignment search held to the image's size.
- **Version information read** where the data of a symbol of version 7 or
  more does not read: the reason said is then that its grid measured
  another version than the symbol says.
- **Version 21's last alignment centre** is 94, as the standard's annex E
  has it; rqrr's table had 92, which read modules of the alignment
  patterns as data and data as the patterns -- errors a symbol's correction
  then spent itself on before any damage.

## Not taken

What of its upstreams the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`:
rqrr's `src/`, and the files of quirc's `lib/`).

- `quirc:lib/quirc.c` -- the C library's object: its image buffer, its allocation and resizing, and its error strings; the crate reads a borrowed image (`grey`) and its errors are typed (`error`)
- `quirc:lib/quirc.h` -- the C interface; the crate's interface is `read` and `Code`, as rqrr's `lib.rs` gives them
- `rqrr:src/test_data/` -- upstream's test pictures, no code; the tests of atomos-qr are its own (`tests/`)

## Files

- `quirc:lib/decode.c` -> `src/codewords.rs` -- the placement of the codewords, the masks and the deinterleaving
- `quirc:lib/decode.c` -> `src/decode.rs` -- `quirc_decode`: the steps, and the mirror image tried after the symbol
- `quirc:lib/decode.c` -> `src/format.rs` -- where the two copies of the format information lie
- `quirc:lib/decode.c` -> `src/reed_solomon.rs` -- the correction of a block, over atomos's own field
- `quirc:lib/decode.c` -> `src/segments.rs` -- the modes and their bit lengths
- `quirc:lib/identify.c` -> `src/finder.rs` -- the scan for finder patterns and their corners
- `quirc:lib/identify.c` -> `src/geometry.rs` -- the perspective transform's formulas
- `quirc:lib/identify.c` -> `src/grouping.rs` -- the neighbours of a finder pattern and their ranking
- `quirc:lib/identify.c` -> `src/location.rs` -- the timing scan, the alignment pattern's search and the refinement of the homography
- `quirc:lib/identify.c` -> `src/raster.rs` -- the flood fill and the regions
- `quirc:lib/identify.c` -> `src/threshold.rs` -- `threshold`, the adaptive threshold
- `quirc:lib/quirc_internal.h` -> `src/finder.rs` -- `QUIRC_MAX_CAPSTONES`, the 32 finder patterns an image
- `quirc:lib/quirc_internal.h` -> `src/grouping.rs` -- `QUIRC_MAX_GRIDS`, the 8 symbols an image
- `quirc:lib/version_db.c` -> `src/versions.rs` -- the forty versions, which are ISO/IEC 18004's
- `rqrr:src/decode.rs` -> `src/code.rs` -- `MetaData` as `Code`, the level a type of its own; the ECI designator kept and the capacity are atomos's own
- `rqrr:src/decode.rs` -> `src/codewords.rs` -- `read_data`, `reserved_cell`, `mask_bit`, `codestream_ecc`; the codewords held to the version's count rather than a fixed buffer of the largest
- `rqrr:src/decode.rs` -> `src/decode.rs` -- `decode` and `get_raw`: the steps and the mirror image tried after the symbol; the version information asked where both fail is atomos's own
- `rqrr:src/decode.rs` -> `src/format.rs` -- where the format information lies; its correction and the version information are atomos's own
- `rqrr:src/decode.rs` -> `src/reed_solomon.rs` -- `correct_block`, the syndromes, Berlekamp-Massey, the evaluator, the Chien search and Forney's formula
- `rqrr:src/decode.rs` -> `src/segments.rs` -- `decode_payload` and the reader of each mode
- `rqrr:src/detect.rs` -> `src/finder.rs` -- the line scanner, the capstone's tests, the corner finders; `CapStone` named `FinderPattern`, the standard's word
- `rqrr:src/geometry.rs` -> `src/geometry.rs` -- `Perspective` named `Homography`, the line intersection, the Bresenham scan
- `rqrr:src/identify/grid.rs` -> `src/location.rs` -- `SkewedGridLocation`, the timing scan, the alignment search, the refinement, here named for what it does rather than "jiggle"
- `rqrr:src/identify/match_capstones.rs` -> `src/grouping.rs` -- the neighbours and their ranking
- `rqrr:src/identify/mod.rs` -> `src/geometry.rs` -- `Point`
- `rqrr:src/lib.rs` -> `src/code.rs` -- what `Grid` says of a symbol read
- `rqrr:src/lib.rs` -> `src/error.rs` -- `DeQRError`: each variant says which segment, which value, which version; no `IoError`, no `EncodingError`, as nothing is written to a writer or made a string
- `rqrr:src/lib.rs` -> `src/lib.rs` -- `Grid`, `BitGrid`, `PreparedImage::detect_grids` and `Grid::decode_to` as one function, `read`, that says every symbol found, each read or why not
- `rqrr:src/lib.rs` -> `src/matrix.rs` -- `SimpleGrid` and `MirroredGrid` as a matrix sampled once and its transpose
- `rqrr:src/prepare.rs` -> `src/grouping.rs` -- `find_groupings`
- `rqrr:src/prepare.rs` -> `src/raster.rs` -- the pixels' colours, the regions and the flood fill
- `rqrr:src/prepare.rs` -> `src/threshold.rs` -- `PreparedImage::prepare`
- `rqrr:src/version_db.rs` -> `src/versions.rs` -- the forty versions; the levels in the standard's order L, M, Q, H rather than the format bits' M, L, H, Q
- own -> `src/gf256.rs`
- own -> `src/grey.rs`
