# Attribution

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
an advisory names the version followed (`ci/adopted.tsv`), and `ci/adopted.py
watch` makes a newer rqrr release that changes a file named below a dated
work item.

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

## What was taken, file by file

One line per module of this crate and the upstream files it follows.

- the crate root, `read` -- `src/lib.rs` (`Grid`, `BitGrid`,
  `PreparedImage::detect_grids` and `Grid::decode_to` as one function that
  says every symbol found, each read or why not).
- `code` -- `src/decode.rs` (`MetaData` as `Code`, the level a type of its
  own; the capacity is atomos's own).
- `error` -- `src/lib.rs` (`DeQRError`: each variant says which segment,
  which value, which version; no `IoError`, no `EncodingError`, as nothing
  is written to a writer or made a string).
- `grey` -- `src/prepare.rs` (`ImageBuffer` and `prepare_from_greyscale`'s
  closure as a borrowed image with a stride, every place checked).
- `threshold` -- `src/prepare.rs` (`PreparedImage::prepare`).
- `raster` -- `src/prepare.rs` (the pixels' colours, the regions and the
  flood fill).
- `finder` -- `src/detect.rs` (the line scanner, the capstone's tests, the
  corner finders; `CapStone` named `FinderPattern`, the standard's word).
- `grouping` -- `src/identify/match_capstones.rs` and `src/prepare.rs`
  (the neighbours, their ranking and `find_groupings`).
- `location` -- `src/identify/grid.rs` and `src/identify/mod.rs`
  (`SkewedGridLocation`, the timing scan, the alignment search, the
  refinement, here named for what it does rather than "jiggle").
- `geometry` -- `src/geometry.rs` (`Perspective` named `Homography`, the
  line intersection, the Bresenham scan).
- `matrix` -- `src/lib.rs` (`SimpleGrid` and `MirroredGrid` as a matrix
  sampled once and its transpose).
- `format` -- `src/decode.rs` (where the format information lies; its
  correction and the version information are atomos's own, see below).
- `codewords` -- `src/decode.rs` (`read_data`, `reserved_cell`,
  `mask_bit`, `codestream_ecc`).
- `reed_solomon` -- `src/decode.rs` (`correct_block`, the syndromes,
  Berlekamp-Massey, the evaluator, the Chien search and Forney's formula).
- `segments` -- `src/decode.rs` (`decode_payload` and the reader of each
  mode).
- `versions` -- `src/version_db.rs` (the forty versions; the levels in the
  standard's order L, M, Q, H rather than the format bits' M, L, H, Q).
- `gf256` -- atomos's own, in place of the `g2p` procedural macro.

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
